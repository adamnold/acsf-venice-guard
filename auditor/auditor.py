"""ACSF Venice Guard: Auditor.

The only component with internet access and the only one holding the Venice
API key. Everything that leaves the machine leaves through here, and this code
decides independently whether it may.

Port 8700  HTTP reverse proxy to https://api.venice.ai, for exactly:
             GET  /api/v1/models                 (gate)
             GET  /api/v1/tee/attestation        (engine)  -> independently checked
             GET  /api/v1/tee/signature          (engine)  -> signer independently recovered
             POST /api/v1/chat/completions       (gate)    -> policy enforced
           plus two internal read-only endpoints for the gate:
             GET  /audit/receipt?request_id=...
             GET  /audit/state
Port 8701  HTTPS CONNECT proxy for the engine's verification lookups, to a
           fixed host allowlist (Intel/Phala collateral, NVIDIA, the gateway).

Callers authenticate with per-component "hop" tokens (Authorization: Bearer
for 8700, Proxy-Authorization: Basic for 8701). The real Venice key is added
here and never leaves this process except toward api.venice.ai.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import json
import logging
import os
import re
import signal
import sys
import time

from aiohttp import ClientSession, ClientTimeout, TCPConnector, web

sys.path.insert(0, os.path.dirname(__file__))
from evidence import EvidenceLog  # noqa: E402
from tdx import check_attestation, eth_address  # noqa: E402
from secp256k1 import recover_address  # noqa: E402

log = logging.getLogger("auditor")


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


class Config:
    def __init__(self):
        self.upstream = os.environ.get("VENICE_UPSTREAM", "https://api.venice.ai").rstrip("/")
        self.key_file = os.environ.get("VENICE_KEY_FILE", "/run/secrets/venice-api-key")
        self.gate_token = _read(os.environ.get("HOP_GATE_FILE", "/run/secrets/hop-gate"))
        self.engine_token = _read(os.environ.get("HOP_ENGINE_FILE", "/run/secrets/hop-engine"))
        self.proxy_token = _read(os.environ.get("HOP_PROXY_FILE", "/run/secrets/hop-proxy"))
        models = json.loads(_read(os.environ.get("MODELS_FILE", "/etc/acsf/models.json")))
        self.allowed = {m["venice"] for m in models["models"]}
        self.chat_only = {m["venice"] for m in models["models"] if not m.get("tools", True)}
        self.window = int(models.get("attestation_window_seconds", 600)) + 60
        self.required_params = models["venice_parameters"]
        self.connect_allow = set(models["verification_hosts"])
        self.log_path = os.environ.get("AUDITOR_LOG", "/data/auditor-evidence.jsonl")
        self.listen = os.environ.get("LISTEN_HOST", "0.0.0.0")
        self.port = int(os.environ.get("PORT", "8700"))
        self.connect_port = int(os.environ.get("CONNECT_PORT", "8701"))
        # A dev/test hook only: lets the test suite point at a local mock
        # upstream over plain HTTP. Production images never set it.
        self.allow_http_upstream = os.environ.get("ACSF_TEST_ALLOW_HTTP_UPSTREAM") == "1"
        if not self.upstream.startswith("https://") and not self.allow_http_upstream:
            raise SystemExit("VENICE_UPSTREAM must be https")


E2EE_HEADER = re.compile(r"^x-venice-tee-", re.I)
NONCE_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class Auditor:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.ev = EvidenceLog(cfg.log_path)
        self.attested: dict[str, float] = {}
        # model -> {enclave signing address: time the Auditor last verified it in a quote}
        self.addresses: dict[str, dict[str, float]] = {}
        self.seen_texts: dict[str, str] = {}
        self.receipts: dict[str, dict] = {}
        self.http: ClientSession | None = None
        self.counters = {"forwarded": 0, "blocked": 0, "connect_ok": 0, "connect_denied": 0}

    # ---- helpers -------------------------------------------------------
    def _key(self) -> str:
        k = _read(self.cfg.key_file)
        if not k or k.startswith("placeholder"):
            raise web.HTTPServiceUnavailable(text="Venice API key not configured")
        return k

    def _who(self, request: web.Request) -> str | None:
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        tok = auth[7:].strip()
        if hmac.compare_digest(tok, self.cfg.gate_token):
            return "gate"
        if hmac.compare_digest(tok, self.cfg.engine_token):
            return "engine"
        return None

    def block(self, request: web.Request, who: str | None, reason: str, status: int = 403, **extra):
        self.counters["blocked"] += 1
        selftest = request.headers.get("X-ACSF-Selftest") == "1"
        self.ev.append({"type": "auditor.blocked", "level": "selftest" if selftest else "alert",
                        "caller": who or "unauthenticated", "path": request.path,
                        "reason": reason, **extra})
        log.warning("BLOCK %s %s: %s", who, request.path, reason)
        return web.json_response(
            {"error": {"message": f"ACSF Auditor blocked this request: {reason}", "type": "acsf_auditor_block"}},
            status=status)

    async def _get_upstream(self, path: str, params: dict) -> tuple[int, bytes, str]:
        assert self.http
        async with self.http.get(f"{self.cfg.upstream}{path}", params=params,
                                 headers={"Authorization": f"Bearer {self._key()}"}) as r:
            return r.status, await r.read(), r.headers.get("Content-Type", "application/json")

    # ---- routes --------------------------------------------------------
    async def models(self, request: web.Request):
        who = self._who(request)
        if who is None:
            return self.block(request, None, "missing or wrong hop token")
        status, body, ctype = await self._get_upstream("/api/v1/models", {"type": "text"})
        return web.Response(status=status, body=body, content_type=ctype.split(";")[0])

    async def attestation(self, request: web.Request):
        who = self._who(request)
        if who != "engine":
            return self.block(request, who, "only the engine may fetch attestations")
        model = request.query.get("model", "")
        nonce = request.query.get("nonce", "")
        if model not in self.cfg.allowed:
            return self.block(request, who, f"model {model!r} is not on the allowlist", model=model)
        if not NONCE_RE.match(nonce):
            return self.block(request, who, "nonce is not 32 bytes of hex", model=model)
        status, body, ctype = await self._get_upstream("/api/v1/tee/attestation", {"model": model, "nonce": nonce})
        if status != 200:
            self.ev.append({"type": "auditor.attestation", "level": "alert", "model": model,
                            "ok": False, "reason": f"Venice returned HTTP {status}"})
            return web.Response(status=status, body=body, content_type="application/json")
        try:
            data = json.loads(body)
            errors = check_attestation(data, nonce, model)
        except (ValueError, TypeError) as e:
            errors = [f"unparseable attestation: {e}"]
            data = {}
        if errors:
            self.attested.pop(model, None)
            self.ev.append({"type": "auditor.attestation", "level": "alert", "model": model,
                            "ok": False, "reason": "; ".join(errors)})
            return web.json_response({"error": {"message": "ACSF Auditor rejected attestation: " + "; ".join(errors)}},
                                     status=502)
        self.attested[model] = time.time()
        addr = "0x" + eth_address(data.get("signing_key") or data.get("signing_public_key")).hex()
        self.addresses.setdefault(model, {})[addr] = time.time()
        self.ev.append({"type": "auditor.attestation", "level": "info", "model": model, "ok": True,
                        "tee_provider": data.get("tee_provider"), "upstream_model": data.get("upstream_model"),
                        "signing_address": addr, "has_gpu_evidence": bool(data.get("nvidia_payload"))})
        return web.Response(status=200, body=body, content_type="application/json")

    async def signature(self, request: web.Request):
        who = self._who(request)
        if who != "engine":
            return self.block(request, who, "only the engine may fetch receipts")
        model = request.query.get("model", "")
        rid = request.query.get("request_id", "")
        if model not in self.cfg.allowed:
            return self.block(request, who, f"model {model!r} is not on the allowlist", model=model)
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,200}", rid):
            return self.block(request, who, "bad request_id", model=model)
        status, body, _ = await self._get_upstream("/api/v1/tee/signature", {"model": model, "request_id": rid})
        rec = {"model": model, "http": status, "seen_at": time.time(), "signer_ok": False, "signer": None,
               "kind": None, "reason": None}
        if status == 200:
            rec.update(self._check_signature(model, rid, body))
        elif rid in self.receipts:
            # A retry after an earlier good read must not erase it.
            rec = self.receipts[rid]
        self.receipts[rid] = rec
        if len(self.receipts) > 5000:
            for k in list(self.receipts)[:1000]:
                del self.receipts[k]
        self.ev.append({"type": "auditor.signature", "level": "info" if rec["signer_ok"] or status != 200 else "alert",
                        "model": model, "request_id": rid, "http": status, "signer_ok": rec["signer_ok"],
                        "signer": rec["signer"], "kind": rec["kind"], "reason": rec["reason"]})
        return web.Response(status=status, body=body, content_type="application/json")

    def _check_signature(self, model: str, rid: str, body: bytes) -> dict:
        """Independent of the engine: recover who signed this reply, in pure Python, and
        compare with enclave keys this Auditor itself found bound into a TDX quote."""
        try:
            s = json.loads(body)
        except ValueError:
            return {"reason": "signature response is not JSON"}
        kind = "aci-receipt" if isinstance(s.get("receipt"), dict) else f"enclave-signature:{s.get('signature_kind')}"
        out = {"kind": kind}
        if s.get("signature_kind") == "gateway":
            return {**out, "reason": "signed by Venice's gateway, not the enclave"}
        text, sig = s.get("text"), s.get("signature")
        if not isinstance(text, str) or not isinstance(sig, str):
            return {**out, "reason": "no text/signature"}
        if s.get("requested_request_id") not in (None, rid):
            return {**out, "reason": "signature is for a different request"}
        if not re.fullmatch(r"(?:.{1,200}:)?[0-9a-f]{64}:[0-9a-f]{64}", text):
            return {**out, "reason": "signed text is not <hash>:<hash>"}
        try:
            signer = recover_address(text, sig)
        except ValueError as e:
            return {**out, "reason": f"malformed signature: {e}"}
        out["signer"] = signer
        seen = self.addresses.get(model, {}).get(signer)
        if seen is None or time.time() - seen > self.cfg.window:
            return {**out, "reason": f"signer {signer} is not an enclave key this Auditor verified in the last "
                                     f"{self.cfg.window // 60} min"}
        prior = self.seen_texts.get(text)
        if prior and prior != rid:
            return {**out, "reason": f"signature reused (first seen on {prior})"}
        self.seen_texts[text] = rid
        if len(self.seen_texts) > 20000:
            for k in list(self.seen_texts)[:5000]:
                del self.seen_texts[k]
        return {**out, "signer_ok": True}

    def _policy_errors(self, request: web.Request, body: dict) -> list[str]:
        errs = []
        for h in request.headers:
            if E2EE_HEADER.match(h):
                errs.append(f"E2EE header {h} present")
        model = body.get("model")
        if model not in self.cfg.allowed:
            errs.append(f"model {model!r} is not on the allowlist")
        else:
            t = self.attested.get(model)
            if t is None:
                errs.append(f"no passing attestation on record for {model}")
            elif time.time() - t > self.cfg.window:
                errs.append(f"attestation for {model} is {int((time.time() - t) / 60)} min old (limit {self.cfg.window // 60})")
        if model in self.cfg.chat_only and (body.get("tools") or body.get("tool_choice") or body.get("functions")
                                            or any(isinstance(x, dict) and (x.get("role") == "tool" or x.get("tool_calls"))
                                                   for x in body.get("messages") or [])):
            errs.append(f"{model} is chat-only; tools are not allowed")
        vp = body.get("venice_parameters")
        if not isinstance(vp, dict):
            errs.append("venice_parameters missing")
        else:
            for k, want in self.cfg.required_params.items():
                if vp.get(k, object()) != want:
                    errs.append(f"venice_parameters.{k} must be {json.dumps(want)}, got {json.dumps(vp.get(k))}")
            extra = set(vp) - set(self.cfg.required_params)
            if extra:
                errs.append(f"unexpected venice_parameters: {sorted(extra)}")
        return errs

    async def chat(self, request: web.Request):
        who = self._who(request)
        if who != "gate":
            return self.block(request, who, "only the gate may send chat requests")
        raw = await request.read()
        try:
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self.block(request, who, "body is not a JSON object")
        errs = self._policy_errors(request, body)
        if errs:
            return self.block(request, who, "; ".join(errs), model=body.get("model"))
        model = body["model"]
        stream = body.get("stream") is True
        assert self.http
        t0 = time.time()
        upstream = await self.http.post(
            f"{self.cfg.upstream}/api/v1/chat/completions", data=raw,
            headers={"Authorization": f"Bearer {self._key()}", "Content-Type": "application/json",
                     "Accept": "text/event-stream" if stream else "application/json"})
        self.counters["forwarded"] += 1
        resp = web.StreamResponse(status=upstream.status)
        resp.content_type = upstream.headers.get("Content-Type", "application/json").split(";")[0]
        await resp.prepare(request)
        n = 0
        try:
            async for chunk in upstream.content.iter_any():
                n += len(chunk)
                await resp.write(chunk)
        finally:
            upstream.release()
        await resp.write_eof()
        self.ev.append({"type": "auditor.chat", "level": "info", "model": model, "stream": stream,
                        "http": upstream.status, "request_bytes": len(raw), "response_bytes": n,
                        "ms": int((time.time() - t0) * 1000),
                        "tools_offered": len(body.get("tools") or [])})
        return resp

    async def audit_receipt(self, request: web.Request):
        if self._who(request) != "gate":
            return self.block(request, self._who(request), "audit endpoint is gate-only")
        rec = self.receipts.get(request.query.get("request_id", ""))
        return web.json_response({"seen": rec is not None, **(rec or {})})

    async def audit_state(self, request: web.Request):
        if self._who(request) != "gate":
            return self.block(request, self._who(request), "audit endpoint is gate-only")
        now = time.time()
        return web.json_response({
            "attested": {m: {"age_s": int(now - t), "valid": now - t <= self.cfg.window} for m, t in self.attested.items()},
            "counters": self.counters,
            "log_integrity": {"ok": self.ev.startup_integrity[0], "detail": self.ev.startup_integrity[1]},
            "window_s": self.cfg.window,
        })

    async def fallback(self, request: web.Request):
        return self.block(request, self._who(request), f"{request.method} {request.path} is not an allowed endpoint",
                          status=404)

    # ---- CONNECT proxy -------------------------------------------------
    async def handle_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        host = "?"
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
            lines = head.decode("latin-1").split("\r\n")
            parts = lines[0].split(" ")
            hdrs = {k.strip().lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:] if ln)}
            ok_auth = False
            pa = hdrs.get("proxy-authorization", "")
            if pa.startswith("Basic "):
                try:
                    _, _, pw = base64.b64decode(pa[6:]).decode().partition(":")
                    ok_auth = hmac.compare_digest(pw, self.cfg.proxy_token)
                except (ValueError, UnicodeDecodeError):
                    ok_auth = False
            if len(parts) < 2 or parts[0] != "CONNECT":
                return await self._deny(writer, "?", "not a CONNECT request", 405)
            host, _, port = parts[1].rpartition(":")
            selftest = hdrs.get("x-acsf-selftest") == "1"
            if port != "443" or host not in self.cfg.connect_allow:
                return await self._deny(writer, host, f"{host}:{port} is not on the verification allowlist", 403, selftest)
            if not ok_auth:
                return await self._deny(writer, host, "missing or wrong proxy credentials", 407, selftest)
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host, 443), 15)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            self.counters["connect_ok"] += 1
            self.ev.append({"type": "auditor.connect_open", "level": "info", "host": host})
            t0 = time.time()
            sent, recv = await asyncio.gather(self._pipe(reader, up_w), self._pipe(up_r, writer))
            self.ev.append({"type": "auditor.connect_closed", "level": "info", "host": host,
                            "bytes_out": sent, "bytes_in": recv, "ms": int((time.time() - t0) * 1000)})
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError) as e:
            log.info("connect %s ended: %s", host, e)
        finally:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    async def _deny(self, writer, host, reason, code, selftest=False):
        self.counters["connect_denied"] += 1
        self.ev.append({"type": "auditor.connect_denied", "level": "selftest" if selftest else "alert",
                        "host": host, "reason": reason})
        log.warning("CONNECT DENY %s: %s", host, reason)
        writer.write(f"HTTP/1.1 {code} Denied\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()

    @staticmethod
    async def _pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> int:
        n = 0
        try:
            while True:
                data = await r.read(65536)
                if not data:
                    break
                n += len(data)
                w.write(data)
                await w.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                w.write_eof()
            except (OSError, RuntimeError, AttributeError):
                pass
        return n


async def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s auditor %(levelname)s %(message)s")
    cfg = Config()
    a = Auditor(cfg)
    a.http = ClientSession(timeout=ClientTimeout(total=None, sock_connect=20, sock_read=300),
                           connector=TCPConnector(limit=32), auto_decompress=True)
    app = web.Application(client_max_size=32 * 1024 * 1024)
    app.router.add_get("/api/v1/models", a.models)
    app.router.add_get("/api/v1/tee/attestation", a.attestation)
    app.router.add_get("/api/v1/tee/signature", a.signature)
    app.router.add_post("/api/v1/chat/completions", a.chat)
    app.router.add_get("/audit/receipt", a.audit_receipt)
    app.router.add_get("/audit/state", a.audit_state)
    app.router.add_route("*", "/{tail:.*}", a.fallback)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    await web.TCPSite(runner, cfg.listen, cfg.port).start()
    csrv = await asyncio.start_server(a.handle_connect, cfg.listen, cfg.connect_port)
    a.ev.append({"type": "auditor.started", "level": "info", "allowlist": sorted(cfg.allowed),
                 "verification_hosts": sorted(cfg.connect_allow), "window_s": cfg.window,
                 "log_integrity_ok": a.ev.startup_integrity[0]})
    log.info("auditor up on :%d (api) and :%d (connect)", cfg.port, cfg.connect_port)
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    async with csrv:
        await stop.wait()
    a.ev.append({"type": "auditor.stopped", "level": "info"})
    await runner.cleanup()


if __name__ == "__main__":
    asyncio.run(main())
