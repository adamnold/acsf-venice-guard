"""ACSF Venice Guard: Gate.

The OpenAI-compatible endpoint OpenCode talks to. For every chat request:

  1. authenticate the profile token
  2. refuse anything not on the allowlist, paused, or not self-tested
  3. scrub the request (TEE-only parameters forced, E2EE headers refused,
     old Guard footers removed from history)
  4. ask the engine for a current, fully verified attestation
  5. forward via the Auditor (which re-checks policy and attestation itself)
  6. stream the reply back, holding only the final chunk
  7. verify the reply's signature was made by the attested enclave key
     (engine) and recover the signer again independently (Auditor)
  8. append a one-line verdict footer to the reply, write the evidence log,
     and pause the model with an alert if anything did not verify

No prompt, reply or tool text is logged. Ever.
"""

from __future__ import annotations

import asyncio
import copy
import glob
import hmac
import html
import json
import logging
import os
import re
import signal
import sys
import time
from collections import deque

from aiohttp import ClientSession, ClientTimeout, web

sys.path.insert(0, os.path.dirname(__file__))
from evidence import EvidenceLog  # noqa: E402

log = logging.getLogger("gate")
VERSION = "0.1.5"
FOOTER_MARK = "[ACSF Guard]"
FOOTER_RE = re.compile(r"\s*\[ACSF Guard\][^\n]*\s*$")
E2EE_HEADER = re.compile(r"^x-venice-tee-", re.I)


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


# Tools that reach the network or other sessions without the Guard. Never offered to a model.
BLOCKED_TOOLS = frozenset({"execute", "webfetch", "websearch", "browser", "openchamber_web", "openchamber"})

class Config:
    def __init__(self):
        m = json.loads(_read(os.environ.get("MODELS_FILE", "/etc/acsf/models.json")))
        self.models = {x["name"]: x for x in m["models"]}
        self.by_venice = {x["venice"]: x["name"] for x in m["models"]}
        self.window = int(m.get("attestation_window_seconds", 600))
        self.receipt_wait = int(m.get("receipt_wait_seconds", 30))
        self.venice_parameters = m["venice_parameters"]
        self.tokens: dict[str, str] = {}
        for p in sorted(glob.glob(os.path.join(os.environ.get("TOKENS_DIR", "/etc/acsf/tokens"), "*.token"))):
            t = _read(p)
            if len(t) < 32:
                raise SystemExit(f"token {p} is too short")
            self.tokens[os.path.basename(p)[:-6]] = t
        if not self.tokens:
            raise SystemExit("no profile tokens found")
        self.hop = _read(os.environ.get("HOP_GATE_FILE", "/run/secrets/hop-gate"))
        self.auditor = os.environ.get("AUDITOR_URL", "http://acsf-venice-guard-auditor:8700").rstrip("/")
        self.auditor_connect = os.environ.get("AUDITOR_CONNECT", "acsf-venice-guard-auditor:8701")
        self.engine = os.environ.get("ENGINE_URL", "http://acsf-venice-guard-engine:8600").rstrip("/")
        self.data = os.environ.get("DATA_DIR", "/data")
        self.sock = os.environ.get("GATE_SOCKET", "/run/acsf/gate.sock")
        self.tcp = os.environ.get("GATE_TCP", "")
        self.selftest_on_start = os.environ.get("SELFTEST_ON_START", "1") == "1"


class ModelState:
    def __init__(self, spec: dict):
        self.spec = spec
        self.selftest: dict = {"state": "pending", "steps": []}
        self.paused: dict | None = None
        self.last: dict | None = None
        self.catalog: dict | None = None
        self.origins: set[str] = set()
        self.passes = 0
        self.alerts = 0

    @property
    def ready(self) -> bool:
        return self.selftest["state"] == "pass" and self.paused is None


class GuardError(Exception):
    def __init__(self, status: int, message: str, pause: bool = False, stage: str = ""):
        super().__init__(message)
        self.status, self.message, self.pause, self.stage = status, message, pause, stage


def fmt_age(seconds: float) -> str:
    s = int(max(0, seconds))
    return f"{s}s" if s < 90 else f"{s // 60}m"


class Gate:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        os.makedirs(cfg.data, exist_ok=True)
        self.ev = EvidenceLog(os.path.join(cfg.data, "evidence.jsonl"))
        self.state_path = os.path.join(cfg.data, "state.json")
        self.models = {n: ModelState(s) for n, s in cfg.models.items()}
        self.recent: deque = deque(maxlen=60)
        self.selftest_meta: dict = {"state": "pending", "negatives": [], "started": None, "finished": None}
        self.http: ClientSession | None = None
        self._selftest_lock = asyncio.Lock()
        self._load_state()

    # ---- persistence ---------------------------------------------------
    def _load_state(self):
        try:
            st = json.loads(_read(self.state_path))
        except (FileNotFoundError, ValueError):
            return
        for name, p in (st.get("paused") or {}).items():
            if name in self.models:
                self.models[name].paused = p

    def _save_state(self):
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"paused": {n: m.paused for n, m in self.models.items() if m.paused}}, f)
        os.replace(tmp, self.state_path)

    def event(self, ev: dict):
        rec = self.ev.append(ev)
        self.recent.appendleft(rec)
        return rec

    def pause(self, name: str, reason: str, stage: str, request_id: str | None):
        m = self.models[name]
        if m.paused:
            return
        m.paused = {"reason": reason, "stage": stage, "since": time.time(), "request_id": request_id}
        m.alerts += 1
        self._save_state()
        self.event({"type": "gate.paused", "level": "alert", "model": name, "stage": stage,
                    "reason": reason, "request_id": request_id})

    # ---- auth & scrub --------------------------------------------------
    def profile_for(self, request: web.Request) -> str | None:
        auth = request.headers.get("Authorization", "")
        tok = auth[7:].strip() if auth.startswith("Bearer ") else ""
        for name, t in self.cfg.tokens.items():
            if tok and hmac.compare_digest(tok, t):
                return name
        return None

    @staticmethod
    def strip_footers(messages: list) -> int:
        n = 0
        for msg in messages:
            if not isinstance(msg, dict) or msg.get("role") != "assistant":
                continue
            c = msg.get("content")
            if isinstance(c, str) and FOOTER_MARK in c:
                msg["content"] = FOOTER_RE.sub("", c)
                n += 1
            elif isinstance(c, list):
                for part in c:
                    if isinstance(part, dict) and part.get("type") == "text" and FOOTER_MARK in str(part.get("text", "")):
                        part["text"] = FOOTER_RE.sub("", part["text"])
                        n += 1
        return n

    def scrub(self, headers, body: dict) -> tuple[str, dict, dict]:
        for h in headers:
            if E2EE_HEADER.match(h):
                raise GuardError(400, f"E2EE header {h} is not allowed; this Guard is TEE-only", stage="policy")
        name = body.get("model")
        if isinstance(name, str) and "/" in name:
            name = name.split("/", 1)[1]
        if name not in self.models:
            raise GuardError(403, f"model {body.get('model')!r} is not on the ACSF allowlist "
                                  f"(allowed: {', '.join(self.models)})", stage="policy")
        spec = self.cfg.models[name]
        msgs = body.get("messages")
        if not isinstance(msgs, list) or not msgs:
            raise GuardError(400, "messages must be a non-empty list", stage="policy")
        images = 0
        for msg in msgs:
            c = msg.get("content") if isinstance(msg, dict) else None
            if isinstance(c, list):
                images += sum(1 for p in c if isinstance(p, dict) and p.get("type") in ("image_url", "input_image"))
        if images and not spec["vision"]:
            vis = ", ".join(n for n, s in self.cfg.models.items() if s["vision"])
            raise GuardError(400, f"{spec['label']} cannot read images" +
                             (f"; use a vision model ({vis})" if vis else "; no allowlisted model can read images"),
                             stage="policy")
        tools_removed = 0
        if not spec.get("tools", True):
            # OpenCode attaches its tool list to every request. For a chat-only
            # model the Gate removes those definitions (less data leaves the
            # machine; the footer says so). Earlier tool calls in the history
            # cannot be removed without changing the conversation, so those
            # are refused.
            if any(isinstance(x, dict) and (x.get("role") in ("tool", "function") or x.get("tool_calls")
                                            or x.get("function_call")) for x in msgs):
                raise GuardError(400, f"{spec['label']} is chat-only and this chat already contains tool calls. "
                                      f"Start a new chat for it, or use a tool model "
                                      f"({', '.join(n for n, s in self.cfg.models.items() if s.get('tools', True))})",
                                 stage="policy")
            tools_removed = len(body.get("tools") or []) + len(body.get("functions") or [])
        out = copy.deepcopy(body)
        blocked_removed = []
        if spec.get("tools", True) and isinstance(out.get("tools"), list):
            # Second layer behind the OpenCode lockdown: the model is never told these
            # tools exist, so it cannot try them (Code Mode's fetch got past webfetch once).
            keep = []
            for t in out["tools"]:
                n = ((t or {}).get("function") or {}).get("name") or (t or {}).get("name") or ""
                (blocked_removed if n in BLOCKED_TOOLS else keep).append(t if n not in BLOCKED_TOOLS else n)
            out["tools"] = keep
        if not spec.get("tools", True):
            for k in ("tools", "tool_choice", "functions", "function_call", "parallel_tool_calls"):
                out.pop(k, None)
        effort_removed = None
        if not spec.get("reasoning", True):
            # OpenChamber shows an effort picker for every model. Models without
            # reasoning would ignore it or reject it; the footer says it was removed.
            for k in ("reasoning_effort", "reasoning", "thinking"):
                if k in out:
                    v = out.pop(k)
                    effort_removed = effort_removed or (v.get("effort") if isinstance(v, dict) else v) or k
        stripped = self.strip_footers(out["messages"])
        for k in ("venice_parameters", "character_slug"):
            out.pop(k, None)
        out["venice_parameters"] = dict(self.cfg.venice_parameters)
        out["model"] = spec["venice"]
        meta = {"n_messages": len(msgs), "n_tools": len(body.get("tools") or []), "n_images": images,
                "footers_stripped": stripped, "stream": body.get("stream") is True, "tools_removed": tools_removed,
                "effort_removed": effort_removed,
                "blocked_removed": blocked_removed}
        return name, out, meta

    # ---- engine / auditor calls ----------------------------------------
    async def engine_post(self, path: str, payload: dict, timeout: float) -> dict:
        assert self.http
        async with self.http.post(f"{self.cfg.engine}{path}", json=payload,
                                  timeout=ClientTimeout(total=timeout)) as r:
            return await r.json()

    async def auditor_get(self, path: str, params: dict | None = None) -> tuple[int, dict]:
        assert self.http
        async with self.http.get(f"{self.cfg.auditor}{path}", params=params or {},
                                 headers={"Authorization": f"Bearer {self.cfg.hop}"},
                                 timeout=ClientTimeout(total=30)) as r:
            try:
                return r.status, await r.json(content_type=None)
            except ValueError:
                return r.status, {}

    async def attest(self, name: str) -> dict:
        spec = self.cfg.models[name]
        try:
            a = await self.engine_post("/attest", {"model": spec["venice"]}, timeout=120)
        except Exception as e:  # noqa: BLE001
            raise GuardError(502, f"attestation engine unreachable: {e}", pause=True, stage="attestation")
        if not a.get("ok"):
            raise GuardError(502, f"attestation FAILED for {spec['label']}: {a.get('reason')}", pause=True,
                             stage="attestation")
        age = time.time() - a["attestedAt"] / 1000
        if age > self.cfg.window + 5:
            raise GuardError(502, f"attestation is {fmt_age(age)} old, over the {self.cfg.window // 60}m limit",
                             pause=True, stage="attestation")
        a["age_s"] = int(age)
        return a

    async def verify_receipt(self, name: str, request_id: str | None, att: dict | None = None) -> dict:
        spec = self.cfg.models[name]
        if not request_id:
            return {"verdict": "fail", "stage": "receipt", "reason": "reply carried no completion id"}
        try:
            r = await self.engine_post("/receipt", {"model": spec["venice"], "requestId": request_id},
                                       timeout=self.cfg.receipt_wait)
        except asyncio.TimeoutError:
            return {"verdict": "fail", "stage": "receipt", "reason": f"no receipt within {self.cfg.receipt_wait}s"}
        except Exception as e:  # noqa: BLE001
            return {"verdict": "fail", "stage": "receipt", "reason": f"engine unreachable: {e}"}
        # Independent cross-check: the Auditor recovered the signer itself, in separate code,
        # and compared it with enclave keys it found bound into TDX quotes on its own.
        try:
            st, aud = await self.auditor_get("/audit/receipt", {"request_id": request_id})
        except Exception as e:  # noqa: BLE001
            st, aud = 0, {"error": str(e)}
        r["auditor"] = {k: aud.get(k) for k in ("seen", "signer_ok", "signer", "kind", "reason")}
        if r.get("verdict") == "pass":
            if st != 200 or not aud.get("seen"):
                r.update(verdict="fail", stage="cross-check", reason="Auditor never saw this signature")
            elif not aud.get("signer_ok"):
                r.update(verdict="fail", stage="cross-check", reason=f"Auditor: {aud.get('reason')}")
            elif (aud.get("signer") or "").lower() != (r.get("signer") or "").lower():
                r.update(verdict="fail", stage="cross-check", reason="engine and Auditor recovered different signers")
        return r

    # ---- footer --------------------------------------------------------
    def footer(self, name: str, att: dict | None, rc: dict | None, paused: bool, meta: dict | None = None) -> str:
        spec = self.cfg.models[name]
        if rc and rc.get("verdict") == "pass" and att:
            gpu = f" + {att.get('gpuCount')} GPU" if att.get("gpuVerified") else ""
            signer = rc.get("signer") or "?"
            short = f"{signer[:6]}…{signer[-4:]}" if len(signer) > 12 else signer
            kind = "ACI receipt" if str(rc.get("proofKind", "")).startswith("ACI") else "enclave signature"
            where = " · ".join(x for x in (rc.get("provider"), rc.get("upstreamModel")) if x)
            mode = "" if spec.get("tools", True) else (
                f" | chat only ({(meta or {}).get('tools_removed')} tool definitions removed)"
                if (meta or {}).get("tools_removed") else " | chat only")
            if (meta or {}).get("blocked_removed"):
                mode += f" | blocked tools hidden: {', '.join(meta['blocked_removed'])}"
            if (meta or {}).get("effort_removed"):
                mode += f" | effort '{meta['effort_removed']}' ignored (no reasoning)"
            return (f"{FOOTER_MARK} PASS | {spec['label']} | TEE attested {fmt_age(att['age_s'])} ago "
                    f"(TDX {att.get('dcapStatus') or att.get('verificationLevel')}{gpu}) | reply signed by "
                    f"enclave key {short} ({kind}), checked twice | {where or 'provider ?'}{mode} | no E2EE")
        why = (rc or {}).get("reason") or "verification incomplete"
        stage = (rc or {}).get("stage") or "?"
        tail = "model PAUSED; run: acsf-venice-guard resume " + name if paused else ""
        return f"{FOOTER_MARK} ALERT | {spec['label']} | {stage}: {why} | {tail}".rstrip(" |")

    # ---- the request path ----------------------------------------------
    def err(self, status: int, message: str) -> web.Response:
        return web.json_response({"error": {"message": f"ACSF Guard: {message}", "type": "acsf_guard",
                                            "code": status}}, status=status)

    async def chat(self, request: web.Request) -> web.StreamResponse:
        profile = self.profile_for(request)
        if profile is None:
            self.event({"type": "gate.blocked", "level": "warn", "reason": "bad or missing profile token",
                        "path": request.path})
            return self.err(401, "missing or wrong Guard token")
        try:
            body = await request.json()
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self.err(400, "body is not JSON")
        return await self.run_chat(profile, request, body, internal=False)

    async def run_chat(self, profile: str, request: web.Request | None, body: dict, internal: bool,
                       selftest: bool = False):
        t0 = time.time()
        name = None
        meta: dict = {}
        att = rc = None
        request_id = None
        try:
            name, out, meta = self.scrub(request.headers if request is not None else {}, body)
            m = self.models[name]
            if not selftest:
                if m.paused:
                    raise GuardError(423, f"{m.spec['label']} is PAUSED ({m.paused['stage']}: {m.paused['reason']}). "
                                          f"Review the evidence, then run: acsf-venice-guard resume {name}",
                                     stage="paused")
                if m.selftest["state"] != "pass":
                    raise GuardError(503, f"{m.spec['label']} has not passed the self-test "
                                          f"({m.selftest['state']}). Run: acsf-venice-guard selftest", stage="selftest")
            att = await self.attest(name)
            assert self.http
            upstream = await self.http.post(
                f"{self.cfg.auditor}/api/v1/chat/completions", json=out,
                headers={"Authorization": f"Bearer {self.cfg.hop}"},
                timeout=ClientTimeout(total=None, sock_connect=20, sock_read=600))
        except GuardError as e:
            return await self._fail_before_send(profile, name, meta, e, t0, internal, selftest)
        except Exception as e:  # noqa: BLE001
            return await self._fail_before_send(profile, name, meta,
                                                GuardError(502, f"could not reach the Auditor: {e}", stage="transport"),
                                                t0, internal, selftest)

        if upstream.status != 200:
            text = (await upstream.read()).decode("utf-8", "replace")[:600]
            upstream.release()
            try:
                msg = json.loads(text).get("error", {}).get("message") or text
            except (ValueError, AttributeError):
                msg = text
            e = GuardError(upstream.status, f"Venice/Auditor returned HTTP {upstream.status}: {msg}", stage="upstream-http")
            return await self._fail_before_send(profile, name, meta, e, t0, internal, selftest)

        if meta["stream"] and not internal:
            return await self._stream(profile, name, meta, att, upstream, request, t0, selftest)

        raw = await upstream.read()
        upstream.release()
        try:
            data = self._collect_sse(raw) if meta["stream"] else json.loads(raw)
        except ValueError:
            e = GuardError(502, "Venice reply was not JSON", stage="upstream-http")
            return await self._fail_before_send(profile, name, meta, e, t0, internal, selftest)
        request_id = data.get("id")
        rc = await self.verify_receipt(name, request_id, att)
        paused = self._settle(profile, name, meta, att, rc, request_id, t0, selftest)
        data["model"] = name
        foot = self.footer(name, att, rc, paused, meta)
        try:
            msg = data["choices"][0]["message"]
            msg["content"] = ((msg.get("content") or "") + "\n\n" + foot).lstrip("\n")
        except (KeyError, IndexError, TypeError):
            pass
        if internal:
            return data, att, rc
        return web.json_response(data)

    async def _fail_before_send(self, profile, name, meta, e: GuardError, t0, internal, selftest):
        level = "alert" if e.pause else "warn"
        if e.pause and name and not selftest:
            self.pause(name, e.message, e.stage, None)
        self.event({"type": "gate.request", "level": level, "profile": profile, "model": name,
                    "verdict": "blocked", "stage": e.stage, "reason": e.message, "http": e.status,
                    "ms": int((time.time() - t0) * 1000), **{k: meta.get(k) for k in ("n_messages", "n_tools", "n_images", "stream")},
                    "selftest": selftest})
        if internal:
            return None, None, {"verdict": "fail", "stage": e.stage, "reason": e.message}
        return self.err(e.status, e.message)

    def _settle(self, profile, name, meta, att, rc, request_id, t0, selftest) -> bool:
        m = self.models[name]
        ok = rc.get("verdict") == "pass"
        if ok:
            m.passes += 1
            where = " · ".join(x for x in (rc.get("provider"), rc.get("upstreamModel")) if x)
            if where:
                m.origins.add(where)
        elif not selftest:
            self.pause(name, rc.get("reason") or "verification failed", rc.get("stage") or "receipt", request_id)
        m.last = {"at": time.time(), "verdict": "pass" if ok else "fail", "request_id": request_id,
                  "reason": None if ok else rc.get("reason"), "stage": None if ok else rc.get("stage"),
                  "provider": rc.get("provider"), "upstream_model": rc.get("upstreamModel"),
                  "signer": rc.get("signer"), "proof": rc.get("proofKind"),
                  "attested_age_s": att.get("age_s") if att else None}
        self.event({"type": "gate.request", "level": "info" if ok else "alert", "profile": profile, "model": name,
                    "venice_model": self.cfg.models[name]["venice"], "request_id": request_id,
                    "verdict": "pass" if ok else "fail", "ms": int((time.time() - t0) * 1000),
                    **{k: meta.get(k) for k in ("n_messages", "n_tools", "n_images", "stream", "footers_stripped", "tools_removed", "effort_removed", "blocked_removed")},
                    "attestation": {k: att.get(k) for k in ("verificationLevel", "dcapStatus", "gpuVerified",
                                                             "gpuCount", "age_s")} if att else None,
                    "proof": {k: rc.get(k) for k in ("proofKind", "signatureKind", "provider", "upstreamModel",
                                                      "signer", "attestedAddress", "auditor", "stage", "reason")},
                    "selftest": selftest})
        return (not ok) and not selftest

    @staticmethod
    def _collect_sse(raw: bytes) -> dict:
        """Turn a streamed reply into one normal reply (used by the self-test,
        which streams exactly like OpenCode does)."""
        rid, content, calls = None, [], {}
        for line in raw.decode("utf-8", "replace").splitlines():
            if not line.startswith("data:"):
                continue
            p = line[5:].strip()
            if p == "[DONE]" or not p:
                continue
            o = json.loads(p)
            rid = rid or o.get("id")
            for c in o.get("choices") or []:
                d = c.get("delta") or {}
                if d.get("content"):
                    content.append(d["content"])
                for tc in d.get("tool_calls") or []:
                    slot = calls.setdefault(tc.get("index", 0), {"id": tc.get("id"), "type": "function",
                                                                  "function": {"name": "", "arguments": ""}})
                    f = tc.get("function") or {}
                    slot["function"]["name"] += f.get("name") or ""
                    slot["function"]["arguments"] += f.get("arguments") or ""
        if rid is None:
            raise ValueError("no chunks")
        msg = {"role": "assistant", "content": "".join(content)}
        if calls:
            msg["tool_calls"] = [calls[k] for k in sorted(calls)]
        return {"id": rid, "object": "chat.completion", "choices": [{"index": 0, "message": msg}]}

    async def _stream(self, profile, name, meta, att, upstream, request, t0, selftest):
        resp = web.StreamResponse(status=200, headers={"Content-Type": "text/event-stream",
                                                       "Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
        await resp.prepare(request)
        held: list[bytes] = []
        holding = False
        request_id = None
        template = None
        client_gone = False

        async def send(b: bytes):
            nonlocal client_gone
            if client_gone:
                return
            try:
                await resp.write(b)
            except (ConnectionResetError, RuntimeError):
                client_gone = True

        try:
            async for line in upstream.content:
                s = line.decode("utf-8", "replace").rstrip("\r\n")
                if s.startswith("data:"):
                    payload = s[5:].strip()
                    if payload == "[DONE]":
                        holding = True
                        held.append(b"data: [DONE]\n\n")
                        continue
                    try:
                        obj = json.loads(payload)
                    except ValueError:
                        if holding:
                            held.append(line)
                        else:
                            await send(line)
                        continue
                    request_id = request_id or obj.get("id")
                    if "model" in obj:
                        obj["model"] = name
                    if template is None:
                        template = {"id": obj.get("id"), "object": "chat.completion.chunk",
                                    "created": obj.get("created", int(time.time())), "model": name}
                    choices = obj.get("choices") or []
                    # Hold everything from the finishing chunk on, so the verdict
                    # footer can be inserted before the stream is closed.
                    finishing = any(isinstance(c, dict) and c.get("finish_reason") for c in choices)
                    usage_only = not choices and obj.get("usage")
                    if finishing or usage_only:
                        holding = True
                    out = f"data: {json.dumps(obj, separators=(',', ':'))}\n\n".encode()
                    if holding:
                        held.append(out)
                    else:
                        await send(out)
                elif s == "":
                    continue
                else:
                    if holding:
                        held.append(line)
                    else:
                        await send(line)
        finally:
            upstream.release()

        rc = await self.verify_receipt(name, request_id, att)
        paused = self._settle(profile, name, meta, att, rc, request_id, t0, selftest)
        foot = self.footer(name, att, rc, paused, meta)
        chunk = dict(template or {"id": request_id, "object": "chat.completion.chunk",
                                  "created": int(time.time()), "model": name})
        chunk["choices"] = [{"index": 0, "delta": {"content": "\n\n" + foot}, "finish_reason": None}]
        await send(f"data: {json.dumps(chunk, separators=(',', ':'))}\n\n".encode())
        if not any(b.startswith(b"data: [DONE]") for b in held):
            held.append(b"data: [DONE]\n\n")
        for b in held:
            await send(b)
        if not client_gone:
            try:
                await resp.write_eof()
            except (ConnectionResetError, RuntimeError):
                pass
        return resp

    # ---- self-test -----------------------------------------------------
    async def selftest(self, only: str | None = None) -> dict:
        async with self._selftest_lock:
            return await self._selftest(only)

    async def _selftest(self, only: str | None) -> dict:
        """Three phases, all of which must pass before a model is offered to OpenCode.

        1. catalog + attestation per model (records a fresh attestation at the Auditor)
        2. refusal tests: every forbidden request must be blocked, for the right reason
        3. a real tool-call round trip per model, with a verified receipt
        """
        self.selftest_meta = {"state": "running", "negatives": [], "started": time.time(), "finished": None}
        self.event({"type": "gate.selftest.started", "level": "info", "only": only})
        try:
            st, cat = await self.auditor_get("/api/v1/models")
            catalog = {m["id"]: m for m in cat.get("data", [])} if st == 200 else {}
            cat_err = None if st == 200 else f"model catalog HTTP {st}"
        except Exception as e:  # noqa: BLE001
            catalog, cat_err = {}, f"model catalog unreachable: {e}"
        todo = [n for n in self.models if not only or n == only]
        alive: list[str] = []
        for name in todo:
            m = self.models[name]
            m.selftest = {"state": "running", "steps": [], "at": time.time()}
            if await self._phase1(m, name, catalog.get(m.spec["venice"]), cat_err):
                alive.append(name)
        negatives = await self._negative_tests()
        self.selftest_meta["negatives"] = negatives
        neg_ok = all(t["ok"] for t in negatives)
        for name in todo:
            m = self.models[name]
            steps = m.selftest["steps"]
            ok = name in alive
            steps.append({"step": f"guard refusal tests ({sum(t['ok'] for t in negatives)}/{len(negatives)})",
                          "ok": neg_ok, "detail": "" if neg_ok else "; ".join(t["name"] for t in negatives if not t["ok"])})
            ok = ok and neg_ok
            if ok:
                ok = await self._phase3(m, name)
            m.selftest["state"] = "pass" if ok else "fail"
            self.event({"type": "gate.selftest.model", "level": "info" if ok else "alert", "model": name,
                        "result": m.selftest["state"], "steps": steps})
        done = [m.selftest["state"] for m in self.models.values()]
        overall = "pass" if all(s == "pass" for s in done) else ("partial" if "pass" in done else "fail")
        self.selftest_meta.update(state=overall, finished=time.time())
        self.event({"type": "gate.selftest.finished", "level": "info" if overall == "pass" else "alert",
                    "result": overall, "models": {n: m.selftest["state"] for n, m in self.models.items()}})
        return self.status_json()

    @staticmethod
    def _step(m: ModelState, label: str, ok, detail="") -> bool:
        m.selftest["steps"].append({"step": label, "ok": bool(ok), "detail": str(detail)})
        return bool(ok)

    async def _phase1(self, m: ModelState, name: str, entry: dict | None, cat_err: str | None) -> bool:
        spec = m.spec
        if not self._step(m, "listed by Venice", entry is not None, cat_err or ("" if entry else "not in /models")):
            return False
        ms = entry.get("model_spec") or {}
        caps = ms.get("capabilities") or {}
        m.catalog = {"context": ms.get("availableContextTokens"), "output": ms.get("maxCompletionTokens"),
                     "capabilities": caps, "offline": ms.get("offline"), "privacy": ms.get("privacy")}
        tee = caps.get("supportsE2EE") is True or caps.get("supportsTeeAttestation") is True
        if not self._step(m, "TEE capable (catalog)", tee,
                          json.dumps({k: v for k, v in caps.items() if "E2EE" in k or "Tee" in k})):
            return False
        if spec.get("tools", True) and not self._step(m, "function calling (catalog)",
                                                      caps.get("supportsFunctionCalling") is True,
                                                      f"supportsFunctionCalling={caps.get('supportsFunctionCalling')}"):
            return False
        if ms.get("offline"):
            return self._step(m, "online", False, "Venice marks this model offline")
        if spec["vision"] and caps.get("supportsVision") is not True:
            self._step(m, "vision (note)", True, f"catalog says supportsVision={caps.get('supportsVision')}")
        try:
            a = await self.attest(name)
            return self._step(m, "attestation (TDX + Intel DCAP + NVIDIA GPU)", True,
                              f"{a.get('verificationLevel')} {a.get('dcapStatus')} GPU x{a.get('gpuCount')}")
        except GuardError as e:
            return self._step(m, "attestation (TDX + Intel DCAP + NVIDIA GPU)", False, e.message)

    async def _phase3(self, m: ModelState, name: str) -> bool:
        if m.spec.get("tools", True):
            body = {"model": name, "stream": True, "max_tokens": 300, "tool_choice": "auto",
                    "messages": [{"role": "user", "content": "Call the get_time tool now. Do not answer in text."}],
                    "tools": [{"type": "function", "function": {
                        "name": "get_time", "description": "Returns the current time.",
                        "parameters": {"type": "object", "properties": {}, "additionalProperties": False}}}]}
        else:
            # Streamed, with a tool list attached, exactly like OpenCode sends it.
            body = {"model": name, "stream": True, "max_tokens": 20,
                    "messages": [{"role": "user", "content": "Reply with exactly: OK"}],
                    "tools": [{"type": "function", "function": {"name": "get_time", "parameters": {"type": "object"}}}]}
        data, att, rc = await self.run_chat("selftest", None, body, internal=True, selftest=True)
        msg = ((data or {}).get("choices") or [{}])[0].get("message", {}) if data else {}
        if m.spec.get("tools", True):
            calls = msg.get("tool_calls") or []
            ok = self._step(m, "tool call round trip", any(c.get("function", {}).get("name") == "get_time" for c in calls),
                            f"{len(calls)} tool call(s)" if data else (rc or {}).get("reason", ""))
        else:
            text = FOOTER_RE.sub("", msg.get("content") or "").strip()
            ok = self._step(m, "chat round trip (chat-only model)", bool(text),
                            f"{len(text)} chars" if data else (rc or {}).get("reason", ""))
        if data is not None:
            rc = rc or {}
            ok = self._step(m, "reply signed by attested enclave key + Auditor agrees", rc.get("verdict") == "pass",
                            rc.get("reason") or f"{rc.get('proofKind')} {rc.get('signer')} "
                                                f"{rc.get('provider')} {rc.get('upstreamModel')}") and ok
        return ok

    async def _negative_tests(self) -> list[dict]:
        """Each of these must be refused. None of them may ever reach Venice."""
        results = []
        assert self.http
        any_model = next(iter(self.cfg.models.values()))["venice"]
        good_vp = dict(self.cfg.venice_parameters)

        async def expect_block(name, headers, body, path="/api/v1/chat/completions", method="POST", why=""):
            try:
                async with self.http.request(method, f"{self.cfg.auditor}{path}", json=body, headers=headers,
                                             timeout=ClientTimeout(total=15)) as r:
                    txt = await r.text()
                    ok = r.status in (401, 403, 404, 405) and "ACSF Auditor blocked" in txt and why in txt
                    results.append({"name": name, "ok": ok, "detail": f"HTTP {r.status}" + ("" if ok else f": {txt[:160]}")})
            except Exception as e:  # noqa: BLE001
                results.append({"name": name, "ok": False, "detail": f"error {e}"})

        hop = {"Authorization": f"Bearer {self.cfg.hop}", "X-ACSF-Selftest": "1"}
        base = {"model": any_model, "messages": [{"role": "user", "content": "selftest"}], "max_tokens": 1}
        await expect_block("auditor refuses a request with no token", {"X-ACSF-Selftest": "1"},
                           {**base, "venice_parameters": good_vp}, why="only the gate")
        await expect_block("auditor refuses enable_e2ee=true", hop, {**base, "venice_parameters": {**good_vp, "enable_e2ee": True}},
                           why="enable_e2ee must be false")
        await expect_block("auditor refuses missing venice_parameters", hop, base, why="venice_parameters missing")
        await expect_block("auditor refuses E2EE headers", {**hop, "X-Venice-TEE-Client-Pub-Key": "04" + "ab" * 64},
                           {**base, "venice_parameters": good_vp}, why="E2EE header")
        await expect_block("auditor refuses a non-allowlisted model", hop,
                           {**base, "model": "llama-3.3-70b", "venice_parameters": good_vp}, why="not on the allowlist")
        await expect_block("auditor refuses web search", hop, {**base, "venice_parameters": {**good_vp, "enable_web_search": "on"}},
                           why="enable_web_search")
        await expect_block("auditor refuses gate fetching attestations", hop, None,
                           path=f"/api/v1/tee/attestation?model={any_model}&nonce={'0' * 64}", method="GET",
                           why="only the engine")
        await expect_block("auditor refuses other Venice endpoints", hop, None, path="/api/v1/image/generate", why="not an allowed endpoint")
        # CONNECT to a host that is not on the verification allowlist.
        try:
            host, port = self.cfg.auditor_connect.rsplit(":", 1)
            r, w = await asyncio.wait_for(asyncio.open_connection(host, int(port)), 5)
            w.write(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nX-ACSF-Selftest: 1\r\n\r\n")
            await w.drain()
            line = await asyncio.wait_for(r.readline(), 5)
            w.close()
            results.append({"name": "egress proxy refuses a non-allowlisted host", "ok": b" 200 " not in line,
                            "detail": line.decode(errors="replace").strip()})
        except Exception as e:  # noqa: BLE001
            results.append({"name": "egress proxy refuses a non-allowlisted host", "ok": False, "detail": f"error {e}"})
        chat_only = [s["venice"] for s in self.cfg.models.values() if not s.get("tools", True)]
        if chat_only:
            await expect_block("auditor refuses tools on a chat-only model", hop,
                               {**base, "model": chat_only[0], "venice_parameters": good_vp,
                                "tools": [{"type": "function", "function": {"name": "x", "parameters": {"type": "object"}}}]},
                               why="chat-only")
        co = next((n for n, s in self.cfg.models.items() if not s.get("tools", True)), None)
        if co:
            _, o2, _ = self.scrub({}, {"model": co, "messages": [{"role": "user", "content": "x"}], "tool_choice": "auto",
                                       "tools": [{"type": "function", "function": {"name": "x", "parameters": {"type": "object"}}}]})
            gone = not any(k in o2 for k in ("tools", "tool_choice", "functions", "function_call"))
            results.append({"name": "gate removes tool definitions for a chat-only model", "ok": gone,
                            "detail": "" if gone else "tools still present"})
        extra = [("gate refuses tool history on a chat-only model", {},
                  {"model": co, "messages": [{"role": "user", "content": "x"},
                                             {"role": "tool", "tool_call_id": "1", "content": "y"}]})] if co else []
        # The Gate's own scrubber.
        for label, hdrs, body in extra + [
            ("gate refuses E2EE headers", {"X-Venice-TEE-Signing-Algo": "ecdsa"}, {"model": next(iter(self.models)), "messages": [{"role": "user", "content": "x"}]}),
            ("gate refuses a non-allowlisted model", {}, {"model": "e2ee-deepseek-v4-flash", "messages": [{"role": "user", "content": "x"}]}),
            ("gate refuses a raw Venice id", {}, {"model": any_model, "messages": [{"role": "user", "content": "x"}]}),
        ]:
            try:
                self.scrub(hdrs, body)
                results.append({"name": label, "ok": False, "detail": "was accepted"})
            except GuardError as e:
                results.append({"name": label, "ok": True, "detail": e.message[:80]})
        _, out, _ = self.scrub({}, {"model": next(iter(self.models)), "messages": [{"role": "user", "content": "x"}],
                                    "venice_parameters": {"enable_e2ee": True, "enable_web_search": "on"},
                                    "character_slug": "venice"})
        results.append({"name": "gate overwrites client venice_parameters",
                        "ok": out["venice_parameters"] == self.cfg.venice_parameters and "character_slug" not in out,
                        "detail": json.dumps(out["venice_parameters"])[:80]})
        return results

    # ---- status --------------------------------------------------------
    def status_json(self) -> dict:
        now = time.time()
        models = {}
        for n, m in self.models.items():
            models[n] = {"label": m.spec["label"], "venice": m.spec["venice"], "vision": m.spec["vision"],
                         "tools": m.spec.get("tools", True),
                         "ready": m.ready, "selftest": m.selftest, "paused": m.paused, "last": m.last,
                         "catalog": m.catalog, "origins": sorted(m.origins), "passes": m.passes, "alerts": m.alerts}
        ready = [n for n, m in self.models.items() if m.ready]
        return {"version": VERSION, "time": now, "ready_models": ready,
                "overall": "READY" if len(ready) == len(self.models) else ("DEGRADED" if ready else "NOT READY"),
                "selftest": self.selftest_meta, "models": models,
                "log_integrity": {"ok": self.ev.startup_integrity[0], "detail": self.ev.startup_integrity[1]},
                "profiles": sorted(self.cfg.tokens)}

    async def h_status(self, request):
        return web.json_response(self.status_json())

    async def h_models(self, request):
        if self.profile_for(request) is None:
            return self.err(401, "missing or wrong Guard token")
        return web.json_response({"object": "list", "data": [
            {"id": n, "object": "model", "owned_by": "acsf-venice-guard", "name": m.spec["label"]}
            for n, m in self.models.items() if m.ready]})

    async def h_selftest(self, request):
        if self.profile_for(request) is None:
            return self.err(401, "missing or wrong Guard token")
        only = request.query.get("model")
        return web.json_response(await self.selftest(only))

    async def h_resume(self, request):
        if self.profile_for(request) is None:
            return self.err(401, "missing or wrong Guard token")
        name = request.query.get("model", "")
        if name not in self.models:
            return self.err(404, f"unknown model {name!r}")
        m = self.models[name]
        was = m.paused
        m.paused = None
        self._save_state()
        self.event({"type": "gate.resumed", "level": "info", "model": name,
                    "was_paused_for": (was or {}).get("reason")})
        return web.json_response({"model": name, "resumed": was is not None})

    async def h_page(self, request):
        s = self.status_json()
        e = html.escape
        color = {"READY": "#1a7f37", "DEGRADED": "#9a6700", "NOT READY": "#cf222e"}[s["overall"]]
        rows = []
        for n, m in s["models"].items():
            st = "PAUSED" if m["paused"] else ("ready" if m["ready"] else m["selftest"]["state"])
            last = m["last"] or {}
            rows.append(
                f"<tr><td><b>{e(m['label'])}</b><br><code>{e(n)}</code> &rarr; <code>{e(m['venice'])}</code></td>"
                f"<td class='{e(st.lower())}'>{e(st)}</td>"
                f"<td>{e(last.get('verdict') or '-')} {e(fmt_age(time.time() - last['at']) + ' ago') if last else ''}"
                f"<br><small>{e(last.get('reason') or '')}{e(' signer ' + last['signer']) if last.get('signer') else ''}</small></td>"
                f"<td>{'<br>'.join(e(o) for o in m['origins']) or '-'}</td>"
                f"<td>{m['passes']} / {m['alerts']}</td>"
                f"<td><small>{'<br>'.join(('&#10003; ' if x['ok'] else '&#10007; ') + e(x['step']) + ' <i>' + e(str(x['detail'])[:90]) + '</i>' for x in m['selftest'].get('steps', []))}</small>"
                + (f"<br><b>Paused:</b> {e(m['paused']['reason'])}<br><code>acsf-venice-guard resume {e(n)}</code>" if m["paused"] else "")
                + "</td></tr>")
        negs = "".join(f"<li>{'&#10003;' if t['ok'] else '&#10007;'} {e(t['name'])} <small>({e(t['detail'])})</small></li>"
                       for t in s["selftest"].get("negatives", []))
        evs = []
        for rec in list(self.recent)[:40]:
            ev = rec["event"]
            evs.append(f"<tr class='{e(ev.get('level', ''))}'><td>{time.strftime('%H:%M:%S', time.localtime(rec['ts']))}</td>"
                       f"<td>{e(ev.get('type', ''))}</td><td>{e(str(ev.get('model') or ''))}</td>"
                       f"<td>{e(str(ev.get('verdict') or ev.get('result') or ''))}</td>"
                       f"<td><small>{e(str(ev.get('reason') or ''))[:160]}</small></td></tr>")
        page = f"""<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="5">
<title>ACSF Venice Guard</title><style>
body{{font:14px system-ui,sans-serif;margin:24px;max-width:1200px;color:#1f2328}}
h1{{font-size:20px}} .badge{{color:#fff;background:{color};padding:4px 10px;border-radius:6px}}
table{{border-collapse:collapse;width:100%;margin:12px 0}} td,th{{border-bottom:1px solid #d0d7de;padding:6px;text-align:left;vertical-align:top}}
.ready,.pass{{color:#1a7f37;font-weight:600}} .paused,.fail,.alert td{{color:#cf222e;font-weight:600}} .warn td{{color:#9a6700}}
code{{background:#f6f8fa;padding:1px 4px;border-radius:4px}}</style></head><body>
<h1>ACSF Venice Guard <span class="badge">{e(s['overall'])}</span></h1>
<p>TEE-only. End-to-end encryption permanently disabled. Auto-refreshes every 5 s. Evidence log integrity:
<b>{'intact' if s['log_integrity']['ok'] else 'BROKEN'}</b> ({e(s['log_integrity']['detail'])}).</p>
<table><tr><th>Model</th><th>State</th><th>Last reply</th><th>Provider · model seen</th><th>Pass / alerts</th><th>Self-test</th></tr>{''.join(rows)}</table>
<h2 style="font-size:16px">Guard refusal tests ({e(s['selftest']['state'])})</h2><ul>{negs or '<li>not run yet</li>'}</ul>
<h2 style="font-size:16px">Recent events (no message content is ever recorded)</h2>
<table><tr><th>Time</th><th>Event</th><th>Model</th><th>Result</th><th>Detail</th></tr>{''.join(evs)}</table>
</body></html>"""
        return web.Response(text=page, content_type="text/html")

    async def h_fallback(self, request):
        return self.err(404, f"{request.method} {request.path} is not a Guard endpoint")


async def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s gate %(levelname)s %(message)s")
    cfg = Config()
    g = Gate(cfg)
    g.http = ClientSession(timeout=ClientTimeout(total=None, sock_connect=20))
    app = web.Application(client_max_size=64 * 1024 * 1024)
    app.router.add_post("/v1/chat/completions", g.chat)
    app.router.add_get("/v1/models", g.h_models)
    app.router.add_get("/guard/status.json", g.h_status)
    app.router.add_get("/guard/", g.h_page)
    app.router.add_get("/", lambda r: web.HTTPFound("/guard/"))
    app.router.add_post("/guard/selftest", g.h_selftest)
    app.router.add_post("/guard/resume", g.h_resume)
    app.router.add_route("*", "/{tail:.*}", g.h_fallback)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    if cfg.sock:
        os.makedirs(os.path.dirname(cfg.sock), exist_ok=True)
        if os.path.exists(cfg.sock):
            os.unlink(cfg.sock)
        await web.UnixSite(runner, cfg.sock).start()
        os.chmod(cfg.sock, 0o600)
    if cfg.tcp:
        h, p = cfg.tcp.rsplit(":", 1)
        await web.TCPSite(runner, h, int(p)).start()
    g.event({"type": "gate.started", "level": "info", "version": VERSION, "models": list(cfg.models),
             "profiles": sorted(cfg.tokens), "log_integrity_ok": g.ev.startup_integrity[0],
             "paused": [n for n, m in g.models.items() if m.paused]})
    if not g.ev.startup_integrity[0]:
        log.error("evidence log integrity failure at startup: %s", g.ev.startup_integrity[1])
    log.info("gate up (socket %s, tcp %s)", cfg.sock, cfg.tcp)
    if cfg.selftest_on_start:
        for _ in range(60):
            try:
                async with g.http.get(f"{cfg.engine}/healthz", timeout=ClientTimeout(total=3)) as r:
                    if r.status == 200:
                        break
            except Exception:  # noqa: BLE001
                pass
            await asyncio.sleep(2)
        asyncio.create_task(g.selftest())
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    await stop.wait()
    g.event({"type": "gate.stopped", "level": "info"})
    await runner.cleanup()


if __name__ == "__main__":
    asyncio.run(main())
