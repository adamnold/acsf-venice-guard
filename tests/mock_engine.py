"""Stand-in for the verification engine in local tests only.

It fetches attestations and receipts *through the Auditor* exactly as the real
engine does (so the Auditor's checks run), but replaces Intel DCAP / NVIDIA /
receipt-signature verification, which cannot pass against a mock Venice, with
canned results. It does recover the reply signer (with the Auditor's pure-Python
code, since this is only a stand-in) and compare it with the attested key.
MOCK_ENGINE=fail_attest forces an attestation failure.
"""

import json
import os
import secrets
import sys
import time

from aiohttp import ClientSession, web

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "auditor"))
from secp256k1 import recover_address  # noqa: E402
from tdx import eth_address  # noqa: E402

AUD = os.environ.get("AUDITOR_URL", "http://127.0.0.1:18700")
HOP = open(os.environ["HOP_ENGINE_FILE"]).read().strip()
MODE = os.environ.get("MOCK_ENGINE", "")
CACHE: dict = {}
ADDRS: dict = {}
SEEN_TEXTS: dict = {}


async def attest(request):
    b = await request.json()
    m = b["model"]
    if m in CACHE and time.time() - CACHE[m] < 600:
        created = CACHE[m]
    else:
        body = None
        async with ClientSession() as s:
            async with s.get(f"{AUD}/api/v1/tee/attestation", params={"model": m, "nonce": secrets.token_hex(32)},
                             headers={"Authorization": f"Bearer {HOP}"}) as r:
                if r.status != 200 or MODE == "fail_attest":
                    return web.json_response({"ok": False, "model": m, "reason": f"auditor HTTP {r.status}: {(await r.text())[:200]}" if r.status != 200 else "mock DCAP failure"})
                body = await r.json(content_type=None)
        ADDRS[m] = "0x" + eth_address(body["signing_key"]).hex()
        created = CACHE[m] = time.time()
    return web.json_response({"ok": True, "model": m, "attestedAt": created * 1000, "verificationLevel": "dcap",
                              "dcapStatus": "UpToDate", "gpuVerified": True, "gpuCount": 8, "debugMode": False,
                              "signingAddress": ADDRS.get(m)})


async def receipt(request):
    b = await request.json()
    async with ClientSession() as s:
        async with s.get(f"{AUD}/api/v1/tee/signature", params={"model": b["model"], "request_id": b["requestId"]},
                         headers={"Authorization": f"Bearer {HOP}"}) as r:
            sig = await r.json(content_type=None)
    info = {"proofKind": f"enclave signature ({sig.get('signature_kind')})", "provider": sig.get("tee_provider"),
            "upstreamModel": sig.get("upstream_model"), "signatureKind": sig.get("signature_kind")}
    def fail(why):
        return web.json_response({**info, "verdict": "fail", "stage": "receipt", "reason": why})
    if sig.get("signature_kind") == "gateway":
        return fail("signed by Venice's gateway, not by the enclave")
    signer = recover_address(sig["text"], sig["signature"])
    info["signer"] = signer
    if signer != ADDRS.get(b["model"]):
        return fail(f"reply signed by {signer}, but the attested enclave key is {ADDRS.get(b['model'])}")
    prior = SEEN_TEXTS.get(sig["text"])
    if prior and prior != b["requestId"]:
        return fail(f"signature reused (first seen on {prior})")
    SEEN_TEXTS[sig["text"]] = b["requestId"]
    return web.json_response({**info, "verdict": "pass", "attestedAddress": signer})


async def reset(request):
    CACHE.clear()
    ADDRS.clear()
    return web.json_response({"ok": True})


async def health(request):
    return web.json_response({"ok": True})


app = web.Application()
app.router.add_post("/attest", attest)
app.router.add_post("/receipt", receipt)
app.router.add_get("/healthz", health)
app.router.add_post("/_reset", reset)
if __name__ == "__main__":
    web.run_app(app, host="127.0.0.1", port=int(os.environ.get("PORT", "18600")), access_log=None)
