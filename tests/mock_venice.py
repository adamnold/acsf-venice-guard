"""A fake api.venice.ai for local tests. Never used in production.

Produces structurally valid TDX quotes (correct tee type, nonce and signing
address bound into REPORTDATA) so the Auditor's independent checks can be
exercised. The quotes are not signed by Intel, so the real engine's DCAP check
must reject them; that is itself one of the tests.

Behaviour switches (env MOCK_MODE, comma separated):
  debug_td        set the TD debug bit
  wrong_nonce     put a different nonce in REPORTDATA
  gateway_sig     signature made by the gateway (signature_kind "gateway")
  wrong_signer    signature made by a key that is not in the attestation
  replay          every signature request returns the same signed text
  gateway_on_stream  streamed replies get a gateway signature (what Venice did
                  for GLM 5.3 Flash on 2026-09-26)
"""

import hashlib
import json
import os
import secrets
import sys
import time

from aiohttp import web

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "auditor"))
from keccak import keccak256  # noqa: E402
from secp256k1 import _sign_for_tests, address_of  # noqa: E402

MODES = set(filter(None, os.environ.get("MOCK_MODE", "").split(",")))
PRIV = secrets.randbelow(2**255) + 1
PUB, ADDR_HEX = address_of(PRIV)
ADDR = bytes.fromhex(ADDR_HEX[2:])
OTHER = secrets.randbelow(2**255) + 1
FIXED_TEXT = secrets.token_hex(32) + ":" + secrets.token_hex(32)
SEEN = {"chat": [], "attest": 0, "sig": 0}
STREAMED = set()


def quote(nonce_hex: str) -> str:
    q = bytearray(48 + 584 + 16)
    q[0:2] = (4).to_bytes(2, "little")
    q[4:8] = (0x81).to_bytes(4, "little")
    if "debug_td" in MODES:
        q[48 + 120] |= 1
    rd = bytearray(64)
    rd[0:20] = ADDR
    n = bytes.fromhex(nonce_hex)
    rd[32:64] = secrets.token_bytes(32) if "wrong_nonce" in MODES else n
    q[48 + 520:48 + 584] = rd
    return q.hex()


async def models(request):
    def m(i, vision, tools=True):
        return {"id": i, "object": "model", "type": "text", "owned_by": "venice.ai",
                "model_spec": {"availableContextTokens": 1000000, "maxCompletionTokens": 32768, "privacy": "private",
                               "offline": False, "capabilities": {"supportsE2EE": True, "supportsFunctionCalling": tools,
                                                                  "supportsVision": vision}}}
    return web.json_response({"object": "list", "data": [
        m("e2ee-glm-5-3-p", False), m("e2ee-gemma-4-26b-a4b-uncensored-p", False, False),
        m("e2ee-qwen-2-5-7b-p", False, False), m("llama-3.3-70b", False)]})


async def attestation(request):
    SEEN["attest"] += 1
    nonce = request.query["nonce"]
    return web.json_response({"verified": True, "nonce": nonce, "model": request.query["model"],
                              "tee_provider": "mock", "signing_key": PUB, "intel_quote": quote(nonce),
                              "nvidia_payload": json.dumps({"nonce": nonce, "evidence_list": []})})


async def signature(request):
    SEEN["sig"] += 1
    text = FIXED_TEXT if "replay" in MODES else secrets.token_hex(32) + ":" + secrets.token_hex(32)
    key = OTHER if "wrong_signer" in MODES else PRIV
    sig = _sign_for_tests(text, key, secrets.randbelow(2**255) + 1)
    signer = address_of(key)[1]
    if "gateway_on_stream" in MODES and request.query["request_id"] in STREAMED:
        key = OTHER
        signer = address_of(key)[1]
        sig = _sign_for_tests(text, key, secrets.randbelow(2**255) + 1)
        return web.json_response({"model": request.query["model"], "requested_request_id": request.query["request_id"],
                                  "text": text, "signature": sig, "signing_address": signer, "signing_algo": "ecdsa",
                                  "tee_provider": "mock", "upstream_model": "mock/model", "signature_kind": "gateway"})
    return web.json_response({"model": request.query["model"], "requested_request_id": request.query["request_id"],
                              "text": text, "signature": sig, "signing_address": signer, "signing_algo": "ecdsa",
                              "tee_provider": "mock", "upstream_model": "mock/model",
                              "signature_kind": "gateway" if "gateway_sig" in MODES else "provider_tee"})


async def chat(request):
    body = await request.json()
    SEEN["chat"].append({"headers": dict(request.headers), "body": body})
    cid = "chatcmpl-" + secrets.token_hex(6)
    tools = body.get("tools")
    if not body.get("stream"):
        msg = {"role": "assistant", "content": None if tools else "Hello from mock."}
        if tools:
            msg["tool_calls"] = [{"id": "call_1", "type": "function",
                                  "function": {"name": tools[0]["function"]["name"], "arguments": "{}"}}]
        return web.json_response({"id": cid, "object": "chat.completion", "created": int(time.time()),
                                  "model": body["model"], "choices": [{"index": 0, "message": msg,
                                  "finish_reason": "tool_calls" if tools else "stop"}]})
    STREAMED.add(cid)
    resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
    await resp.prepare(request)
    def ch(delta, fin=None):
        return ("data: " + json.dumps({"id": cid, "object": "chat.completion.chunk", "created": 1,
                                       "model": body["model"], "choices": [{"index": 0, "delta": delta,
                                                                            "finish_reason": fin}]}) + "\n\n").encode()
    await resp.write(ch({"role": "assistant", "content": ""}))
    if tools:
        await resp.write(ch({"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                                             "function": {"name": tools[0]["function"]["name"], "arguments": ""}}]}))
        await resp.write(ch({"tool_calls": [{"index": 0, "function": {"arguments": "{}"}}]}))
        await resp.write(ch({}, "tool_calls"))
    else:
        for w in ["Hello", " from", " mock."]:
            await resp.write(ch({"content": w}))
        await resp.write(ch({}, "stop"))
    await resp.write(("data: " + json.dumps({"id": cid, "object": "chat.completion.chunk", "choices": [],
                                             "usage": {"prompt_tokens": 3, "completion_tokens": 3}}) + "\n\n").encode())
    await resp.write(b"data: [DONE]\n\n")
    await resp.write_eof()
    return resp


async def set_mode(request):
    MODES.clear()
    MODES.update(filter(None, (await request.text()).split(",")))
    return web.json_response(sorted(MODES))


async def seen(request):
    return web.json_response(SEEN)


app = web.Application()
app.router.add_get("/api/v1/models", models)
app.router.add_get("/api/v1/tee/attestation", attestation)
app.router.add_get("/api/v1/tee/signature", signature)
app.router.add_post("/api/v1/chat/completions", chat)
app.router.add_get("/_seen", seen)
app.router.add_post("/_mode", set_mode)
if __name__ == "__main__":
    web.run_app(app, host="127.0.0.1", port=int(os.environ.get("PORT", "18000")), access_log=None)
