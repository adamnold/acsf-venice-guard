"""Independent checks on a Venice TEE attestation response.

This is the Auditor's own, deliberately small, second opinion. It does NOT do
DCAP (Intel certificate chain) or NVIDIA GPU verification; the engine does
those. What it checks, from first principles, is the part that ties the
evidence to *this* request:

  1. The response echoes the nonce we sent and names the model we asked about.
  2. Venice did not itself report a failed verification.
  3. The quote parses as Intel TDX (tee type 0x81).
  4. The TD is not in debug mode.
  5. Our nonce (raw or SHA-256) sits in REPORTDATA bytes 32..63.
  6. The signing key's Ethereum address sits in REPORTDATA bytes 0..19.

A failure of any of these blocks the model at the Auditor, regardless of what
the engine concluded.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re

from keccak import keccak256

TDX_TEE_TYPE = 0x81
BODY = 48
TD_ATTR_OFF = BODY + 120
REPORT_DATA_OFF = BODY + 520
MIN_LEN = REPORT_DATA_OFF + 64

_HEX = re.compile(r"^[0-9a-fA-F]+$")


def _decode_quote(q: str) -> bytes:
    v = q[2:] if q.startswith("0x") else q
    if len(v) % 2 == 0 and _HEX.match(v):
        return bytes.fromhex(v)
    v = v.replace("-", "+").replace("_", "/")
    v += "=" * (-len(v) % 4)
    try:
        return base64.b64decode(v, validate=True)
    except (binascii.Error, ValueError) as e:
        raise ValueError("quote is neither hex nor base64") from e


def eth_address(pubkey_hex: str) -> bytes:
    h = pubkey_hex[2:] if pubkey_hex.startswith("0x") else pubkey_hex
    if len(h) == 128:
        h = "04" + h
    if len(h) != 130 or not h.startswith("04"):
        raise ValueError(f"not an uncompressed secp256k1 public key ({len(h)} hex chars)")
    return keccak256(bytes.fromhex(h[2:]))[12:]


def check_attestation(resp: dict, nonce_hex: str, model: str) -> list[str]:
    """Return a list of failures. Empty list means every check passed."""
    errors: list[str] = []
    nonce_hex = nonce_hex.lower()
    if not re.fullmatch(r"[0-9a-f]{64}", nonce_hex):
        return ["request nonce is not 32 bytes of hex"]
    nonce = bytes.fromhex(nonce_hex)

    got_nonce = str(resp.get("nonce", "")).lower().removeprefix("0x")
    if got_nonce != nonce_hex:
        errors.append("response nonce does not match the nonce sent")
    if resp.get("model") != model:
        errors.append(f"response names model {resp.get('model')!r}, expected {model!r}")
    if resp.get("verified") is False:
        errors.append("Venice reported its own verification failed")

    signing_key = resp.get("signing_key") or resp.get("signing_public_key")
    quote = resp.get("intel_quote")
    if not signing_key:
        errors.append("no signing key in response")
    if not quote:
        errors.append("no intel_quote in response")
        return errors

    try:
        qb = _decode_quote(quote)
    except ValueError as e:
        errors.append(str(e))
        return errors
    if len(qb) < MIN_LEN:
        errors.append(f"quote too short ({len(qb)} bytes)")
        return errors
    tee_type = int.from_bytes(qb[4:8], "little")
    if tee_type != TDX_TEE_TYPE:
        errors.append(f"not a TDX quote (tee type 0x{tee_type:x})")
        return errors

    if qb[TD_ATTR_OFF] & 0x01:
        errors.append("TD is in DEBUG mode")

    rd = qb[REPORT_DATA_OFF:REPORT_DATA_OFF + 64]
    in_report = rd[32:64]
    if not (hmac.compare_digest(in_report, nonce) or
            hmac.compare_digest(in_report, hashlib.sha256(nonce).digest())):
        errors.append("our nonce is not bound into the quote's REPORTDATA")

    if signing_key:
        try:
            if not hmac.compare_digest(rd[0:20], eth_address(signing_key)):
                errors.append("signing key is not bound into the quote's REPORTDATA")
        except ValueError as e:
            errors.append(f"signing key check failed: {e}")

    return errors


def read_upstream_event(signature_resp: dict) -> dict | None:
    """Pull the gateway's upstream.verified event from a receipt, as the Auditor sees it.

    Not authenticated here (the engine checks the receipt signature). The Gate
    requires the engine's authenticated view AND this independent reading to
    agree before a reply is marked PASS.
    """
    receipt = (signature_resp or {}).get("receipt") or {}
    log = receipt.get("event_log")
    if not isinstance(log, list):
        return None
    for ev in log:
        if isinstance(ev, dict) and ev.get("type") == "upstream.verified":
            return {
                "result": ev.get("result") if isinstance(ev.get("result"), str) else "unknown",
                "required": ev.get("required") is True,
                "origin": ev.get("url_origin") if isinstance(ev.get("url_origin"), str) else None,
            }
    return None
