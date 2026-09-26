"""secp256k1 public-key recovery for Ethereum personal_sign (EIP-191), pure Python.

Deliberately independent of the engine's @noble/secp256k1, so the Auditor's
"who signed this reply" check shares no code with the thing it audits.
Verification only: no private keys are ever handled here.
"""

from __future__ import annotations

import re

from keccak import keccak256

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
_SIG_RE = re.compile(r"^(0x)?[0-9a-fA-F]{130}$")


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return x, (lam * (a[0] - x) - a[1]) % P


def _mul(k: int, pt):
    out = None
    while k:
        if k & 1:
            out = _add(out, pt)
        pt = _add(pt, pt)
        k >>= 1
    return out


def personal_digest(text: str) -> bytes:
    msg = text.encode("utf-8")
    return keccak256(b"\x19Ethereum Signed Message:\n" + str(len(msg)).encode() + msg)


def recover_address(text: str, signature_hex: str) -> str:
    """Return the 0x-prefixed lowercase Ethereum address that signed `text`."""
    if not isinstance(signature_hex, str) or not _SIG_RE.match(signature_hex):
        raise ValueError("signature must be 65 bytes of hex")
    s_hex = signature_hex[2:] if signature_hex.startswith("0x") else signature_hex
    r = int(s_hex[0:64], 16)
    s = int(s_hex[64:128], 16)
    v = int(s_hex[128:130], 16)
    if v >= 27:
        v -= 27
    if v not in (0, 1):
        raise ValueError(f"unsupported recovery id {v}")
    if not (0 < r < N and 0 < s < N):
        raise ValueError("signature values out of range")
    alpha = (pow(r, 3, P) + 7) % P
    y = pow(alpha, (P + 1) // 4, P)
    if y * y % P != alpha:
        raise ValueError("signature r is not on the curve")
    if y & 1 != v:
        y = P - y
    z = int.from_bytes(personal_digest(text), "big")
    rinv = pow(r, -1, N)
    q = _add(_mul(s * rinv % N, (r, y)), _mul((-z * rinv) % N, G))
    if q is None:
        raise ValueError("recovered point at infinity")
    pub = q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
    return "0x" + keccak256(pub)[12:].hex()


def _sign_for_tests(text: str, priv: int, k: int) -> str:
    """Test helper only (mock Venice). Never used by the Guard itself."""
    z = int.from_bytes(personal_digest(text), "big")
    R = _mul(k, G)
    r = R[0] % N
    s = pow(k, -1, N) * (z + r * priv) % N
    v = R[1] & 1
    if s > N // 2:
        s, v = N - s, v ^ 1
    return "0x" + r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex() + format(27 + v, "02x")


def address_of(priv: int) -> tuple[str, str]:
    """Test helper only: (uncompressed pubkey hex with 04 prefix, address)."""
    Q = _mul(priv, G)
    pub = Q[0].to_bytes(32, "big") + Q[1].to_bytes(32, "big")
    return "04" + pub.hex(), "0x" + keccak256(pub)[12:].hex()
