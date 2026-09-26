"""Append-only, hash-chained JSONL evidence log.

Each line is {"seq", "ts", "prev", "event", "hash"} where
hash = sha256(prev_hash + canonical_json({"seq","ts","prev","event"})).

Changing, deleting or reordering any line breaks every hash after it, which
`verify()` (and `acsf-venice-guard verify-log`) detects. The log never holds
prompt text, replies, tool arguments or keys: callers pass metadata only, and
`append()` refuses a small set of field names that would suggest content.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time

GENESIS = "0" * 64
_FORBIDDEN = {"messages", "content", "prompt", "text", "arguments", "tool_calls", "api_key", "authorization"}


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + _canon(body)).encode()).hexdigest()


def _check_no_content(obj, path="event"):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() in _FORBIDDEN:
                raise ValueError(f"refusing to log content-like field {path}.{k}")
            _check_no_content(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _check_no_content(v, f"{path}[{i}]")


def verify(path: str) -> tuple[bool, int, str]:
    """Return (ok, lines_checked, message)."""
    if not os.path.exists(path):
        return True, 0, "no log yet"
    prev = GENESIS
    n = 0
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return False, n, f"line {lineno}: not valid JSON"
            body = {k: rec.get(k) for k in ("seq", "ts", "prev", "event")}
            if rec.get("prev") != prev:
                return False, n, f"line {lineno}: chain broken (prev hash does not match line {lineno - 1})"
            if rec.get("seq") != n:
                return False, n, f"line {lineno}: sequence number {rec.get('seq')} out of order (expected {n})"
            if _hash(prev, body) != rec.get("hash"):
                return False, n, f"line {lineno}: contents were changed after writing (hash mismatch)"
            prev = rec["hash"]
            n += 1
    return True, n, f"{n} lines verified, chain intact"


class EvidenceLog:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        ok, n, msg = verify(path)
        self.startup_integrity = (ok, msg)
        self._seq, self._prev = 0, GENESIS
        if os.path.exists(path):
            last = None
            with open(path, encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        last = line
            if last:
                rec = json.loads(last)
                self._seq, self._prev = rec["seq"] + 1, rec["hash"]
        if not ok:
            # Don't overwrite evidence. Start a fresh, separately named chain and
            # record why, so the broken file is kept for inspection.
            broken = f"{path}.broken-{int(time.time())}"
            os.rename(path, broken)
            self._seq, self._prev = 0, GENESIS
            self.append({"type": "log.integrity_failure", "level": "alert",
                         "detail": msg, "preserved_as": os.path.basename(broken)})

    def append(self, event: dict) -> dict:
        _check_no_content(event)
        with self._lock:
            body = {"seq": self._seq, "ts": round(time.time(), 3), "prev": self._prev, "event": event}
            rec = dict(body, hash=_hash(self._prev, body))
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(_canon(rec) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self._seq += 1
            self._prev = rec["hash"]
            return rec
