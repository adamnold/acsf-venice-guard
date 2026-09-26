#!/usr/bin/env python3
"""ACSF Venice Guard desktop alerts.

Follows the Gate and Auditor evidence logs and raises a KDE notification for
every alert-level event (a paused model, a refused request, a denied outbound
connection, a failed self-test, a broken log chain) and for self-test results.
Standard library only; runs on the host as a systemd user service.
"""

import json
import os
import shutil
import subprocess
import time

BASE = os.path.expanduser("~/.local/share/acsf-venice-guard")
FILES = [os.path.join(BASE, "gate", "evidence.jsonl"), os.path.join(BASE, "auditor", "auditor-evidence.jsonl")]
NOTIFY = shutil.which("notify-send")
_last: dict = {}


def notify(title: str, body: str, critical: bool):
    key = (title, body[:60])
    if time.time() - _last.get(key, 0) < 10:
        return
    _last[key] = time.time()
    if not NOTIFY:
        print(f"[notify] {title}: {body}", flush=True)
        return
    args = [NOTIFY, "-a", "ACSF Venice Guard", "-u", "critical" if critical else "normal",
            "-i", "security-low" if critical else "security-high", title, body[:500]]
    subprocess.run(args, check=False, timeout=10)


def describe(ev: dict):
    t = ev.get("type", "")
    lvl = ev.get("level")
    model = ev.get("model") or ""
    if t == "gate.selftest.finished":
        models = ev.get("models") or {}
        ok = [m for m, s in models.items() if s == "pass"]
        bad = [m for m, s in models.items() if s != "pass"]
        if ev.get("result") == "pass":
            return f"Self-test passed: {len(ok)}/{len(models)} models ready", "All checks passed. TEE-only, no E2EE.", False
        return "Self-test did NOT fully pass", f"Ready: {', '.join(ok) or 'none'}. Failed: {', '.join(bad)}. Open the status page.", True
    if lvl != "alert":
        return None
    if t == "gate.paused":
        return f"Model paused: {model}", f"{ev.get('stage')}: {ev.get('reason')}\nResume only after review: acsf-venice-guard resume {model}", True
    if t == "gate.request":
        return f"Verification failed: {model}", f"{ev.get('stage') or (ev.get('proof') or {}).get('stage') or 'receipt'}: {ev.get('reason') or (ev.get('proof') or {}).get('reason') or 'see acsf-venice-guard status'}", True
    if t == "auditor.blocked":
        return "Auditor blocked a request", f"{ev.get('caller')} {ev.get('path')}: {ev.get('reason')}", True
    if t == "auditor.connect_denied":
        return "Auditor blocked an outbound connection", f"{ev.get('host')}: {ev.get('reason')}", True
    if t == "auditor.attestation":
        return f"Attestation rejected: {model}", str(ev.get("reason")), True
    if t == "log.integrity_failure":
        return "Evidence log integrity failure", f"{ev.get('detail')} (kept as {ev.get('preserved_as')})", True
    if t == "gate.selftest.model":
        failed = [s["step"] for s in ev.get("steps", []) if not s.get("ok")]
        return f"Self-test failed: {model}", "Failed step: " + ", ".join(failed), True
    return f"Guard alert: {t}", json.dumps(ev)[:300], True


def main():
    handles = {}
    while True:
        for path in FILES:
            try:
                st = os.stat(path)
            except FileNotFoundError:
                handles.pop(path, None)
                continue
            h = handles.get(path)
            if h is None or h[1] != st.st_ino or st.st_size < h[0].tell():
                f = open(path, encoding="utf-8")
                if h is None:
                    f.seek(0, os.SEEK_END)  # only new events after start-up
                handles[path] = h = (f, st.st_ino)
            for line in h[0]:
                try:
                    ev = json.loads(line)["event"]
                except (ValueError, KeyError):
                    continue
                d = describe(ev)
                if d:
                    notify(*d)
        time.sleep(1)


if __name__ == "__main__":
    notify("ACSF Venice Guard alerts are on", "You'll be notified here if any check fails.", False)
    main()
