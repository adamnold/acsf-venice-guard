"""End-to-end local test: real Gate + real Auditor, mock Venice + mock engine.

Run: python3 tests/run_local.py   (needs aiohttp)
"""

import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
T = tempfile.mkdtemp(prefix="acsf-test-")
procs = []
FAILS = []


def w(name, text):
    p = os.path.join(T, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)
    return p


def start(args, env, log):
    e = dict(os.environ, **env)
    p = subprocess.Popen(args, env=e, stdout=open(os.path.join(T, log), "w"), stderr=subprocess.STDOUT)
    procs.append(p)
    return p


def wait_port(url, secs=20):
    for _ in range(secs * 10):
        try:
            urllib.request.urlopen(url, timeout=1)
            return
        except urllib.error.HTTPError:
            return
        except Exception:  # noqa: BLE001
            time.sleep(0.1)
    raise SystemExit(f"timeout waiting for {url}")


def req(method, url, body=None, token=None, headers=None, raw=False):
    h = {"Content-Type": "application/json", **(headers or {})}
    if token:
        h["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(url, method=method, headers=h,
                               data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(r, timeout=90) as resp:
            data = resp.read().decode()
            return resp.status, data if raw else json.loads(data)
    except urllib.error.HTTPError as e:
        data = e.read().decode()
        try:
            return e.code, json.loads(data)
        except ValueError:
            return e.code, data


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


try:
    hop = {k: secrets.token_hex(32) for k in ("gate", "engine", "proxy")}
    for k, v in hop.items():
        w(f"secrets/hop-{k}", v)
    key = w("secrets/venice-api-key", "test-venice-key-" + secrets.token_hex(8))
    host_token = secrets.token_hex(32)
    w("tokens/host.token", host_token)
    models = os.path.join(ROOT, "config", "models.json")
    common = os.path.join(ROOT, "common")

    start([PY, os.path.join(ROOT, "tests", "mock_venice.py")], {"PORT": "18000"}, "venice.log")
    wait_port("http://127.0.0.1:18000/_seen")
    start([PY, os.path.join(ROOT, "auditor", "auditor.py")], {
        "PYTHONPATH": common, "VENICE_UPSTREAM": "http://127.0.0.1:18000", "ACSF_TEST_ALLOW_HTTP_UPSTREAM": "1",
        "VENICE_KEY_FILE": key, "HOP_GATE_FILE": f"{T}/secrets/hop-gate", "HOP_ENGINE_FILE": f"{T}/secrets/hop-engine",
        "HOP_PROXY_FILE": f"{T}/secrets/hop-proxy", "MODELS_FILE": models, "AUDITOR_LOG": f"{T}/auditor/evidence.jsonl",
        "LISTEN_HOST": "127.0.0.1", "PORT": "18700", "CONNECT_PORT": "18701"}, "auditor.log")
    start([PY, os.path.join(ROOT, "tests", "mock_engine.py")], {
        "PORT": "18600", "AUDITOR_URL": "http://127.0.0.1:18700", "HOP_ENGINE_FILE": f"{T}/secrets/hop-engine"}, "engine.log")
    wait_port("http://127.0.0.1:18700/x")
    wait_port("http://127.0.0.1:18600/healthz")
    start([PY, os.path.join(ROOT, "gate", "gate.py")], {
        "PYTHONPATH": common, "MODELS_FILE": models, "TOKENS_DIR": f"{T}/tokens", "HOP_GATE_FILE": f"{T}/secrets/hop-gate",
        "AUDITOR_URL": "http://127.0.0.1:18700", "AUDITOR_CONNECT": "127.0.0.1:18701", "ENGINE_URL": "http://127.0.0.1:18600",
        "DATA_DIR": f"{T}/gate", "GATE_SOCKET": "", "GATE_TCP": "127.0.0.1:18484", "SELFTEST_ON_START": "1"}, "gate.log")
    wait_port("http://127.0.0.1:18484/guard/status.json")
    G = "http://127.0.0.1:18484"

    for _ in range(100):
        s = req("GET", f"{G}/guard/status.json")[1]
        if s["selftest"]["state"] not in ("pending", "running"):
            break
        time.sleep(0.2)
    check("self-test passes for all 3 models (1 tool, 2 chat-only), streamed", s["overall"] == "READY", json.dumps(s["selftest"])[:400] + json.dumps({n: m["selftest"] for n, m in s["models"].items()})[:1500])
    check("all guard refusal tests pass", all(t["ok"] for t in s["selftest"]["negatives"]),
          [t for t in s["selftest"]["negatives"] if not t["ok"]])
    check("16 guard tests ran", len(s["selftest"]["negatives"]) == 16, len(s["selftest"]["negatives"]))

    st, m = req("GET", f"{G}/v1/models", token=host_token)
    check("/v1/models lists 3 friendly names", st == 200 and sorted(x["id"] for x in m["data"]) ==
          ["gemma-4-26b", "glm-5-3", "qwen-2-5-7b"], m)
    check("/v1/models needs the token", req("GET", f"{G}/v1/models")[0] == 401)

    # Non-stream chat with a planted old footer and hostile venice_parameters.
    body = {"model": "glm-5-3", "messages": [
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "earlier reply\n\n[ACSF Guard] PASS | old footer"},
        {"role": "user", "content": "again"}],
        "venice_parameters": {"enable_e2ee": True, "enable_web_search": "on"}, "character_slug": "venice"}
    st, r = req("POST", f"{G}/v1/chat/completions", body, token=host_token)
    content = r["choices"][0]["message"]["content"] if st == 200 else ""
    check("non-stream chat succeeds", st == 200, r)
    check("footer says PASS", "[ACSF Guard] PASS" in content, content)
    check("footer names the signing enclave key", "reply signed by enclave key 0x" in content and "checked twice" in content, content)
    check("reply model is the friendly name", st == 200 and r["model"] == "glm-5-3")
    seen = req("GET", "http://127.0.0.1:18000/_seen")[1]
    last = seen["chat"][-1]
    check("Venice got the real key, not a hop token", last["headers"].get("Authorization", "").startswith("Bearer test-venice-key-"))
    check("Venice got enable_e2ee=false", last["body"]["venice_parameters"]["enable_e2ee"] is False)
    check("Venice got web search off", last["body"]["venice_parameters"]["enable_web_search"] == "off")
    check("character_slug removed", "character_slug" not in last["body"])
    check("old footer stripped from history", "[ACSF Guard]" not in json.dumps(last["body"]["messages"]))
    check("Venice got the Venice model id", last["body"]["model"] == "e2ee-glm-5-3-p")
    check("no E2EE headers reached Venice", not any(k.lower().startswith("x-venice-tee") for k in last["headers"]))

    # Streaming chat.
    st, raw = req("POST", f"{G}/v1/chat/completions", {"model": "glm-5-3", "stream": True,
                  "messages": [{"role": "user", "content": "hi"}]}, token=host_token, raw=True)
    events = [ln[6:] for ln in raw.split("\n") if ln.startswith("data: ")]
    check("stream ends with [DONE]", events and events[-1] == "[DONE]", events[-3:])
    texts = []
    fin_idx = foot_idx = None
    for i, e in enumerate(events[:-1]):
        o = json.loads(e)
        for c in o.get("choices", []):
            if c.get("delta", {}).get("content"):
                texts.append(c["delta"]["content"])
                if "[ACSF Guard]" in c["delta"]["content"]:
                    foot_idx = i
            if c.get("finish_reason"):
                fin_idx = i
    check("stream footer PASS arrives before finish chunk", foot_idx is not None and fin_idx is not None and foot_idx < fin_idx,
          (foot_idx, fin_idx))
    check("stream text intact", "".join(texts).startswith("Hello from mock."), "".join(texts))

    # Policy refusals at the gate.
    st, r = req("POST", f"{G}/v1/chat/completions", {"model": "e2ee-deepseek-v4-flash", "messages": [{"role": "user", "content": "x"}]}, token=host_token)
    check("gate refuses non-allowlisted model", st == 403, st)
    st, r = req("POST", f"{G}/v1/chat/completions", {"model": "glm-5-3", "messages": [{"role": "user", "content": [
        {"type": "text", "text": "what is this"}, {"type": "image_url", "image_url": {"url": "data:image/png;base64,AA"}}]}]}, token=host_token)
    check("gate refuses images for non-vision model", st == 400, st)
    st, r = req("POST", f"{G}/v1/chat/completions", {"model": "glm-5-3", "messages": [{"role": "user", "content": "x"}]},
                token=host_token, headers={"X-Venice-TEE-Client-Pub-Key": "04ab"})
    check("gate refuses E2EE header", st == 400, st)
    st, r = req("POST", f"{G}/v1/chat/completions", {"model": "glm-5-3", "messages": [{"role": "user", "content": "x"}]}, token="wrong" * 10)
    check("gate refuses wrong token", st == 401, st)

    st, r = req("POST", f"{G}/v1/chat/completions", {"model": "gemma-4-26b", "messages": [{"role": "user", "content": "x"}],
                "tools": [{"type": "function", "function": {"name": "t", "parameters": {"type": "object"}}}]}, token=host_token)
    c = r["choices"][0]["message"]["content"] if st == 200 else ""
    check("chat-only model: OpenCode's tool list is removed, reply passes", st == 200 and "PASS" in c
          and "1 tool definitions removed" in c, (st, c))
    last = req("GET", "http://127.0.0.1:18000/_seen")[1]["chat"][-1]["body"]
    check("chat-only model: Venice received no tools", not any(k in last for k in ("tools", "tool_choice")), last.keys())
    st, r = req("POST", f"{G}/v1/chat/completions", {"model": "gemma-4-26b", "messages": [{"role": "user", "content": "x"},
                {"role": "assistant", "content": None, "tool_calls": [{"id": "1", "type": "function", "function": {"name": "t", "arguments": "{}"}}]},
                {"role": "tool", "tool_call_id": "1", "content": "y"}]}, token=host_token)
    check("chat-only model: chat with earlier tool calls is refused", st == 400 and "Start a new chat" in json.dumps(r), (st, r))
    st, r = req("POST", f"{G}/v1/chat/completions", {"model": "qwen-2-5-7b", "messages": [{"role": "user", "content": "hi"}]}, token=host_token)
    c = r["choices"][0]["message"]["content"] if st == 200 else ""
    check("chat-only model chats with PASS footer", "PASS" in c and "chat only" in c, (st, c))

    # Auditor directly: wrong/absent hop tokens.
    st, r = req("POST", "http://127.0.0.1:18700/api/v1/chat/completions", {"model": "e2ee-glm-5-3-p"}, token=host_token)
    check("auditor refuses the OpenCode token", st == 403, st)

    # Upstream failure => pause + alert footer.
    req("POST", "http://127.0.0.1:18000/_mode", None)
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18000/_mode", data=b"wrong_signer", method="POST"))
    st, r = req("POST", f"{G}/v1/chat/completions", {"model": "qwen-2-5-7b", "messages": [{"role": "user", "content": "x"}]}, token=host_token)
    c = r["choices"][0]["message"]["content"] if st == 200 else ""
    check("reply signed by a non-attested key => ALERT footer", "[ACSF Guard] ALERT" in c and "PAUSED" in c and "attested enclave key" in c, c)
    st, r = req("POST", f"{G}/v1/chat/completions", {"model": "qwen-2-5-7b", "messages": [{"role": "user", "content": "x"}]}, token=host_token)
    check("paused model refuses the next request (423)", st == 423, (st, r))
    st, m = req("GET", f"{G}/v1/models", token=host_token)
    check("paused model hidden from /v1/models", "qwen-2-5-7b" not in [x["id"] for x in m["data"]])
    other_ok = req("POST", f"{G}/v1/chat/completions", {"model": "gemma-4-26b", "messages": [{"role": "user", "content": "x"}]}, token=host_token)
    check("pause is per-model (gemma also fails now since signer bad)", "ALERT" in other_ok[1]["choices"][0]["message"]["content"])
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18000/_mode", data=b"", method="POST"))
    for mdl in ("qwen-2-5-7b", "gemma-4-26b"):
        st, r = req("POST", f"{G}/guard/resume?model={mdl}", None, token=host_token)
        check(f"resume {mdl}", st == 200 and r["resumed"], r)
    st, r = req("POST", f"{G}/v1/chat/completions", {"model": "qwen-2-5-7b", "messages": [{"role": "user", "content": "x"}]}, token=host_token)
    check("resumed model works again", st == 200 and "PASS" in r["choices"][0]["message"]["content"])

    # Bad attestation (debug TD) => Auditor rejects, gate blocks + pauses.
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18600/_reset", data=b"", method="POST"))
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18000/_mode", data=b"debug_td", method="POST"))
    chats_before = len(req("GET", "http://127.0.0.1:18000/_seen")[1]["chat"])
    st, r = req("POST", f"{G}/v1/chat/completions", {"model": "glm-5-3", "messages": [{"role": "user", "content": "x"}]}, token=host_token)
    chats_after = len(req("GET", "http://127.0.0.1:18000/_seen")[1]["chat"])
    check("debug-mode TEE => request refused", st == 502 and "DEBUG" in json.dumps(r), (st, r))
    check("debug-mode TEE => prompt never sent to Venice", chats_after == chats_before, (chats_before, chats_after))
    check("debug-mode TEE => model paused", req("GET", f"{G}/guard/status.json")[1]["models"]["glm-5-3"]["paused"] is not None)
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18600/_reset", data=b"", method="POST"))
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18000/_mode", data=b"wrong_nonce", method="POST"))
    req("POST", f"{G}/guard/resume?model=glm-5-3", None, token=host_token)
    st, r = req("POST", f"{G}/v1/chat/completions", {"model": "glm-5-3", "messages": [{"role": "user", "content": "x"}]}, token=host_token)
    check("replayed/wrong nonce => refused", st == 502 and "nonce" in json.dumps(r), (st, r))
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18000/_mode", data=b"", method="POST"))
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18600/_reset", data=b"", method="POST"))
    req("POST", f"{G}/guard/resume?model=glm-5-3", None, token=host_token)

    # Gateway-made signature and a replayed signature must both fail.
    for mode, want, mdl in (("gateway_sig", "gateway", "gemma-4-26b"), ("replay", "reused", "glm-5-3")):
        urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18000/_mode", data=mode.encode(), method="POST"))
        if mode == "replay":
            req("POST", f"{G}/v1/chat/completions", {"model": mdl, "messages": [{"role": "user", "content": "x"}]}, token=host_token)
        st, r = req("POST", f"{G}/v1/chat/completions", {"model": mdl, "messages": [{"role": "user", "content": "x"}]}, token=host_token)
        c = r["choices"][0]["message"]["content"] if st == 200 else ""
        check(f"{mode} => ALERT ({want})", "ALERT" in c and want in c, c)
        urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18000/_mode", data=b"", method="POST"))
        req("POST", f"{G}/guard/resume?model={mdl}", None, token=host_token)
    aud = open(f"{T}/auditor/evidence.jsonl").read()
    check("Auditor independently flagged the bad signer", "is not an enclave key this Auditor verified" in aud)

    # 0.1.5: blocked tool definitions are hidden from tool models; effort removed for non-reasoning models.
    tl = [{"type": "function", "function": {"name": n, "parameters": {"type": "object"}}}
          for n in ("read", "execute", "webfetch", "openchamber_web", "shell")]
    st, r = req("POST", f"{G}/v1/chat/completions", {"model": "glm-5-3", "messages": [{"role": "user", "content": "hi"}],
                                                      "tools": tl, "reasoning_effort": "high"}, token=host_token)
    last = req("GET", "http://127.0.0.1:18000/_seen")[1]["chat"][-1]["body"]
    sent = sorted(t["function"]["name"] for t in last.get("tools") or [])
    check("blocked tools (execute, webfetch, openchamber_web) never reach the model", st == 200 and sent == ["read", "shell"], sent)
    c = r["choices"][0]["message"]["content"] if st == 200 else ""
    check("footer names the hidden blocked tools", "blocked tools hidden: execute, webfetch, openchamber_web" in c, c[-300:])
    check("GLM 5.3 keeps its effort setting", last.get("reasoning_effort") == "high", last.get("reasoning_effort"))
    st, r = req("POST", f"{G}/v1/chat/completions", {"model": "qwen-2-5-7b", "messages": [{"role": "user", "content": "hi"}],
                                                      "reasoning_effort": "high"}, token=host_token)
    last = req("GET", "http://127.0.0.1:18000/_seen")[1]["chat"][-1]["body"]
    c = r["choices"][0]["message"]["content"] if st == 200 else ""
    check("effort removed for a model without reasoning", st == 200 and "reasoning_effort" not in last, last.keys())
    check("footer says the effort was ignored", "effort 'high' ignored (no reasoning)" in c, c[-300:])

    # Venice's Flash behaviour: good signature when not streamed, gateway when streamed.
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18000/_mode", data=b"gateway_on_stream", method="POST"))
    st, r = req("POST", f"{G}/guard/selftest", None, token=host_token)
    for _ in range(100):
        s2 = req("GET", f"{G}/guard/status.json")[1]
        if s2["selftest"]["state"] not in ("pending", "running"):
            break
        time.sleep(0.2)
    check("streamed self-test catches gateway-only signatures on streamed replies", s2["selftest"]["state"] == "fail"
          and all(not m["ready"] for m in s2["models"].values()), json.dumps(s2["selftest"])[:300])
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18000/_mode", data=b"", method="POST"))
    req("POST", f"{G}/guard/selftest", None, token=host_token)
    for _ in range(100):
        s2 = req("GET", f"{G}/guard/status.json")[1]
        if s2["selftest"]["state"] not in ("pending", "running"):
            break
        time.sleep(0.2)
    check("self-test passes again afterwards", s2["selftest"]["state"] == "pass", s2["selftest"]["state"])

    # Pause survives a Gate restart.
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18000/_mode", data=b"wrong_signer", method="POST"))
    req("POST", f"{G}/v1/chat/completions", {"model": "gemma-4-26b", "messages": [{"role": "user", "content": "x"}]}, token=host_token)
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18000/_mode", data=b"", method="POST"))
    state = json.load(open(f"{T}/gate/state.json"))
    check("pause is written to disk", "gemma-4-26b" in state["paused"])

    # Evidence logs.
    sys.path.insert(0, os.path.join(ROOT, "common"))
    import evidence  # noqa: E402
    for comp in ("gate", "auditor"):
        ok, n, msg = evidence.verify(f"{T}/{comp}/evidence.jsonl")
        check(f"{comp} evidence chain intact ({n} lines)", ok, msg)
    txt = open(f"{T}/gate/evidence.jsonl").read() + open(f"{T}/auditor/evidence.jsonl").read()
    check("no message text in any log", "hello from mock" not in txt.lower() and "earlier reply" not in txt and "again" not in txt)
    check("no API key in any log", "test-venice-key" not in txt)
    # Tamper test on a copy.
    cp = f"{T}/tamper.jsonl"
    lines = open(f"{T}/gate/evidence.jsonl").read().splitlines()
    lines[3] = lines[3].replace('"info"', '"INFO"', 1)
    open(cp, "w").write("\n".join(lines) + "\n")
    ok, n, msg = evidence.verify(cp)
    check("tampering with one log line is detected", not ok and "line 4" in msg, msg)
    # 0.1.5 lockdown: generated file passes its own check; the 0.1.4 file (no agent rules, no execute block) fails.
    lk = os.path.join(ROOT, "host", "lockdown.py")
    subprocess.run([PY, lk, "gen", models], stdout=open(f"{T}/lk.json", "w"), check=True)
    r = subprocess.run([PY, lk, "check", f"{T}/lk.json"], capture_output=True, text=True)
    check("new lockdown passes: every agent denies execute/web/gh/curl, asks for shell and edits", r.returncode == 0, r.stdout)
    d = json.load(open(f"{T}/lk.json"))
    check("lockdown sets web search to Off", d.get("websearch") is False)
    old = dict(d); old.pop("agents"); old.pop("websearch")
    old["permissions"] = old["permissions"][:1]
    old["experimental"] = {"policies": [p for p in d["experimental"]["policies"]
                                        if not p["resource"].startswith(("execute", "openchamber", "browser", "skill", "shell:gh", "shell:*curl", "shell:curl", "shell:git"))]}
    json.dump(old, open(f"{T}/old.json", "w"))
    r = subprocess.run([PY, lk, "check", f"{T}/old.json"], capture_output=True, text=True)
    check("0.1.4-style lockdown is caught (execute not denied)", r.returncode == 1 and "execute * -> ask" in r.stdout, r.stdout[:400])
    check("0.1.4-style lockdown is caught (web search not Off)", "websearch is not false" in r.stdout, r.stdout[:400])
    html_page = req("GET", f"{G}/guard/", raw=True)[1]
    check("status page renders", "ACSF Venice Guard" in html_page and "gemma-4-26b" in html_page)
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(5)
        except Exception:  # noqa: BLE001
            p.kill()
    if FAILS:
        print(f"\n{len(FAILS)} FAILED. Logs in {T}")
        for f in ("gate.log", "auditor.log", "engine.log"):
            print(f"--- {f}"); print(open(os.path.join(T, f)).read()[-3000:])
        sys.exit(1)
    print("\nALL PASSED")
    shutil.rmtree(T, ignore_errors=True)
