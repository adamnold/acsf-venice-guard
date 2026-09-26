#!/usr/bin/env python3
"""ACSF Venice Guard - OpenCode lockdown generator and checker.
  lockdown.py gen MODELS_JSON      print the lockdown file
  lockdown.py check FILE           prove every agent resolves the blocked tools to deny
"""
import fnmatch, json, re, sys

def generate(path):
    m = json.load(open(path))
    models = {}
    for x in m["models"]:
        models[x["name"]] = {"name": x["label"], "limit": {"context": x["context"], "output": x["output"]},
                             "capabilities": {"tools": x.get("tools", True), "input": ["text", "image"] if x["vision"] else ["text"],
                                              "output": ["text"]}}
    default = next(x["name"] for x in m["models"] if x.get("role") == "default")
    # 0.1.5: tools that reach the network or other sessions without going through the Guard.
    # execute = OpenCode Code Mode (its own fetch got past the webfetch block on 2026-09-26).
    HARD_DENY = ["execute", "webfetch", "websearch", "browser", "openchamber_web", "openchamber"]
    NET_SHELL = ["gh *", "*curl *", "curl *", "*wget *", "wget *", "ssh *", "scp *", "rsync *", "nc *", "ncat *",
                 "git push*", "git fetch*", "git pull*", "git clone*", "git remote*"]
    DENY_RULES = ([{"action": t, "resource": "*", "effect": "deny"} for t in HARD_DENY] +
                  [{"action": "skill", "resource": "report", "effect": "deny"}] +
                  [{"action": "shell", "resource": c, "effect": "deny"} for c in NET_SHELL])
    # Built-in agents default to allow, and agent rules are applied last, so they are
    # restated here: everything asks, local reads and OpenChamber's local memory/notify are allowed,
    # and the deny list is repeated last so nothing can win over it.
    AGENT_RULES = ([{"action": "*", "resource": "*", "effect": "ask"}] +
                   [{"action": t, "resource": "*", "effect": "allow"}
                    for t in ("read", "glob", "grep", "question", "openchamber_memory", "openchamber_notify")] +
                   [{"action": "external_directory", "resource": "*", "effect": "ask"}] + DENY_RULES)
    cfg = {
      "$schema": "https://opencode.ai/config.json",
      "providers": {"acsf-venice-guard": {
          "name": "ACSF Venice Guard", "package": "@opencode/ai/providers/openai-compatible",
          "settings": {"baseURL": "http://127.0.0.1:8484/v1",
                       "apiKey": "{file:~/.config/acsf-venice-guard/opencode-host.token}"},
          "models": models}},
      "model": f"acsf-venice-guard/{default}",
      "share": "disabled", "update": "disable", "websearch": False,
      "permissions": [{"action": "*", "resource": "*", "effect": "ask"}] + DENY_RULES,
      "agents": {a: {"permissions": AGENT_RULES} for a in ("build", "plan", "general", "explore")},
      "experimental": {"policies": [
          *[{"action": "permission", "resource": f"{t}:*", "effect": "deny"} for t in HARD_DENY],
          *[{"action": "permission", "resource": f"shell:{c}", "effect": "deny"} for c in NET_SHELL],
          {"action": "permission", "resource": "skill:report", "effect": "deny"},
          {"action": "provider.use", "resource": "*", "effect": "deny"},
          {"action": "provider.use", "resource": "acsf-venice-guard", "effect": "allow"},
          {"action": "permission", "resource": "webfetch:*", "effect": "deny"},
          {"action": "permission", "resource": "websearch:*", "effect": "deny"},
          {"action": "permission", "resource": "edit:*opencode.json*", "effect": "deny"},
          {"action": "permission", "resource": "edit:*/.opencode/*", "effect": "deny"},
          {"action": "permission", "resource": "edit:*acsf-venice-guard*", "effect": "deny"},
          {"action": "permission", "resource": "shell:sudo *", "effect": "deny"},
          {"action": "permission", "resource": "shell:rm -rf *", "effect": "deny"},
          {"action": "permission", "resource": "shell:*acsf-venice-guard*", "effect": "deny"},
          {"action": "permission", "resource": "shell:*secret-tool*", "effect": "deny"},
          {"action": "permission", "resource": "shell:podman *", "effect": "deny"},
          {"action": "permission", "resource": "shell:systemctl *", "effect": "deny"},
          {"action": "permission", "resource": "read:*acsf-venice-guard*", "effect": "deny"}]}}
    return cfg


def _load(path):
    t = open(path).read()
    t = re.sub(r"^\s*//.*$", "", t, flags=re.M)
    return json.loads(t)


def resolve(rules, action, resource):
    """OpenCode 2: the last matching rule wins; no match means ask."""
    eff = "ask"
    for r in rules:
        if fnmatch.fnmatchcase(action, r["action"]) and fnmatch.fnmatchcase(resource, r["resource"]):
            eff = r["effect"]
    return eff


def check(path):
    d = _load(path)
    probs = []
    pol = d.get("experimental", {}).get("policies", [])
    if [k for k in d if k in ("small_model", "provider", "tools")]:
        probs.append("keys OpenCode 2 rejects are present")
    if d.get("websearch") is not False:
        probs.append("websearch is not false")
    if not any(p["action"] == "provider.use" and p["resource"] == "*" and p["effect"] == "deny" for p in pol):
        probs.append("other providers are not denied")
    # Probes: (action, resource, required effect)
    probes = [(t, "*", "deny") for t in ("execute", "webfetch", "websearch", "browser", "openchamber_web", "openchamber")]
    probes += [("webfetch", "https://example.com", "deny"), ("skill", "report", "deny"),
               ("shell", "gh auth status", "deny"), ("shell", "curl https://example.com", "deny"),
               ("shell", "git push origin main", "deny"), ("shell", "date", "ask"),
               ("edit", "/home/x/guard-test/a.txt", "ask"), ("read", "/home/x/guard-test/a.txt", "allow")]
    glob_rules = d.get("permissions", [])
    for agent in ("build", "plan", "general", "explore"):
        rules = glob_rules + ((d.get("agents") or {}).get(agent) or {}).get("permissions", [])
        for a, r, want in probes:
            got = resolve(rules, a, r)
            hard = any(p["action"] == "permission" and fnmatch.fnmatchcase(f"{a}:{r}", p["resource"])
                       and p["effect"] == "deny" for p in pol)
            if hard:
                got = "deny"
            if got != want:
                probs.append(f"{agent}: {a} {r} -> {got}, must be {want}")
            if want == "deny" and not hard:
                probs.append(f"{a} {r} has no hard policy deny")
    for p in sorted(set(probs)):
        print(f"  FAIL {p}")
    if not probs:
        print(f"  OK   lockdown check: 4 agents x {len(probes)} probes, blocked tools denied, shell and edits ask")
    return not probs


if __name__ == "__main__":
    if sys.argv[1] == "gen":
        print(json.dumps(generate(sys.argv[2]), indent=2))
    elif sys.argv[1] == "check":
        sys.exit(0 if check(sys.argv[2]) else 1)
