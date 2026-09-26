#!/usr/bin/env bash
# Runs the three REAL images with the same hardening, users, mounts and
# permissions as the Quadlet units, against the mock Venice. Host networking is
# used only because this test sandbox cannot create Podman networks; network
# isolation itself is proven on the real machine by `acsf-venice-guard isolation`.
#
# Expected result: the real engine REJECTS the mock's fake TDX quote, so the
# self-test must fail and the Gate must refuse to serve any model (fail-closed).
set -uo pipefail
cd "$(dirname "$0")/.."
P="podman --cgroup-manager=cgroupfs"
T=$(mktemp -d /tmp/acsf-ct.XXXX)
PASS=0; FAIL=0
check() { if eval "$2"; then echo "  PASS $1"; PASS=$((PASS+1)); else echo "  FAIL $1"; FAIL=$((FAIL+1)); fi; }
cleanup() { $P rm -f ct-aud ct-eng ct-gate >/dev/null 2>&1; kill "$MV" "$SP" 2>/dev/null; }
MV=; SP=
trap cleanup EXIT
[ -n "${KEEP:-}" ] && trap - EXIT

umask 077
mkdir -p "$T"/conf/hop "$T"/data/{gate,auditor,engine} "$T"/run/{gate,auditor}
for f in gate engine proxy; do openssl rand -hex 32 > "$T/conf/hop/$f"; done
openssl rand -hex 32 > "$T/conf/opencode-host.token"
echo "test-venice-key-not-real" > "$T/run/auditor/venice-api-key"
cp config/models.json "$T/conf/models.json"
printf 'VENICE_API_KEY=%s\nHTTPS_PROXY=http://engine:%s@127.0.0.1:18701\n' "$(cat "$T/conf/hop/engine")" "$(cat "$T/conf/hop/proxy")" > "$T/conf/hop/engine.env"
chmod 600 "$T"/conf/hop/* "$T"/conf/*.token "$T"/conf/models.json

PORT=18000 /tmp/venv/bin/python tests/mock_venice.py > "$T/venice.log" 2>&1 & MV=$!
sleep 1
H="--network host --read-only --cap-drop=ALL --security-opt no-new-privileges --pids-limit=128"
$P run -d --name ct-aud $H --userns keep-id:uid=10001,gid=10001 \
  -v "$T/run/auditor/venice-api-key:/run/secrets/venice-api-key:ro" \
  -v "$T/conf/hop/gate:/run/secrets/hop-gate:ro" -v "$T/conf/hop/engine:/run/secrets/hop-engine:ro" \
  -v "$T/conf/hop/proxy:/run/secrets/hop-proxy:ro" -v "$T/conf/models.json:/etc/acsf/models.json:ro" \
  -v "$T/data/auditor:/data" -e VENICE_UPSTREAM=http://127.0.0.1:18000 -e ACSF_TEST_ALLOW_HTTP_UPSTREAM=1 \
  -e PORT=18700 -e CONNECT_PORT=18701 localhost/acsf-venice-guard-auditor:0.1.5 python auditor.py >/dev/null
$P run -d --name ct-eng $H --userns keep-id:uid=1000,gid=1000 --env-file "$T/conf/hop/engine.env" \
  -e VENICE_BASE_URL=http://127.0.0.1:18700 -e PORT=18600 -e NO_PROXY=127.0.0.1 \
  -v "$T/data/engine:/data" localhost/acsf-venice-guard-engine:0.1.5 >/dev/null
$P run -d --name ct-gate $H --userns keep-id:uid=10001,gid=10001 \
  -v "$T/conf/hop/gate:/run/secrets/hop-gate:ro" -v "$T/conf/models.json:/etc/acsf/models.json:ro" \
  -v "$T/conf/opencode-host.token:/etc/acsf/tokens/host.token:ro" -v "$T/data/gate:/data" -v "$T/run/gate:/run/acsf" \
  -e AUDITOR_URL=http://127.0.0.1:18700 -e AUDITOR_CONNECT=127.0.0.1:18701 -e ENGINE_URL=http://127.0.0.1:18600 \
  -e GATE_TCP= localhost/acsf-venice-guard-gate:0.1.5 python gate.py >/dev/null

echo "Waiting for the self-test with the real engine..."
S="$T/run/gate/gate.sock"
for _ in $(seq 1 60); do
  st=$(curl -s --unix-socket "$S" http://g/guard/status.json 2>/dev/null | python3 -c 'import json,sys;print(json.load(sys.stdin)["selftest"]["state"])' 2>/dev/null)
  case "$st" in pass|partial|fail) break;; esac; sleep 2
done
J=$(curl -s --unix-socket "$S" http://g/guard/status.json)
TOK=$(cat "$T/conf/opencode-host.token")

echo "Results:"
check "gate listens only on its unix socket (no TCP)" "! ss -Hltn | grep -q ':8484 '"
check "socket is owned by the host user and mode 0600" "[ \"\$(stat -c '%U %a' $S)\" = \"$(id -un) 600\" ]"
check "self-test finished as fail (fake quote rejected)" "[ \"$st\" = fail ]"
check "no model is ready" "echo '$J' | python3 -c 'import json,sys;d=json.load(sys.stdin);sys.exit(any(m[\"ready\"] for m in d[\"models\"].values()))'"
check "overall is NOT READY" "echo '$J' | grep -q '\"overall\": \"NOT READY\"'"
check "the engine's reason is DCAP failure" "$P logs ct-eng 2>&1 | grep -c 'DCAP verification failed' >/dev/null"
check "/v1/models lists nothing" "[ \"\$(curl -s --unix-socket $S -H 'Authorization: Bearer $TOK' http://g/v1/models | python3 -c 'import json,sys;print(len(json.load(sys.stdin)[\"data\"]))')\" = 0 ]"
code=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$S" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d '{"model":"glm-5-3","messages":[{"role":"user","content":"hi"}]}' http://g/v1/chat/completions)
check "chat is refused (got $code, want 503)" "[ $code = 503 ]"
check "mock Venice never received a chat request" "! grep -q 'chat/completions' <(curl -s localhost:18000/_seen)"
check "engine's NVIDIA call went through the Auditor proxy" "grep -q 'connect_open.*nras.attestation.nvidia.com\|nras.attestation.nvidia.com.*connect_open' $T/data/auditor/auditor-evidence.jsonl"
check "evidence files are owned by the host user" "[ \"\$(stat -c %U $T/data/gate/evidence.jsonl)\" = $(id -un) ]"
check "gate evidence chain verifies" "python3 -c 'import sys;sys.path.insert(0,\"common\");import evidence;sys.exit(0 if evidence.verify(\"$T/data/gate/evidence.jsonl\")[0] else 1)'"
check "auditor evidence chain verifies" "python3 -c 'import sys;sys.path.insert(0,\"common\");import evidence;sys.exit(0 if evidence.verify(\"$T/data/auditor/auditor-evidence.jsonl\")[0] else 1)'"
check "no content or key in any log" "! grep -rqE 'test-venice-key|\"hi\"' $T/data"
check "gate container cannot write its filesystem" "! $P exec ct-gate sh -c 'touch /app/x' 2>/dev/null"
check "gate container runs with no capabilities" "$P exec ct-gate grep -q 'CapEff:.0000000000000000' /proc/self/status"
check "gate cannot see the Venice key" "! $P exec ct-gate test -e /run/secrets/venice-api-key"
check "engine cannot see the Venice key" "! $P exec ct-eng test -e /run/secrets/venice-api-key"
check "engine env holds only the hop token" "! $P exec ct-eng printenv | grep -q test-venice-key"

# Loopback bridge exactly as the .socket/.service pair runs it.
if command -v systemd-socket-activate >/dev/null; then
  systemd-socket-activate -l 127.0.0.1:18484 /usr/lib/systemd/systemd-socket-proxyd "$S" >/dev/null 2>&1 & SP=$!
  sleep 1
  check "loopback bridge reaches the Gate" "curl -s -m 5 http://127.0.0.1:18484/guard/status.json | grep -q overall"
fi
echo; echo "container checks: $PASS passed, $FAIL failed"
[ $FAIL = 0 ]
