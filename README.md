# ACSF Venice Guard 0.1.5

A local, fail-closed gateway between OpenCode/OpenChamber and Venice's TEE models. Every request goes to a model running in a verified hardware enclave. E2EE is permanently off so function calling keeps working, and every reply ends with a one-line verdict showing what was verified.

ACSF = Algorithmic Content Synthesis Framework.

## How it fits together

```
OpenChamber desktop -> OpenCode 2 (root-locked config; only provider = the Guard)
        |
        |  http://127.0.0.1:8484/v1   (systemd socket, loopback only)
        v
  gate.sock (unix socket, 0600, your user)
        |
+------ Podman network "acsf-core" (Internal=true: no route out) ------+
|  Gate      token check, allowlist, scrub, footer, pause, self-test   |
|  Engine    jooray/venice-e2ee-proxy (pinned) - verification ONLY:    |
|            TDX quote + Intel DCAP, NVIDIA GPU (NRAS), nonce/key      |
|            binding, per-reply enclave signatures. Never sees      |
|            chat or the key.     |
|  Auditor   independent Python checker; the ONLY holder of the key    |
|            and the ONLY container on "acsf-egress"                   |
+------------------------------+---------------------------------------+
                               v
      api.venice.ai  +  verification hosts only (CONNECT allowlist, 443)
```

- Chat path: Gate → Auditor → Venice. The Auditor re-checks everything the Gate did, plus its own attestation check, before it adds the key.
- Verification path: Engine → Auditor (hop token swapped for the key) → Venice, plus Engine → Auditor's CONNECT proxy → Intel and NVIDIA collateral hosts only.
- A reply is released with a PASS footer only after Venice's per-reply signature (`/tee/signature`, as documented by Venice) recovers to the enclave key that passed full attestation in the last 10 minutes, and the Auditor recovers the same key on its own. Gateway-made signatures and reused signatures are refused. Otherwise the reply gets an ALERT footer, the model is paused and you get a KDE notification.

## Files

| Path | What it is |
|---|---|
| `gate/gate.py` | Gate (aiohttp) |
| `auditor/auditor.py`, `auditor/tdx.py`, `auditor/keccak.py` | Auditor and its independent TDX quote checks |
| `engine/acsf-engine.ts` | New entry point added to the pinned engine; no upstream file is modified |
| `engine/package-lock.json` | Reviewed lockfile (the upstream one is out of sync) |
| `engine/Containerfile`, `common/Containerfile.python` | Image builds, base images pinned by digest |
| `common/evidence.py` | Hash-chained evidence log that refuses content-like fields |
| `common/requirements.txt` | Python wheels pinned by SHA-256 |
| `config/models.json` | The three models (1 with tools, 2 chat-only) and the required `venice_parameters` |
| `vendor/engine-src.tar.gz` | The pinned engine source (jooray, GPL-3.0, unmodified, with its LICENSE), so installs never need GitHub |
| `auditor/secp256k1.py` | The Auditor's own signature check (no third-party crypto code) |
| `tools/survey.mjs` | Re-tests every Venice TEE model (`acsf-venice-guard survey`) |
| `pins.env` | Engine commits, vendored-source hash and base image digests |
| `quadlets/` | Podman Quadlet and systemd user units |
| `host/acsf-venice-guard` | The CLI (install, set-key, start, status, isolation, lockdown, ...) |
| `host/preflight` | Runs before each container: image IDs, models.json hash, file permissions, key from KWallet into RAM |
| `host/notify.py` | KDE notifications for alerts and self-test results |
| `tests/` | Mock Venice and engine, logic suite (`run_local.py`), real-container suite (`run_containers.sh`) |
| `docs/phase-2-go-live.md` | Step-by-step go-live guide |
| `docs/faq.md` | Common questions (network scope, isolation alert, app updates) |
| `docs/new-workstation.md` | Installing on another workstation (repo or offline bundle) |
| `docs/engine-and-licensing.md` | What the engine does, what we changed, building our own, license guide |
| `docs/venice-tee-findings-email.md` | Findings sent to Venice |

## What was tested before delivery

- `tests/run_local.py`: 60 checks against the mock Venice (which signs with a real secp256k1 key), all passing. They cover the full request flow, footers, streaming, pausing, persistence, all 16 guard tests, tool removal for chat-only models, debug-mode and wrong-nonce quotes, a reply signed by the wrong key, a gateway-made signature, a reused signature, gateway signatures only on streamed replies, a tampered log and the content guard.
- `tests/run_containers.sh`: 20 checks on the real hardened images, all passing. The real engine must reject the mock's fake TDX quote, so the Guard must serve nothing and Venice must receive no chat. Also checked: socket-only Gate, read-only filesystems, zero capabilities, no key visible to the Gate or engine, engine collateral traffic going through the Auditor, both log chains intact and no content in any log.
- The engine's own test suites at the pinned commits: 75/75 (proxy) and 260/260 (library).
- Live against Venice (no key needed for these endpoints): the 0.1.2 engine fully attested GLM 5.3 Flash (DCAP UpToDate, 8 GPUs) and verified real replies from GLM 5.3 and GLM 5.3 Flash signed by their attested keys. The Auditor's Python check recovered the same keys. (Those Flash replies were not streamed; streamed Flash replies later failed in OpenChamber, see CHANGELOG 0.1.3.)

Not testable here, so these are checked on your machine by `acsf-venice-guard start` (self-test) and `acsf-venice-guard isolation`:
- real attestation against Venice
- Podman network isolation
- KWallet access

## Commands

`install [--from-bundle FILE]`, `set-key`, `start`, `stop`, `restart`, `status`, `selftest`, `resume MODEL`, `isolation`, `verify-log`, `lockdown`, `survey`, `export-bundle`, `open`, `logs [gate|engine|auditor]`, `uninstall`.

## Limits you should know

- Venice signs a hash of the request and a hash of the reply. Venice's gateway rewrites the request and the stream on the way, so neither this app nor anyone outside Venice can recompute those hashes. The PASS footer proves "this reply ID was signed by a verified enclave key, once"; it cannot prove the exact bytes you received are the bytes the enclave produced.
- Chat-only models (Gemma 4 26B, Qwen 2.5 7B) cannot use tools. The Gate removes OpenCode's tool list before sending, and the footer says so. The Auditor refuses anything that still carries tools. A chat that already used tools can't be switched to a chat-only model; start a new chat.
- No image input: the only vision model that passed attestation (GLM 5.3 Flash) did not sign streamed replies with its enclave key, so it was removed in 0.1.3.
- E2EE stays off for every model.

## Installing on another workstation

Nothing at runtime depends on GitHub. For a fresh install you have two options:
- Normal: unpack the release and run `./host/acsf-venice-guard install`. The engine source comes from the release itself. The npm packages (checked against the lockfile hashes), the Python wheels (pinned by hash) and the two base images (pinned by digest) are still downloaded.
- Fully offline: on a working machine, run `acsf-venice-guard export-bundle`. That writes the three built images plus a manifest, with no key and no tokens. Copy it and the release to the other machine and run `./host/acsf-venice-guard install --from-bundle FILE`. Image IDs must match the manifest or the install stops. Then `set-key`, `start`, `lockdown` as usual.
