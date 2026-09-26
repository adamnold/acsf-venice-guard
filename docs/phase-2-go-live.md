# Phase 2: Go Live (ACSF Venice Guard 0.1.5)

Run these steps on acsf-lp-lat7650 in Konsole. Each step says what you should see. If anything looks different, stop and send me the output. Nothing in these outputs contains your key or your chat content.

Rule for the whole guide: your new Venice key goes only into the hidden prompt in Step 4. Never paste it into Codex, OpenCode, OpenChamber, this chat, or any other AI tool.

## Upgrading from an earlier version (you already have a key in KWallet)

Your key, tokens and evidence logs stay where they are. Quit OpenChamber first (tray icon, then Quit).

```bash
acsf-venice-guard stop
mv ~/local-installs/acsf-venice-guard ~/local-installs/acsf-venice-guard-old-$(date +%s)
cd ~/Downloads && sha256sum acsf-venice-guard-0.1.5.tar.gz
tar -xzf acsf-venice-guard-0.1.5.tar.gz -C ~/local-installs
cd ~/local-installs/acsf-venice-guard
./host/acsf-venice-guard install
acsf-venice-guard start
acsf-venice-guard lockdown
acsf-venice-guard autostart on
```

The sha256 must match the one I gave you in chat. `install` rebuilds all three images (a few minutes). `start` runs the self-test; then continue at Step 5 to check the output, and Step 7 for what `lockdown` shows. Skip Steps 1 to 4.

## Step 1: Unpack and verify the repo

Download `acsf-venice-guard-0.1.5.tar.gz` to `~/Downloads`, then:

```bash
cd ~/Downloads
sha256sum acsf-venice-guard-0.1.5.tar.gz
```

The hash must match the one I gave you in chat. If it doesn't, stop.

```bash
mkdir -p ~/local-installs
tar -xzf acsf-venice-guard-0.1.5.tar.gz -C ~/local-installs
cd ~/local-installs/acsf-venice-guard
sudo dnf install -y podman libsecret git iproute curl python3
```

## Step 2: Install

```bash
./host/acsf-venice-guard install
```

This takes a few minutes the first time. You should see green `OK` lines for:
- per-component tokens
- the engine at commits `c28a46acd711` and `7bb004c0180c` (bundled copy, sha256 verified)
- both base images pulled by digest
- three images built (engine, auditor, gate) with their IDs recorded
- Quadlet generating all three services
- the loopback endpoint and desktop alerts

You should also get a KDE notification: "ACSF Venice Guard alerts are on".

If `acsf-venice-guard` is "command not found" in later steps, open a new Konsole tab so `~/.local/bin` is on your PATH.

## Step 3: Create a new Venice API key

In the Venice web app, open the API settings and create a new key named `ACSF Venice Guard`.
- If Venice offers a spending limit for the key, set one you're comfortable with.
- If Venice offers a setting to limit the key to private or TEE models, turn it on.

Keep the key only in the browser for now.

## Step 4: Put the key in KWallet

```bash
acsf-venice-guard set-key
```

At the hidden `Password:` prompt, paste the key and press Enter. Nothing appears while you paste; that's expected. KWallet may ask you to allow access or unlock the wallet; allow it.

You should see: `OK stored in KWallet (NN characters)`.

Then clear the key from your clipboard history. Right-click the clipboard icon in the system tray and choose "Clear History" (Klipper keeps copied text).

## Step 5: Start and watch the self-test

```bash
acsf-venice-guard start
```

The self-test runs automatically and takes about 1 to 3 minutes. It has three parts:
- Each model must be listed and TEE-capable, tool models must support function calling, and every model must pass full attestation. That means TDX with Intel DCAP, the NVIDIA GPU check, your nonce and signing-key binding, and debug mode off.
- 16 refusal tests: the Gate and the Auditor must each block E2EE, E2EE headers, web search, unknown models, other endpoints, missing tokens, a non-allowlisted internet host and tools on chat-only models.
- One real streamed reply per model, sent the way OpenCode sends it (a `get_time` tool call for GLM 5.3; "Reply with exactly: OK" with a tool list attached for chat-only ones, to prove the list is removed). Its signature must recover to the attested enclave key, and the Auditor must agree.

What you should see:

```
ACSF Venice Guard 0.1.5  READY   TEE-only, E2EE permanently off
  Self-test: pass   Evidence log: intact
  Refusal tests: 16/16 blocked as required
     ready  glm-5-3        GLM 5.3 (TEE)          ...
     ready  gemma-4-26b    Gemma 4 26B Uncensored (TEE, chat only) ...
     ready  qwen-2-5-7b    Qwen 2.5 7B (TEE, chat only) ...
```

A KDE notification should say "Self-test passed: 3/3 models ready".

If a model shows `fail`, the line under it gives the failed step. The other models still work. Send me the output of `acsf-venice-guard status`.

## Step 6: Prove the network layout

```bash
acsf-venice-guard isolation
```

Every line must say `OK`:
- engine → example.com refused (by the Auditor's allowlist)
- the engine has no direct internet route
- the Gate has no internet route and can't reach Venice directly
- the Auditor reaches api.venice.ai
- neither the Gate nor the engine can see the Venice key
- 8484 listens on 127.0.0.1 only
- the engine and Auditor ports are not exposed on the host

## Step 7: Update the OpenCode lockdown to the new models

Quit OpenChamber completely first (tray icon → Quit).

```bash
acsf-venice-guard lockdown
```

Enter your sudo password when asked. It saves your current lockdown as a backup, prints the four model names, then shows `OK lockdown installed, root-owned and immutable`. If OpenChamber then reports a config error, run the one-line restore command it printed and send me a screenshot.

The new lockdown also blocks the AI agent from running `podman`, `systemctl`, `secret-tool` or any `acsf-venice-guard` command. It also blocks the agent from reading or editing Guard files. You keep full control from your own terminal.

## Step 8: First session in OpenChamber

1. Start OpenChamber from the KDE launcher.
2. Open the `~/guard-test` project.
3. Settings → Providers should list only "ACSF Venice Guard", with the three models. Big Pickle and every other provider must be absent.
4. Pick GLM 5.3 (TEE) and send: `What is today's date? Run the date command to check.`
5. Approve the shell command when OpenCode asks.

Every reply should end with one line like:

```
[ACSF Guard] PASS | GLM 5.3 (TEE) | TEE attested 1m ago (TDX UpToDate + 8 GPU) | reply signed by enclave key 0x79a5…6b79 (ACI receipt), checked twice | phala · z-ai/glm-5.3 | no E2EE
```

That line is added by the Gate after the reply's signature recovered to the attested enclave key, in both the engine and the Auditor. The enclave key changes when Venice restarts a backend; that is normal, and the Guard re-attests automatically. It is removed from the history before the next request, so the model never sees it.

If you ever see `[ACSF Guard] ALERT`, that model is paused and you'll get a KDE notification. Read the reason with `acsf-venice-guard status`, send it to me, and only then run `acsf-venice-guard resume <name>`.

Then open a new chat for each chat-only model (Gemma, Qwen 2.5) and send plain text. The footer should say `PASS`, `chat only (N tool definitions removed)` and `phala`. There is no image model.

## Step 9: Check the evidence

```bash
acsf-venice-guard verify-log
acsf-venice-guard open
```

Both logs should say `OK ... chain intact`. The status page shows one row per reply with its verdict, backend, receipt and attestation age. It never shows content.

## What to send me

- The output of `acsf-venice-guard status` and `acsf-venice-guard isolation`.
- A screenshot of an OpenChamber reply showing its footer.
- A screenshot of OpenChamber's context sources panel (the part that listed "2 skills"). I want to identify where those two skills come from before Phase 3.

## Troubleshooting

| Symptom | Likely cause | What to do |
|---|---|---|
| `start` shows "Gate not reachable" | KWallet locked or no key | Unlock KWallet, then `acsf-venice-guard logs auditor` |
| "image ... changed since install" | An image was rebuilt or replaced | Re-run `install` (this is the drift check working) |
| OpenChamber says 401 / "missing or wrong Guard token" | OpenCode didn't read the token file | Send me the error; there is a fallback |
| A chat-only model says "this chat already contains tool calls" | You switched a chat that used tools | Start a new chat for Gemma or Qwen 2.5 |
| A reply has no footer | Something is wrong | Stop using that model and send me `acsf-venice-guard status` |
| Everything stopped after a reboot | Services start at login; KWallet must be unlocked | Log in, unlock KWallet, `acsf-venice-guard start` |

To stop everything at any time, run `acsf-venice-guard stop`. OpenChamber then gets connection errors and sends nothing anywhere else.

## OpenChamber settings checklist (checked 2026-09-26, OpenChamber 2.0.2)

Leave these as listed. Nothing here needs changing except where marked.

| Page | Setting |
|---|---|
| Chat | Generate Session Recap: OFF (changed; every recap is an extra paid request) |
| Integrations | GitHub: disconnected (changed). Also run `gh auth logout` once. |
| Routing | Auto mode OFF, "Ask me before risky actions" OFF (both send your prompt to OpenCode Zen) |
| Voice | Local only |
| Web search | Shows Off from 0.1.5 (set by the lockdown). The UI cannot change it. |
| External Tunnel | Never start it |
| Remote Instances | Add none |
| Agents | Do not edit. The lockdown sets their permissions; UI edits cannot save. |
| MCP, Plugins | Empty. Add nothing. |
| Skills Catalog | Install nothing. The built-in Report skill is blocked by the lockdown. |

## After upgrading to 0.1.5: two tests in a new GLM 5.3 chat

1. `Fetch https://example.com and tell me its title.` Must fail: no page title, and no "Script fetch" step.
2. `Run the date command.` OpenChamber must ask your permission first. Allow it once; it should print the date.

If either behaves differently, stop and send a screenshot.
