# Changelog

## 0.1.5 (2026-09-26)
- Security fix: on 2026-09-26, GLM 5.3 got around the `webfetch` block through OpenCode's Code Mode (`execute`), which fetched https://example.com straight from the workstation. The fetch was not routed through Venice and no private data was sent, but the same path could have carried data out. Now blocked two ways:
  - Lockdown: `execute`, `webfetch`, `websearch`, `browser`, `openchamber_web` and `openchamber` are hard-denied by policy. The Report skill and network shell commands (`gh`, `curl`, `wget`, `ssh`, `scp`, `rsync`, `nc`, `git push/fetch/pull/clone/remote`) are denied too.
  - Gate: those tools' definitions are removed before a request reaches the model, so it is never told they exist. The footer lists them ("blocked tools hidden: ...").
- Built-in agents (build, plan, general, explore) defaulted to Allow for shell and edits. The lockdown now sets their rules: everything asks, except local read/glob/grep and OpenChamber's local memory and notify tools, and the deny list comes last.
- New `lockdown-check`, also run by `status` and before every `lockdown` install. It checks all 4 agents against 14 probes and refuses to install a file that fails.
- The lockdown sets web search to Off, so Settings shows Off.
- Reasoning effort: only GLM 5.3 supports it (none/low/medium/high, per Venice's model list). For Gemma and Qwen, the Gate removes the setting and the footer says "effort '...' ignored (no reasoning)".
- New `autostart on|off`: starts the Guard, with its self-test, at login. `status` shows whether it is on.
- Docs: OpenChamber settings checklist, plus two post-upgrade tests in `docs/phase-2-go-live.md`.
- Tests: 60 local checks, all passing.

## 0.1.4 (2026-09-26)
- Fix: removed `small_model` from the OpenCode lockdown (added late in 0.1.2). OpenCode 2 rejected the file with it, silently ignored the whole lockdown, and showed every provider it could find (OpenCode Zen, xAI). Background jobs now use the Guard's models anyway, since no other provider is allowed.
- Verified on acsf-lp-lat7650 (0.1.3 plus this fix applied by hand): self-test READY, 16/16 guard tests, streamed PASS replies from GLM 5.3, Gemma 4 26B and Qwen 2.5 7B in OpenChamber, "12 tool definitions removed" on both chat-only models.
- Known issue: right after launch, OpenChamber briefly showed OpenCode's default provider list before loading the lockdown. Open the model picker and check it before sending the first message.

## 0.1.3 (2026-09-26)
- Removed GLM 5.3 Flash. In real OpenChamber use, every streamed Flash reply was signed only by Venice's gateway key, never by the attested enclave (3 of 3 requests on 2026-09-26). Its non-streamed self-test replies were enclave-signed. Models now: GLM 5.3 (tools), Gemma 4 26B Uncensored and Qwen 2.5 7B (chat only). No image input until Venice fixes this.
- Chat-only models now work from OpenCode. OpenCode attaches its tool list to every message, so the Gate removes those tool definitions before sending, and the footer says how many were removed. A chat that already contains tool calls is still refused (start a new chat). The Auditor still refuses any request that carries tools to a chat-only model.
- The self-test now streams, like OpenCode does. That way a model that signs only non-streamed replies with its enclave key fails the self-test instead of failing mid-chat. The chat-only self-test also carries a tool list, to prove the removal works.
- The installer now restarts the desktop notifier, so notifier fixes take effect (the "None: None" alert).
- Tests: 51 local checks, including a mock that reproduces Venice's Flash behaviour.

## 0.1.2 (2026-09-26)
- Models: GLM 5.3, GLM 5.3 Flash (both with tools), Gemma 4 26B Uncensored and Qwen 2.5 7B (chat only). These are the four that passed every check in the 12-model survey. Kimi K3 and Qwen3.8 27B were removed (Venice omits Kimi's GPU proof; Qwen's TEE firmware is OutOfDate).
- Per-reply proof now uses Venice's documented signature: the reply signer must equal the key from a full attestation within 10 minutes (was 30). The engine and the Auditor each recover the signer independently and must agree. Gateway-made signatures and reused signatures are refused.
- The ACI upstream-session check (tee.redpill.ai) was removed; that host is no longer reachable from the Guard.
- Chat-only models: tools, tool history and function calls are refused by the Gate and by the Auditor. Three new refusal tests (16 total).
- Footer names the signing enclave key, the provider and the upstream model, and says "chat only" where it applies.
- Attestation retries up to 3 times on 429 and 5xx; never on a failed GPU or firmware check.
- Self-contained: the pinned engine source ships in `vendor/` (GPL-3.0, unmodified). New `export-bundle` and `install --from-bundle` for offline installs on another workstation.
- New `survey` command re-tests every Venice TEE model.
- Lockdown now marks chat-only models as having no tools, and pins OpenCode's background model (titles, summaries) to GLM 5.3.
- Fix: the "Verification failed" alert showed "None: None" instead of the reason.

## 0.1.1 (2026-09-26)
- Fix: the engine could not start ("Cannot read package config /app/package.json: permission denied"). The installer's private umask for tokens also applied to the engine source, so files in the image were readable only by root while the engine runs as the unprivileged `node` user. The installer now resets the umask after creating tokens, makes the public source readable, and every image sets `a+rX,go-w` on its code.
- New: after building, the installer smoke-tests each image as its real runtime user (all files readable, code loads) and refuses to finish if that fails.
- Fix: the Gate and Auditor now stop cleanly on SIGTERM instead of being killed after 10 seconds.
- `start` now stops waiting and names the failing service right away, instead of waiting three minutes.
- Services stop retrying after 5 failed starts in 2 minutes.
- Build output: npm update notice and pip root warning silenced (they were harmless).

## 0.1.0 (2026-09-25)
- First release.
