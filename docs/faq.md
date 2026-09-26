# ACSF Venice Guard FAQ

## Does the Guard affect all of my workstation's internet traffic?

No. It only handles model traffic that OpenCode or OpenChamber sends to `127.0.0.1:8484`. Everything else on the machine uses your normal connection: the browser, updates, Tailscale, Portmaster and other apps. The Guard does not proxy or reroute anything on the host.

- **Contained:** the three Guard containers run on their own Podman networks. Only the Auditor can reach the internet, and only these hosts:
  - `api.venice.ai`
  - the Intel and NVIDIA verification hosts in `config/models.json`
- **Not contained:** anything OpenCode's tools do on your machine uses your normal connection. That includes shell commands you approve (for example `date`, or a `curl` the agent runs) and any web fetching. The Guard controls where your prompts go, not what approved commands do locally. The approval prompts in OpenChamber are the control for that.
- **When the Guard is stopped:** OpenCode can't reach any model. The lockdown lists no other provider, so it fails closed instead of falling back.

## I got "Auditor blocked an outbound connection: example.com" after running `isolation`. Is that expected?

Yes. One of the `isolation` checks has the engine deliberately try to reach `example.com`, which is not on the allowlist. The Auditor blocks it, logs it and sends that desktop alert. That's why the console shows `OK`, and the alert shows that alerts work.

You'll get exactly one of these each time you run `isolation`. If you see a blocked-connection alert without having just run `isolation`, treat it as real:
1. Run `acsf-venice-guard status`.
2. Run `acsf-venice-guard logs auditor`.
3. Look at the logged host name before doing anything else.

## OpenChamber offers an update. Should I install it?

Finish testing a Guard release on the OpenChamber version you already have, then update. After updating:
1. Quit and reopen OpenChamber.
2. Confirm that "ACSF Venice Guard" is still the only provider and shows the 3 models.
3. Send one message and check that the footer says `PASS`.

The lockdown file is root-owned and immutable, so an update can't rewrite it. But a new OpenCode version could read the config differently. If the provider list changes or a reply has no footer, stop using it and check with the maintainer.

## How long is one attestation trusted?

10 minutes. Every reply's signature is checked against the attested enclave key on every message. The full hardware check runs again at least every 10 minutes: Intel TDX firmware status, NVIDIA GPU and debug mode. See `docs/engine-and-licensing.md` for what each part checks.

## A model got paused and I never sent it anything. What happened?

OpenCode sends background requests: session titles and summaries. In 0.1.2 before the fix, OpenCode could pick GLM 5.3 Flash for them on its own. On 2026-09-26 one of those Flash replies came back signed only by Venice's gateway key, not by the attested enclave key. Both the Auditor and the Gate refused it, and the Guard paused Flash. Working as designed.

The lockdown now pins background jobs to GLM 5.3 (`small_model`). Testing afterwards showed that every streamed Flash reply got a gateway-only signature, so Flash was removed in 0.1.3. That background request can include your first message, but it still went only to Venice over TLS. What failed was only the proof that the enclave produced the reply.

## Why do chat-only models say "N tool definitions removed"?

OpenCode attaches its full tool list (shell, file edit and so on) to every message, whichever model you pick. Gemma 4 26B and Qwen 2.5 7B can't use tools. So the Gate deletes that list before the request leaves your machine, and the footer tells you it did. The model still gets your whole conversation, just without the tool definitions. TEE checks are unchanged.

If a chat already contains tool calls (from GLM 5.3), switching it to a chat-only model is refused. Removing those turns would change the conversation. Start a new chat instead.

## Right after launch, the model picker showed Big Pickle, OpenCode Zen or xAI. Is that a leak?

Not if you didn't send anything. On 2026-09-26, OpenChamber once showed OpenCode's default provider list at launch, and it switched to only the Guard models after Settings was opened. Before your first message in a session, open the picker and confirm it lists only ACSF Venice Guard models. If other providers stay listed, quit OpenChamber and check `lsattr ~/.config/opencode/opencode.jsonc` (it must show `i`). Then re-run `acsf-venice-guard lockdown`.
