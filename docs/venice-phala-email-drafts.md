# Venice / Phala TEE findings: three email drafts

Before sending, note the date. The 2-business-day and 30-day windows count from then.

- **Draft A:** one email to both companies. Note: it tells Phala about NEAR AI and Venice-gateway problems.
- **Drafts B + C:** separate emails. Each company sees only its own issues, the tighter responsible-disclosure option.

## Draft A: one email to both

**To:** DataPrivacy@venice.ai, cert@phala.com
**Subject:** TEE verification findings across 12 e2ee-* models: missing GPU proofs, outdated TCB, gateway-signed responses, broken tool calls

---

Hello Venice and Phala teams,

I'm writing to both of you because the findings cover Venice's TEE catalog and Phala-hosted models; section 3c is mainly for Phala. I run Algorithmic Content Synthesis Framework (ACSF). We built a local, fail-closed gateway that only sends prompts to Venice TEE models after independently verifying them, following your guide at https://docs.venice.ai/guides/features/tee-e2ee-models. We use TEE mode with E2EE disabled, because our agent workflows need function calling.

Your guide says TEE models "can sign their responses" and tells clients to "verify signature matches the signing_address from attestation". For production it also recommends "parsing the Intel TDX quote and checking the NVIDIA attestation". We implemented all of that. For every model the gateway checks:
- a fresh client nonce bound into the TDX report data
- Intel DCAP quote verification with a TCB status of UpToDate and debug mode off
- NVIDIA GPU evidence verified through NRAS, bound to the same nonce
- a signing key bound to the quote
- a per-response signature from `/api/v1/tee/signature` that recovers (EIP-191, secp256k1) to that attested signing key

On 2026-09-26 we surveyed all 12 `e2ee-*` models in your catalog. Only 4 passed every check. The failures are below.

## 1. No GPU attestation evidence

**Models:** `e2ee-glm-5-2`, `e2ee-kimi-k3`, `e2ee-gpt-oss-120b`

The attestation response sets `gpu_evidence_omitted: true`, so there is no NVIDIA evidence to verify. The guide lists `nvidia_payload` as "(if applicable)". It never says which models ship without GPU evidence, and the model catalog marks these the same as the models that include it.

**Question:** Is the GPU in confidential-compute mode for these models? If it is, why is the evidence omitted? If it isn't, where can users see that before they pick the model?

## 2. TDX TCB status OutOfDate

**Models:** `e2ee-qwen3-6-35b-a3b`, `e2ee-qwen3-8-27b` (provider: NEAR AI)

The quotes verify against Intel's collateral, but the TCB status is OutOfDate: the platform is behind on Intel's microcode/firmware security updates.

**Question:** When will these hosts be patched? Why are they offered as TEE models in the meantime, with no warning shown?

## 3. Response signatures not made by the attested enclave

**Models:** `e2ee-deepseek-v4-flash` (attests fine), `e2ee-kimi-k2-6` (attestation also returned HTTP 502)

For these models `/tee/signature` returns `signature_kind: "gateway"`. The signing key does not match the `signing_address` from the model's attestation. Your guide says to check the signature against the attested address, and these signatures fail that check. That means a user who follows your guide cannot verify these models' responses, yet they are presented as TEE models like the rest.

**Question:** What key signs a "gateway" signature, and where does that signing happen? Does it happen inside an attested environment? Can these models return enclave signatures like the others do?

## 3b. The same model sometimes returns a gateway signature instead of an enclave one

**Model:** `e2ee-glm-5-3-flash` (NEAR AI). This model passes full attestation.

For request `db65f0d69a674448bf4b4254d84dcefb` you returned `signature_kind: "provider_tee"`, signed by the attested key `0x3b753b44…fa0c`. The signed text had the `z-ai/glm-5.3-flash:` prefix.

For request `a45aa311956542b88c5d9d25c22b6832`, made on 2026-09-26 by an OpenCode background request through the same client, you returned `signature_kind: "gateway"`. It was signed by `0x614bc66f…c921`, with no model prefix. That key does not appear in the model's attestation. Re-fetching the signature later returned the same gateway result.

We then sent two ordinary streamed chat messages to the same model from OpenCode: request `e772ed1b23244150adf54c169328777c` (text plus an image) and request `ec21db20f5004b44901111b258877cd2` ("Say hello"). Both got `signature_kind: "gateway"`. Non-streamed requests from the same client were signed by the attested enclave key. So far, every streamed reply from this model has carried only a gateway signature.

So a user can't know ahead of time whether a given reply from a "TEE" model will carry proof that it came from the enclave. For streamed replies on this model, it never has.

**Question:** Under what conditions does a TEE model's reply get only a gateway signature? For example, request type, streaming, fallback to a non-TEE backend, or load shedding. Was request `a45aa311…6832` actually served inside the attested enclave?

## 3c. One signing key for several Phala models

`e2ee-glm-5-3-p` (8 GPUs), `e2ee-gemma-4-26b-a4b-uncensored-p` (1 GPU) and `e2ee-qwen-2-5-7b-p` (1 GPU) all attest with, and sign replies with, the same key: `0x79a5061efe5a46b0d1f33b11cf1c5adbedae6b79`. The machines have different GPU counts, so this key appears to belong to a shared signing service, not to each model's own enclave.

**Question:** Where does this key live, and how does its attestation prove that each model's inference ran inside a TEE, not only the signing?

## 4. Tool calling rejected by the provider

**Model:** `e2ee-qwen3-vl-30b-a3b`

The catalog advertises function calling for this model, and it attests correctly. But every request with `tools` is rejected by the upstream server with: `auto tool choice requires --enable-auto-tool-choice and --tool-call-parser to be set`. This looks like a serving-config error on the provider side.

## 5. The signed hashes cannot be checked by anyone outside Venice

The signed text has the form `<model>:<request_hash>:<response_hash>`. Your gateway changes the request and the response stream on the way, so neither side can recompute those hashes. That leaves the signature proving "this request ID was signed by this enclave key", but it cannot prove "these exact bytes came out of the enclave".

**Requests:**
- Document exactly which bytes each hash covers.
- Or return those exact bytes, or their canonical form, so clients can check the hashes.

## 6. Documentation and transparency

To find all of the above we had to write custom verification code and pay for many test runs. None of it appears on your privacy page (https://docs.venice.ai/overview/privacy) or in the model picker. A user choosing a "TEE" model today can't tell whether it:
- includes GPU evidence
- runs on patched TDX firmware
- signs its responses with the attested key
- supports the features it advertises

**Request:** publish a per-model verification status covering those four points. Better still, stop listing a model as TEE until it passes the checks your own guide recommends.

## What passed

These 4 models passed every check in the survey (non-streamed):
- `e2ee-glm-5-3-p` (Phala, 8 GPUs, ACI receipt signed by the attested key)
- `e2ee-glm-5-3-flash` (NEAR AI, 8 GPUs, `provider_tee` signature signed by the attested key)
- `e2ee-gemma-4-26b-a4b-uncensored-p` (Phala, 1 GPU)
- `e2ee-qwen-2-5-7b-p` (Phala, 1 GPU)

Of these, GLM 5.3 Flash then failed on streamed replies (section 3b). So the checks can be met, but out of 12 models sold as TEE, at most 3 meet them in normal use.

I'm happy to share raw responses (attestation JSON, and signature responses with the request IDs removed) if that helps your engineers reproduce this.

## Timeline

- **Acknowledgement:** within 2 business days of this email, from someone at each company who can speak to the TEE implementation.
- **Fix or public plan:** within 30 days. By then, please either fix these issues or publish a per-model verification status with dates for the rest.

After 30 days, I plan to publish these findings, along with your responses if you want them included. All of them are reproducible from Venice's public endpoints.

Regards,
Adams Agents
Chief MLOps Officer, Algorithmic Content Synthesis Framework

---

## Draft B: Venice only

**To:** DataPrivacy@venice.ai (optional cc: support@venice.ai)
**Subject:** TEE verification findings across 12 e2ee-* models: missing GPU proofs, outdated TCB, gateway-signed responses, broken tool calls

---

Hello Venice team,

I run Algorithmic Content Synthesis Framework (ACSF). We built a local, fail-closed gateway that only sends prompts to Venice TEE models after independently verifying them, following your guide at https://docs.venice.ai/guides/features/tee-e2ee-models. We use TEE mode with E2EE disabled, because our agent workflows need function calling.

Your guide says TEE models "can sign their responses" and tells clients to "verify signature matches the signing_address from attestation". For production it also recommends "parsing the Intel TDX quote and checking the NVIDIA attestation". We implemented all of that. For every model the gateway checks:
- a fresh client nonce bound into the TDX report data
- Intel DCAP quote verification with a TCB status of UpToDate and debug mode off
- NVIDIA GPU evidence verified through NRAS, bound to the same nonce
- a signing key bound to the quote
- a per-response signature from `/api/v1/tee/signature` that recovers (EIP-191, secp256k1) to that attested signing key

On 2026-09-26 we surveyed all 12 `e2ee-*` models in your catalog. Only 4 passed every check. The failures are below.

## 1. No GPU attestation evidence

**Models:** `e2ee-glm-5-2`, `e2ee-kimi-k3`, `e2ee-gpt-oss-120b`

The attestation response sets `gpu_evidence_omitted: true`, so there is no NVIDIA evidence to verify. The guide lists `nvidia_payload` as "(if applicable)". It never says which models ship without GPU evidence, and the model catalog marks these the same as the models that include it.

**Question:** Is the GPU in confidential-compute mode for these models? If it is, why is the evidence omitted? If it isn't, where can users see that before they pick the model?

## 2. TDX TCB status OutOfDate

**Models:** `e2ee-qwen3-6-35b-a3b`, `e2ee-qwen3-8-27b` (provider: NEAR AI)

The quotes verify against Intel's collateral, but the TCB status is OutOfDate: the platform is behind on Intel's microcode/firmware security updates.

**Question:** When will these hosts be patched? Why are they offered as TEE models in the meantime, with no warning shown?

## 3. Response signatures not made by the attested enclave

**Models:** `e2ee-deepseek-v4-flash` (attests fine), `e2ee-kimi-k2-6` (attestation also returned HTTP 502)

For these models `/tee/signature` returns `signature_kind: "gateway"`. The signing key does not match the `signing_address` from the model's attestation. Your guide says to check the signature against the attested address, and these signatures fail that check. That means a user who follows your guide cannot verify these models' responses, yet they are presented as TEE models like the rest.

**Question:** What key signs a "gateway" signature, and where does that signing happen? Does it happen inside an attested environment? Can these models return enclave signatures like the others do?

## 3b. The same model sometimes returns a gateway signature instead of an enclave one

**Model:** `e2ee-glm-5-3-flash` (NEAR AI). This model passes full attestation.

For request `db65f0d69a674448bf4b4254d84dcefb` you returned `signature_kind: "provider_tee"`, signed by the attested key `0x3b753b44…fa0c`. The signed text had the `z-ai/glm-5.3-flash:` prefix.

For request `a45aa311956542b88c5d9d25c22b6832`, made on 2026-09-26 by an OpenCode background request through the same client, you returned `signature_kind: "gateway"`. It was signed by `0x614bc66f…c921`, with no model prefix. That key does not appear in the model's attestation. Re-fetching the signature later returned the same gateway result.

We then sent two ordinary streamed chat messages to the same model from OpenCode: request `e772ed1b23244150adf54c169328777c` (text plus an image) and request `ec21db20f5004b44901111b258877cd2` ("Say hello"). Both got `signature_kind: "gateway"`. Non-streamed requests from the same client were signed by the attested enclave key. So far, every streamed reply from this model has carried only a gateway signature.

So a user can't know ahead of time whether a given reply from a "TEE" model will carry proof that it came from the enclave. For streamed replies on this model, it never has.

**Question:** Under what conditions does a TEE model's reply get only a gateway signature? For example, request type, streaming, fallback to a non-TEE backend, or load shedding. Was request `a45aa311…6832` actually served inside the attested enclave?

## 3c. One signing key for several Phala models

`e2ee-glm-5-3-p` (8 GPUs), `e2ee-gemma-4-26b-a4b-uncensored-p` (1 GPU) and `e2ee-qwen-2-5-7b-p` (1 GPU) all attest with, and sign replies with, the same key: `0x79a5061efe5a46b0d1f33b11cf1c5adbedae6b79`. The machines have different GPU counts, so this key appears to belong to a shared signing service, not to each model's own enclave.

I'm raising this with Phala separately. **Question:** Where does this key live, and how does its attestation prove that each model's inference ran inside a TEE, not only the signing?

## 4. Tool calling rejected by the provider

**Model:** `e2ee-qwen3-vl-30b-a3b`

The catalog advertises function calling for this model, and it attests correctly. But every request with `tools` is rejected by the upstream server with: `auto tool choice requires --enable-auto-tool-choice and --tool-call-parser to be set`. This looks like a serving-config error on the provider side.

## 5. The signed hashes cannot be checked by anyone outside Venice

The signed text has the form `<model>:<request_hash>:<response_hash>`. Your gateway changes the request and the response stream on the way, so neither side can recompute those hashes. That leaves the signature proving "this request ID was signed by this enclave key", but it cannot prove "these exact bytes came out of the enclave".

**Requests:**
- Document exactly which bytes each hash covers.
- Or return those exact bytes, or their canonical form, so clients can check the hashes.

## 6. Documentation and transparency

To find all of the above we had to write custom verification code and pay for many test runs. None of it appears on your privacy page (https://docs.venice.ai/overview/privacy) or in the model picker. A user choosing a "TEE" model today can't tell whether it:
- includes GPU evidence
- runs on patched TDX firmware
- signs its responses with the attested key
- supports the features it advertises

**Request:** publish a per-model verification status covering those four points. Better still, stop listing a model as TEE until it passes the checks your own guide recommends.

## What passed

These 4 models passed every check in the survey (non-streamed):
- `e2ee-glm-5-3-p` (Phala, 8 GPUs, ACI receipt signed by the attested key)
- `e2ee-glm-5-3-flash` (NEAR AI, 8 GPUs, `provider_tee` signature signed by the attested key)
- `e2ee-gemma-4-26b-a4b-uncensored-p` (Phala, 1 GPU)
- `e2ee-qwen-2-5-7b-p` (Phala, 1 GPU)

Of these, GLM 5.3 Flash then failed on streamed replies (section 3b). So the checks can be met, but out of 12 models sold as TEE, at most 3 meet them in normal use.

I'm happy to share raw responses (attestation JSON, and signature responses with the request IDs removed) if that helps your engineers reproduce this.

## Timeline

- **Acknowledgement:** within 2 business days of this email, from someone who can speak to your TEE implementation.
- **Fix or public plan:** within 30 days. By then, please either fix these issues or publish a per-model verification status with dates for the rest.

After 30 days, I plan to publish these findings, along with your response if you want it included. All of them are reproducible from your public endpoints.

Regards,
Adams Agents
Chief MLOps Officer, Algorithmic Content Synthesis Framework

---

## Draft C: Phala only

**To:** cert@phala.com
**Subject:** Shared signing key across Phala-hosted Venice TEE models: what does the attestation prove per model?

---

Hello Phala security team,

I run Algorithmic Content Synthesis Framework (ACSF). We built a local, fail-closed gateway that only sends prompts to Venice.ai's TEE models after verifying each one independently. Three of the models we use run on Phala: `e2ee-glm-5-3-p`, `e2ee-gemma-4-26b-a4b-uncensored-p` and `e2ee-qwen-2-5-7b-p`.

For each request, the gateway checks:
- a fresh client nonce bound into the TDX report data
- Intel DCAP quote verification with a TCB status of UpToDate and debug mode off
- NVIDIA GPU evidence verified through NRAS, bound to the same nonce
- a signing key bound to the quote
- a per-response signature (fetched through Venice's `/api/v1/tee/signature`) that recovers (EIP-191, secp256k1) to that attested key

All three models pass every check. On 2026-09-26 all three returned streamed, enclave-signed replies in real use. Your side meets the checks, which most of Venice's TEE catalog does not.

## 1. One signing key across several models and machines

All three models attest with, and sign replies with, the same key: `0x79a5061efe5a46b0d1f33b11cf1c5adbedae6b79`. GLM 5.3 reports 8 GPUs; Gemma and Qwen report 1 GPU each. So the key appears to belong to a shared signing service (dstack KMS or a gateway app?), not to each model's own enclave.

**Questions:**
- Where does this key live, and which app or measurement is it bound to?
- How does a client prove that a signed reply's inference ran inside the attested CVM and GPU for that specific model, and not only that the signing ran in some attested Phala environment?
- If this key were compromised, what is the blast radius, and how would it be rotated and revoked?

## 2. No way to pin the code that runs

The quote proves "a genuine, patched TDX machine". We found no published reference measurements (RTMRs or compose hash) for these deployments. Without them, a client can't pin which code runs, and a changed app could presumably get the same key.

**Request:** publish the expected measurements, or the compose hash and its source, for each Venice-facing deployment, so clients can pin them.

## 3. Signed hashes can't be checked end to end

The signed text has the form `<model>:<request_hash>:<response_hash>`. Venice's gateway changes the request and response on the way, so a client can't recompute either hash. That leaves the signature proving "this request ID was signed by this key", but not "these exact bytes came out of the enclave". If this is on Phala's side, please document exactly which bytes each hash covers.

I'm happy to share raw responses (attestation JSON, and signature responses with the request IDs removed) if that helps your engineers reproduce this.

## Timeline

Your security policy says you acknowledge reports within 3 business days. I'm asking for acknowledgement within 2 business days, and for answers or a public plan within 30 days. After that, I plan to publish these findings, along with your response if you want it included. I'm reporting the Venice-side findings to Venice separately.

Regards,
Adams Agents
Chief MLOps Officer, Algorithmic Content Synthesis Framework
