// ACSF Venice Guard: one-off survey of every Venice TEE/E2EE model.
// Runs in a throwaway copy of the engine image, using the engine's own
// verification code. Sends one fixed test prompt per model, never your content.
// Prints verdicts and metadata only. The key arrives on stdin and is never printed.
import { loadConfig } from '/app/dist/config.js';
import { SessionManager } from '/app/dist/session-manager.js';
import { recoverReceiptSigner, deriveEthAddress } from '/app/venice-e2ee/dist/index.js';
import { randomBytes } from 'node:crypto';

const chunks = [];
for await (const c of process.stdin) chunks.push(c);
const key = Buffer.concat(chunks).toString('utf-8').trim();
if (!key) { console.error('No key on stdin (is KWallet unlocked?)'); process.exit(2); }
process.env.VENICE_API_KEY = key;

const B = process.env.SURVEY_BASE || 'https://api.venice.ai';
const H = { Authorization: `Bearer ${key}` };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const msg = (e) => (e instanceof Error ? e.message : String(e)).replaceAll(key, '[key]').slice(0, 300);
const hex = (u8) => Buffer.from(u8).toString('hex');
const sm = new SessionManager(loadConfig());

let list;
try { list = await (await fetch(`${B}/api/v1/models?type=text`, { headers: H })).json(); }
catch (e) { console.error(`Could not reach Venice: ${msg(e)}`); process.exit(3); }
const models = list.data.filter((m) => {
  const c = m.model_spec?.capabilities ?? {};
  return c.supportsE2EE || c.supportsTeeAttestation || /^(e2ee|tee)-/.test(m.id);
});
console.log(`Venice lists ${models.length} TEE/E2EE text models. Testing each (about 30-60 s per model).\n`);

const rows = [];
for (const m of models) {
  const id = m.id, c = m.model_spec?.capabilities ?? {};
  const r = { id, tools: !!c.supportsFunctionCalling, vision: !!c.supportsVision, context: m.model_spec?.availableContextTokens ?? null };
  process.stdout.write(`- ${id} ... `);

  // 1. What Venice's attestation says about itself (shape only).
  try {
    const ar = await fetch(`${B}/api/v1/tee/attestation?model=${id}&nonce=${randomBytes(32).toString('hex')}`, { headers: H });
    const a = await ar.json();
    const paths = [];
    const walk = (o, p, d) => { if (!o || typeof o !== 'object' || d > 6) return;
      for (const [k, v] of Object.entries(o)) { const q = p ? `${p}.${k}` : k;
        if (/^workload_id$|workload_keyset_digest/.test(k)) paths.push(q); walk(v, q, d + 1); } };
    walk(a, '', 0);
    Object.assign(r, { provider: a.tee_provider ?? null, hardware: a.tee_hardware ?? null, upstream_model: a.upstream_model ?? null,
      gpu_evidence_omitted: a.gpu_evidence_omitted ?? null, aci_fields: paths });
  } catch (e) { r.raw_attestation_error = msg(e); }

  // 2. Full engine attestation check (Intel TDX binding + DCAP + NVIDIA GPU).
  let attestedAddr = null;
  try {
    let got;
    for (let i = 0; i < 4; i++) {
      try { got = await sm.getSession(id); break; }
      catch (e) { if (!/\(429\)/.test(msg(e)) || i === 3) throw e; sm.invalidateSession(id); await sleep(15000 * (i + 1)); }
    }
    const { session } = got;
    const a = session.attestation;
    const p = [];
    if (!a) p.push('not verified');
    else {
      if (!a.nonceVerified) p.push('nonce not bound');
      if (!a.signingKeyBound) p.push('signing key not bound');
      if (a.debugMode) p.push('debug mode');
      if (!a.dcapVerified) p.push('Intel DCAP did not pass');
      if (!a.gpuVerified) p.push('NVIDIA GPU did not pass');
      p.push(...a.errors);
    }
    r.attestation = p.length ? `FAIL: ${p.join('; ')}` : `PASS (${a.verificationLevel}, TCB ${a.dcap?.status ?? '?'}, ${a.gpu ? Object.keys(a.gpu.gpus).length : 0} GPU)`;
    if (!p.length) attestedAddr = '0x' + hex(deriveEthAddress(session.modelPubKeyHex)).toLowerCase();
  } catch (e) { r.attestation = `FAIL: ${msg(e)}`; }
  sm.invalidateSession(id);

  if (process.env.SURVEY_ATTEST_ONLY) { console.log(r.attestation.startsWith('PASS') ? 'attested' : 'attestation failed'); rows.push(r); await sleep(8000); continue; }
  // 3. One fixed test message (a tool call where the model supports tools).
  let rid = null;
  try {
    const body = { model: id, stream: false, max_tokens: 600,
      venice_parameters: { include_venice_system_prompt: false },
      messages: [{ role: 'user', content: r.tools ? 'Call the get_time tool with timezone "UTC". Do not reply with text.' : 'Reply with exactly: OK' }] };
    if (r.tools) body.tools = [{ type: 'function', function: { name: 'get_time', description: 'Get the current time',
      parameters: { type: 'object', properties: { timezone: { type: 'string' } }, required: ['timezone'] } } }];
    const cr = await fetch(`${B}/api/v1/chat/completions`, { method: 'POST', headers: { ...H, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    r.chat_http = cr.status;
    const j = await cr.json();
    rid = j.id ?? null;
    if (r.tools) r.tool_call = Boolean(j.choices?.[0]?.message?.tool_calls?.length);
    else r.replied = Boolean(j.choices?.[0]?.message?.content);
    if (cr.status !== 200) r.chat_error = msg(j.error?.message ?? j.error ?? JSON.stringify(j).slice(0, 200));
  } catch (e) { r.chat_error = msg(e); }

  // 4. Venice's documented reply signature, checked against the attested key.
  if (rid) {
    let s = null;
    for (const d of [1500, 2500, 4000, 6000]) {
      await sleep(d);
      const sr = await fetch(`${B}/api/v1/tee/signature?model=${id}&request_id=${encodeURIComponent(rid)}`, { headers: H });
      r.signature_http = sr.status;
      if (sr.status === 200) { try { s = await sr.json(); } catch { /* ignore */ } break; }
    }
    if (s) {
      r.proof_kind = s.receipt ? `ACI receipt (${s.api_version ?? '?'})` : `plain signature${s.signature_kind ? ` (${s.signature_kind})` : ''}`;
      r.signed_text_prefix = typeof s.text === 'string' ? s.text.replace(/[0-9a-f]{64}/gi, '<hash>') : null;
      if (typeof s.text === 'string' && typeof s.signature === 'string') {
        try {
          const who = recoverReceiptSigner(s.text, s.signature).toLowerCase();
          r.signed_by_attested_key = attestedAddr ? who === attestedAddr : 'n/a (attestation failed)';
        } catch (e) { r.signed_by_attested_key = `bad signature: ${msg(e)}`; }
      } else r.signed_by_attested_key = 'no text/signature in response';
    }
  }
  console.log(r.attestation.startsWith('PASS') ? 'attested' : 'attestation failed');
  rows.push(r);
  await sleep(5000);
}

console.log('\n==== DETAILS ====');
for (const r of rows) console.log(JSON.stringify(r, null, 1));
console.log('\n==== SUMMARY ====');
for (const r of rows) {
  const att = r.attestation.startsWith('PASS') ? 'ATTEST ok ' : 'ATTEST no ';
  const use = r.tools ? (r.tool_call ? 'tools ok ' : 'tools no ') : 'no-tools ';
  const sig = r.signed_by_attested_key === true ? `SIGNED ok (${r.proof_kind})` : `SIGNED no (${r.signature_http ?? 'no reply'})`;
  console.log(`${r.id.padEnd(36)} ${att} ${use} ${sig}  [${r.provider ?? '?'}] ${r.upstream_model ?? ''}`);
}
sm.destroy();
process.exit(0);
