/**
 * ACSF Venice Guard: verification engine entry point.
 *
 * Copied into the pinned jooray/venice-e2ee-proxy tree as src/acsf-engine.ts
 * and compiled with that project's own TypeScript settings. It does not change
 * any upstream file. It uses the upstream SessionManager, unmodified, for the
 * two things we trust it with:
 *
 *   POST /attest   {model}             -> full attestation verdict (TDX binding,
 *                                         Intel DCAP, NVIDIA GPU), cached for the
 *                                         session TTL exactly as upstream does.
 *   POST /receipt  {model, requestId}  -> per-reply verdict: Venice's signature
 *                                         for this completion must recover to the
 *                                         key bound into a fully verified TDX
 *                                         quote (Venice's documented method).
 *   GET  /healthz
 *
 * It deliberately does NOT import proxy.ts. Chat traffic never passes through
 * this process, so the upstream E2EE and passthrough code paths are not
 * reachable here at all. Chat goes Gate -> Auditor -> Venice.
 *
 * Output is verdicts and metadata only. No prompt or reply text ever enters
 * this process.
 */
import http from 'node:http';
import { loadConfig } from './config.js';
import { SessionManager } from './session-manager.js';
import { setLogLevel, logger } from './logger.js';
import { recoverReceiptSigner, deriveEthAddress } from 'venice-e2ee';

const config = loadConfig();
setLogLevel(config.log_level);

// Refuse to start with any protection switched off. These are the upstream
// defaults; this makes them non-negotiable instead of merely default.
const required: Array<[string, boolean]> = [
  ['verify_attestation', config.verify_attestation],
  ['enable_dcap', config.enable_dcap],
  ['verify_gpu_attestation', config.verify_gpu_attestation],
  ['verify_gpu_token_signatures', config.verify_gpu_token_signatures],
  ['verify_upstream_sessions', config.verify_upstream_sessions],
];
const off = required.filter(([, v]) => !v).map(([k]) => k);
if (off.length) {
  console.error(`ACSF engine refuses to start: required protections are off: ${off.join(', ')}`);
  process.exit(2);
}

const sessions = new SessionManager(config);
const MODEL_RE = /^e2ee-[a-z0-9][a-z0-9.-]{0,80}$/;

function send(res: http.ServerResponse, code: number, obj: unknown): void {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

async function readJson(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > 64 * 1024) throw new Error('request too large');
    chunks.push(c as Buffer);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf-8') || '{}');
}

const hex = (u8: Uint8Array) => Buffer.from(u8).toString('hex');
const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

async function attest(model: string) {
  let lastErr = '';
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const { session } = await sessions.getSession(model);
      const a = session.attestation;
      if (!a) return { ok: false, model, reason: 'attestation was not verified (verification disabled?)' };
      const problems: string[] = [];
      if (!a.nonceVerified) problems.push('nonce not bound');
      if (!a.signingKeyBound) problems.push('signing key not bound');
      if (a.debugMode) problems.push('TEE in debug mode');
      if (!a.dcapVerified) problems.push('Intel DCAP verification did not pass');
      if (a.verificationLevel !== 'dcap' && a.verificationLevel !== 'measured')
        problems.push(`verification level only '${a.verificationLevel}'`);
      if (!a.gpuVerified) problems.push('NVIDIA GPU attestation did not pass');
      if (a.errors.length) problems.push(...a.errors);
      if (problems.length) {
        sessions.invalidateSession(model);
        return { ok: false, model, reason: problems.join('; ') };
      }
      return {
        ok: true,
        model,
        attestedAt: session.created,
        expiresAt: session.created + config.session_ttl,
        verificationLevel: a.verificationLevel,
        dcapStatus: a.dcap?.status ?? null,
        dcapAdvisories: a.dcap?.advisoryIds ?? [],
        gpuVerified: a.gpuVerified,
        gpuTokensVerified: a.gpu?.tokensVerified ?? false,
        gpuArch: a.gpu?.arch ?? null,
        gpuCount: a.gpu ? Object.keys(a.gpu.gpus).length : 0,
        debugMode: a.debugMode,
        signingAddress: '0x' + hex(deriveEthAddress(session.modelPubKeyHex)).toLowerCase(),
        retried: attempt > 0,
      };
    } catch (e) {
      lastErr = msg(e);
      sessions.invalidateSession(model);
      // Same retry policy as upstream: GPU verdicts repeat exactly, so never retry those.
      if (/GPU attestation|NVIDIA|NRAS|TCB status/i.test(lastErr)) break;
      // Venice rate limit or a transient gateway error: back off, then retry.
      if (/\((429|502|503|504)\)/.test(lastErr)) await sleep(5000 * (attempt + 1));
      else if (attempt >= 1) break;
    }
  }
  return { ok: false, model, reason: lastErr || 'attestation failed' };
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const HASH_TEXT = /^(?:(.{1,200}):)?([0-9a-f]{64}):([0-9a-f]{64})$/;
// Signed texts already accepted, so a replayed signature is caught (bounded).
const seenTexts = new Map<string, string>();

async function attestedAddress(model: string): Promise<string> {
  const { session } = await sessions.getSession(model);
  const a = session.attestation;
  if (!a || !a.nonceVerified || !a.signingKeyBound || a.debugMode || !a.dcapVerified || !a.gpuVerified || a.errors.length ||
      (a.verificationLevel !== 'dcap' && a.verificationLevel !== 'measured')) {
    sessions.invalidateSession(model);
    throw new Error('no fully verified attestation for this model');
  }
  return '0x' + hex(deriveEthAddress(session.modelPubKeyHex)).toLowerCase();
}

async function fetchSignature(model: string, requestId: string) {
  const url = `${config.venice_base_url}/api/v1/tee/signature?model=${encodeURIComponent(model)}` +
    `&request_id=${encodeURIComponent(requestId)}`;
  // Published a moment after the completion ends; Venice may also rate-limit.
  const delays = [0, 1500, 3000, 6000, 10000];
  let last = '';
  for (const d of delays) {
    if (d) await sleep(d);
    try {
      const r = await fetch(url, { headers: { Authorization: `Bearer ${config.venice_api_key}` } });
      if (r.status === 200) return (await r.json()) as Record<string, unknown>;
      last = `HTTP ${r.status}`;
      if (r.status !== 404 && r.status !== 429 && r.status < 500) break;
    } catch (e) {
      last = msg(e);
    }
  }
  throw new Error(`no signature from Venice (${last})`);
}

/**
 * Venice's documented per-reply check (docs.venice.ai, TEE models: "verify the
 * signature matches the signing_address from attestation"): the reply's
 * signature must recover to the address bound into a fully verified TDX quote.
 * Either proof format is accepted, ACI receipt or plain enclave signature, but
 * only when the enclave's attested key made it. Gateway-made signatures fail.
 */
async function receipt(model: string, requestId: string) {
  let s: Record<string, unknown>;
  try {
    s = await fetchSignature(model, requestId);
  } catch (e) {
    return { verdict: 'fail', stage: 'receipt', reason: msg(e) };
  }
  const receiptObj = (s.receipt && typeof s.receipt === 'object') ? s.receipt as Record<string, unknown> : null;
  const info = {
    proofKind: receiptObj ? `ACI receipt (${String(s.api_version ?? receiptObj.api_version ?? '?')})` : `enclave signature${s.signature_kind ? ` (${String(s.signature_kind)})` : ''}`,
    signatureKind: typeof s.signature_kind === 'string' ? s.signature_kind : null,
    provider: typeof s.tee_provider === 'string' ? s.tee_provider : null,
    upstreamModel: typeof s.upstream_model === 'string' ? s.upstream_model : null,
    signer: null as string | null,
  };
  const fail = (reason: string) => ({ ...info, verdict: 'fail', stage: 'receipt', reason });
  if (s.signature_kind === 'gateway') return fail("signed by Venice's gateway, not by the enclave");
  if (typeof s.text !== 'string' || typeof s.signature !== 'string') return fail('signature response has no text/signature');
  if (typeof s.requested_request_id === 'string' && s.requested_request_id !== requestId)
    return fail(`signature is for request ${s.requested_request_id}, not ${requestId}`);
  if (typeof s.model === 'string' && s.model !== model) return fail(`signature names model ${s.model}`);
  const m = HASH_TEXT.exec(s.text);
  if (!m) return fail('signed text is not <hash>:<hash>');
  if (m[1] && info.upstreamModel && m[1] !== info.upstreamModel)
    return fail(`signed text names ${m[1]}, Venice says ${info.upstreamModel}`);
  let signer: string;
  try {
    signer = recoverReceiptSigner(s.text, s.signature).toLowerCase();
  } catch (e) {
    return fail(`signature is malformed: ${msg(e)}`);
  }
  info.signer = signer;
  if (typeof s.signing_address === 'string' && s.signing_address.toLowerCase() !== signer)
    return fail(`signature recovers to ${signer}, response claims ${s.signing_address}`);
  let attested: string;
  try {
    attested = await attestedAddress(model);
    if (attested !== signer) {
      // Venice may route to another enclave replica: re-attest once, fully, and compare again.
      sessions.invalidateSession(model);
      attested = await attestedAddress(model);
    }
  } catch (e) {
    return fail(`could not re-verify attestation: ${msg(e)}`);
  }
  if (attested !== signer) return fail(`reply signed by ${signer}, but the attested enclave key is ${attested}`);
  const prior = seenTexts.get(s.text);
  if (prior && prior !== requestId) return fail(`signature reused (first seen on ${prior})`);
  seenTexts.set(s.text, requestId);
  if (seenTexts.size > 20000) for (const k of [...seenTexts.keys()].slice(0, 5000)) seenTexts.delete(k);
  return { ...info, verdict: 'pass', attestedAddress: attested, bodyBindingReproducible: false };
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'GET' && req.url === '/healthz') {
      return send(res, 200, { ok: true, ttlMs: config.session_ttl });
    }
    if (req.method !== 'POST') return send(res, 405, { error: 'method not allowed' });
    const body = await readJson(req);
    const model = String(body.model ?? '');
    if (!MODEL_RE.test(model)) return send(res, 400, { error: 'bad model id' });
    if (req.url === '/attest') {
      const r = await attest(model);
      logger.info(`attest ${model}: ${r.ok ? 'PASS' : 'FAIL ' + (r as { reason?: string }).reason}`);
      return send(res, 200, r);
    }
    if (req.url === '/receipt') {
      const requestId = String(body.requestId ?? '');
      if (!/^[A-Za-z0-9_.:-]{1,200}$/.test(requestId)) return send(res, 400, { error: 'bad requestId' });
      const r = await receipt(model, requestId);
      logger.info(`receipt ${model} ${requestId}: ${r.verdict}${'reason' in r && r.reason ? ' ' + r.reason : ''}`);
      return send(res, 200, r);
    }
    return send(res, 404, { error: 'not found' });
  } catch (e) {
    logger.error(`engine error: ${msg(e)}`);
    if (!res.headersSent) send(res, 500, { error: msg(e) });
  }
});

server.listen(config.port, config.host, () => {
  logger.info(`ACSF engine listening on ${config.host}:${config.port}; Venice via ${config.venice_base_url}`);
});
for (const s of ['SIGINT', 'SIGTERM'] as const) {
  process.on(s, () => { sessions.destroy(); server.close(() => process.exit(0)); setTimeout(() => process.exit(1), 3000); });
}
