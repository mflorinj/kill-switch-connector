// Kill-Switch source relay: for an application that has no identity of its own (for example an
// Azure Static Web App with managed functions) and therefore cannot keep a signing key in Key Vault.
//
// The application sends   POST /api/signal   {"kind": "...", "count": 12, "windowMin": 15}
// with an HMAC over the body. The relay checks it, builds a level-0 signal and signs it with ITS OWN
// key in Key Vault (managed identity; the key never leaves Key Vault). It is paired with the control
// plane as a signal source and confirmed by a person (fingerprint), like any other source.
//
// WHAT THE SHARED SECRET CAN DO, AND WHAT IT CANNOT. Someone who steals the application's secret can
// send the kinds on this relay's list, at level 0, within the rate limit — information only. They
// cannot sign anything themselves, cannot raise a level, cannot send another kind, cannot pose as
// another source, and the secret is replaced by running the setup again. The key that the control
// plane trusts is never in the application.
//
// ONLY CODES AND NUMBERS. The body has exactly three fields; anything else is refused, so the relay
// can never pass on a mail address, a name or an IP by mistake.
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { b64url, requestBytes, verifyBytes } from './protocol.js';
import { KEY_ID } from './vault.js';

export const MAX_BODY_BYTES = 1024;
export const CLOCK_SKEW_S = 300;
export const NONCE_TTL_MS = 10 * 60_000;
export const PER_KIND_PER_HOUR = 4;
export const TOTAL_PER_HOUR = 20;
const TIMEOUT_MS = 5000;
const KIND = /^[a-z0-9_]{1,40}$/;
const SOURCE = /^[a-z0-9_-]{1,40}$/;
const NONCE = /^[A-Za-z0-9_-]{16,64}$/;
const HOUR_MS = 3600e3;

/** The relay's settings, checked — or null with the names of what is missing (never a value). */
export function relayConfig(env = process.env) {
  const missing = [];
  const raw = String(env.KS_CONTROL_PLANE_URL || '').trim();
  const keyId = String(env.KS_SOURCE_KEY_ID || '').trim();
  const enforcer = String(env.KS_SOURCE_ENFORCER || '').trim();
  const source = String(env.KS_SOURCE || '').trim();
  const secret = String(env.KS_RELAY_SECRET || '');
  const testKind = String(env.KS_RELAY_TEST_KIND || '').trim();
  const kinds = String(env.KS_RELAY_KINDS || '').split(',').map((k) => k.trim()).filter(Boolean);
  let base = null;
  try {
    base = new URL(raw.endsWith('/') ? raw : `${raw}/`);
    const local = base.hostname === 'localhost' || base.hostname === '127.0.0.1';
    if ((base.protocol !== 'https:' && !(local && base.protocol === 'http:')) || base.username || base.password) base = null;
  } catch {
    base = null;
  }
  if (!base) missing.push('KS_CONTROL_PLANE_URL');
  if (!KEY_ID.test(keyId)) missing.push('KS_SOURCE_KEY_ID');
  if (!/^[A-Za-z0-9_-]{1,80}$/.test(enforcer)) missing.push('KS_SOURCE_ENFORCER');
  if (!SOURCE.test(source)) missing.push('KS_SOURCE');
  // At least 32 bytes of randomness; a Key Vault reference that did not resolve is caught here too.
  if (secret.length < 32 || secret.startsWith('@Microsoft.KeyVault')) missing.push('KS_RELAY_SECRET');
  if (!kinds.length || !kinds.every((k) => KIND.test(k))) missing.push('KS_RELAY_KINDS');
  if (testKind && !KIND.test(testKind)) missing.push('KS_RELAY_TEST_KIND');
  if (missing.length) return { missing };
  return { base, keyId, enforcer, source, secret, kinds: new Set(testKind ? [...kinds, testKind] : kinds) };
}

/** The header an application sends: t=<unix seconds>,n=<nonce>,v1=<hex HMAC-SHA256>. */
export function signRelayRequest(secret, body, { nowS = Math.floor(Date.now() / 1000), nonce = b64url(randomBytes(16)) } = {}) {
  const mac = createHmac('sha256', secret).update(`${nowS}.${nonce}.${body}`).digest('hex');
  return `t=${nowS},n=${nonce},v1=${mac}`;
}

function parseHeader(h) {
  const parts = Object.fromEntries(
    String(h || '')
      .split(',')
      .map((p) => p.trim().split('='))
      .filter((p) => p.length === 2),
  );
  if (!/^\d{1,12}$/.test(parts.t || '') || !NONCE.test(parts.n || '') || !/^[0-9a-f]{64}$/.test(parts.v1 || '')) return null;
  return { t: Number(parts.t), n: parts.n, v1: parts.v1 };
}

/**
 * The relay. `signer` is { publicKey, sign(bytes) } or a function that returns one (Key Vault is
 * only asked when the first signal arrives). → handle(signatureHeader, rawBody) → { status, body }.
 */
export function createRelay({ env = process.env, signer, fetchFn = fetch, now = Date.now, log = console } = {}) {
  const nonces = new Map(); // nonce → seen at
  const sent = []; // { t, kind } for the rate limits
  let lastAt = 0;
  let signerPromise = null;
  const getSigner = () => {
    if (typeof signer !== 'function') return Promise.resolve(signer);
    signerPromise ??= Promise.resolve(signer()).catch((e) => {
      signerPromise = null;
      throw e;
    });
    return signerPromise;
  };

  async function handle(header, rawBody) {
    const cfg = relayConfig(env);
    if (cfg.missing) {
      log.warn(`relay is not configured (missing ${cfg.missing.join(', ')})`);
      return { status: 503, body: { error: 'not_configured' } };
    }
    const body = typeof rawBody === 'string' ? rawBody : '';
    if (Buffer.byteLength(body, 'utf8') > MAX_BODY_BYTES) return { status: 413, body: { error: 'too_large' } };

    // 1. The application's HMAC: fresh, not seen before, and right — checked before the body is read.
    const h = parseHeader(header);
    const t = now();
    if (!h) return { status: 401, body: { error: 'unauthorized' } };
    if (Math.abs(t / 1000 - h.t) > CLOCK_SKEW_S) return { status: 401, body: { error: 'unauthorized' } };
    const want = createHmac('sha256', cfg.secret).update(`${h.t}.${h.n}.${body}`).digest();
    if (!timingSafeEqual(want, Buffer.from(h.v1, 'hex'))) return { status: 401, body: { error: 'unauthorized' } };
    for (const [n, at] of nonces) if (t - at > NONCE_TTL_MS) nonces.delete(n);
    if (nonces.has(h.n)) return { status: 401, body: { error: 'unauthorized' } };
    if (nonces.size > 10_000) nonces.clear();
    nonces.set(h.n, t);

    // 2. Exactly kind, count and windowMin. Nothing else can pass, so nothing personal can.
    let msg;
    try {
      msg = JSON.parse(body);
    } catch {
      return { status: 400, body: { error: 'bad_json' } };
    }
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return { status: 400, body: { error: 'bad_json' } };
    if (Object.keys(msg).some((k) => !['kind', 'count', 'windowMin'].includes(k))) return { status: 400, body: { error: 'unknown_field' } };
    if (typeof msg.kind !== 'string' || !cfg.kinds.has(msg.kind)) return { status: 400, body: { error: 'kind_not_allowed' } };
    const int = (v) => (v === null || v === undefined ? null : Number.isSafeInteger(v) && v >= 0 && v <= 1_000_000 ? v : undefined);
    const count = int(msg.count);
    const windowMin = int(msg.windowMin);
    if (count === undefined || windowMin === undefined) return { status: 400, body: { error: 'bad_number' } };

    // 3. A flood from a stolen secret must not become a flood at the control plane.
    while (sent.length && t - sent[0].t > HOUR_MS) sent.shift();
    if (sent.length >= TOTAL_PER_HOUR || sent.filter((s) => s.kind === msg.kind).length >= PER_KIND_PER_HOUR) {
      return { status: 429, body: { error: 'rate_limited' } };
    }
    sent.push({ t, kind: msg.kind });

    // 4. Sign with the relay's own key and send. `at` must grow from signal to signal (§6.1).
    try {
      const s = await getSigner();
      const atMs = Math.max(t, lastAt + 1);
      lastAt = atMs;
      const at = new Date(atMs).toISOString();
      const request = {
        v: 1,
        type: 'signal',
        enforcer: cfg.enforcer,
        signal: {
          id: `${cfg.source}_${randomBytes(16).toString('hex')}`,
          source: cfg.source,
          kind: msg.kind,
          scope: { type: 'tenant' },
          level: 0,
          occurredAt: at,
          count,
          windowMin,
          country: null,
          label: null,
        },
        at,
        nonce: b64url(randomBytes(16)),
      };
      const bytes = requestBytes(request);
      const sig = await s.sign(bytes);
      // KEY VAULT CAN BE WRONG; THE CONTROL PLANE NEVER GETS A SIGNATURE WE CANNOT CHECK OURSELVES.
      if (!verifyBytes(s.publicKey, bytes, sig)) throw new Error('the signature from Key Vault does not match the key');
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), TIMEOUT_MS);
      try {
        const res = await fetchFn(new URL(`v1/enforcers/${encodeURIComponent(cfg.enforcer)}/signals`, cfg.base).toString(), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ request, sig }),
          redirect: 'error',
          signal: ctl.signal,
        });
        if (!res.ok) {
          log.warn(`control plane refused ${msg.kind} (${res.status})`);
          return { status: 502, body: { error: 'control_plane', status: res.status } };
        }
      } finally {
        clearTimeout(timer);
      }
      log.log(`signal sent: ${msg.kind}`);
      return { status: 202, body: { sent: true } };
    } catch (e) {
      log.warn(`signal ${msg.kind} could not be sent: ${e instanceof Error ? e.message.slice(0, 80) : 'error'}`);
      return { status: 502, body: { error: 'not_sent' } };
    }
  }

  return { handle };
}
