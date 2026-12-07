#!/usr/bin/env node
// Helper for scripts/setup.sh. Not meant to be run on its own.
//
//   pair   KS_URL KEY_ID KODE            pair the relay's key with the control plane (a source code)
//   test   RELAY_URL VAULT TEST_KIND     send a test signal THROUGH the relay, as the application would
//   env    RELAY_URL VAULT ENV_OUT       write KS_RELAY_URL and KS_RELAY_SECRET to a file (mode 600)
//
// The person running it is signed in with `az login`; tokens are fetched with az and never printed.
// The relay key never leaves Key Vault. The shared secret is never printed or put on a command line:
// it goes from Key Vault to the HMAC (test) or to a file only the caller can read (env).
// Prints only ENFORCER=… and FINGERPRINT=… (pair) or STATUS=… (test).
import { execFileSync } from 'node:child_process';
import { createPublicKey, randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { b64url, fingerprintOf, p1363ToDer, requestBytes, verifyBytes } from '../src/protocol.js';
import { signRelayRequest } from '../src/relay.js';
import { KEY_ID } from '../src/vault.js';
import { createHash } from 'node:crypto';

const fail = (text) => {
  console.error(`error: ${text}`);
  process.exit(1);
};
const mode = process.argv[2];
if (!['pair', 'test', 'env'].includes(mode)) fail('usage: relay-admin.mjs pair|test|env');

let token;
try {
  token = execFileSync('az', ['account', 'get-access-token', '--resource', 'https://vault.azure.net', '--query', 'accessToken', '-o', 'tsv'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  }).trim();
} catch {
  fail("could not get access to Key Vault with your Azure account. Run 'az login' and try again.");
}
const kv = (url, init = {}) => fetch(url, { ...init, headers: { ...(init.headers || {}), Authorization: `Bearer ${token}` } });

async function readSecret() {
  const vault = String(process.env.VAULT || '');
  if (!/^[a-z0-9-]{3,24}$/i.test(vault)) fail('VAULT is missing');
  const r = await kv(`https://${vault}.vault.azure.net/secrets/relay-hmac?api-version=7.4`);
  if (!r.ok) fail(`Key Vault did not give the shared secret (${r.status}).`);
  const v = String((await r.json()).value || '');
  if (v.length < 32) fail('the shared secret in Key Vault is too short');
  return v;
}
function relayUrl() {
  const u = String(process.env.RELAY_URL || '');
  if (!/^https:\/\/[a-z0-9.-]+\/api\/signal$/.test(u)) fail('RELAY_URL must be https://<host>/api/signal');
  return u;
}

if (mode === 'pair') {
  const KS_URL = String(process.env.KS_URL || '');
  const keyId = String(process.env.KEY_ID || '');
  if (!/^https:\/\/[^/]+\/.*\/$/.test(KS_URL)) fail('KS_URL must be an https address ending with /');
  if (!KEY_ID.test(keyId)) fail('KEY_ID must be a fixed key version in Key Vault');
  const code = String(process.env.KODE || '').trim().toUpperCase();
  if (!/^[A-Z0-9-]{6,20}$/.test(code)) fail('the pairing code looks wrong');
  const keyRes = await kv(`${keyId}?api-version=7.4`);
  if (!keyRes.ok) fail(`Key Vault did not give the key (${keyRes.status}).`);
  const jwk = (await keyRes.json()).key;
  if (!jwk || !['EC', 'EC-HSM'].includes(jwk.kty) || jwk.crv !== 'P-256') fail('the key is not EC P-256');
  const publicKey = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' });
  const request = {
    v: 1,
    type: 'pair',
    code,
    spki: b64url(publicKey.export({ format: 'der', type: 'spki' })),
    at: new Date().toISOString(),
    nonce: b64url(randomBytes(16)),
  };
  const bytes = requestBytes(request);
  const r = await kv(`${keyId}/sign?api-version=7.4`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ alg: 'ES256', value: b64url(createHash('sha256').update(bytes).digest()) }),
  });
  if (!r.ok) fail(`Key Vault did not sign (${r.status}).`);
  const sig = b64url(p1363ToDer(Buffer.from(String((await r.json()).value || ''), 'base64url')));
  if (!verifyBytes(publicKey, bytes, sig)) fail('the signature from Key Vault does not match the key');
  const res = await fetch(new URL('v1/pair', KS_URL), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ request, sig }), redirect: 'error' });
  const out = await res.json().catch(() => ({}));
  if (!res.ok) fail(`Kill-Switch refused the pairing (${res.status} ${out.error || ''}). Has the code expired (10 minutes) or been used? Make a new one.`);
  if (!/^[A-Za-z0-9_-]{1,80}$/.test(String(out.enforcer))) fail('Kill-Switch answered without an id');
  // The control plane computes the fingerprint itself; it MUST be our key's.
  if (out.fingerprint !== fingerprintOf(publicKey)) fail("Kill-Switch's fingerprint does not match the relay key. Do NOT confirm anything in the dashboard.");
  console.log(`ENFORCER=${out.enforcer}`);
  console.log(`FINGERPRINT=${out.fingerprint}`);
} else if (mode === 'test') {
  const url = relayUrl();
  const kind = String(process.env.TEST_KIND || '');
  if (!/^[a-z0-9_]{1,40}$/.test(kind)) fail('TEST_KIND is missing');
  const secret = await readSecret();
  const body = JSON.stringify({ kind });
  // The relay may still be starting after its settings changed: a few tries on 503.
  let res;
  for (let i = 0; i < 8; i++) {
    res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-KS-Relay-Signature': signRelayRequest(secret, body) }, body, redirect: 'error' }).catch(() => null);
    if (res && res.status !== 503 && res.status !== 404) break;
    await new Promise((r) => setTimeout(r, 15_000));
  }
  const out = res ? await res.json().catch(() => ({})) : {};
  console.log(`STATUS=${res ? res.status : 'no answer'}${out.error ? ` ${out.error}` : ''}${out.status ? ` (control plane ${out.status})` : ''}`);
  if (!res || res.status !== 202) process.exit(1);
} else {
  const url = relayUrl();
  const outFile = String(process.env.ENV_OUT || '');
  if (!outFile) fail('ENV_OUT is missing');
  const secret = await readSecret();
  writeFileSync(outFile, `KS_RELAY_URL=${url}\nKS_RELAY_SECRET=${secret}\n`, { mode: 0o600 });
}
