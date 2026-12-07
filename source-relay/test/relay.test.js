import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as cryptoSign, createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { canonicalJson, fingerprintOf, p1363ToDer, requestBytes, verifyBytes } from '../src/protocol.js';
import { createRelay, relayConfig, signRelayRequest, PER_KIND_PER_HOUR, TOTAL_PER_HOUR } from '../src/relay.js';
import { keyVaultSigner } from '../src/vault.js';

const SECRET = 'x'.repeat(48);
const ENV = {
  KS_CONTROL_PLANE_URL: 'https://panel.example.test/api/',
  KS_SOURCE_KEY_ID: 'https://kv-test.vault.azure.net/keys/source-signing/0123456789abcdef0123456789abcdef',
  KS_SOURCE_ENFORCER: 'enf_relaytest',
  KS_SOURCE: 'fagerholmbiler',
  KS_RELAY_KINDS: 'fb_sms_loft,fb_koder_nummer',
  KS_RELAY_TEST_KIND: 'fb_test',
  KS_RELAY_SECRET: SECRET,
};

function localSigner() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return { publicKey, sign: async (bytes) => cryptoSign('sha256', bytes, { key: privateKey, dsaEncoding: 'der' }).toString('base64url') };
}

function setup({ env = ENV, signer = localSigner(), status = 202, t0 = Date.parse('2026-12-07T18:00:00Z') } = {}) {
  const posts = [];
  let t = t0;
  const fetchFn = async (url, init) => {
    posts.push({ url, body: JSON.parse(init.body) });
    return { ok: status < 300, status };
  };
  const log = { log() {}, warn() {} };
  const relay = createRelay({ env, signer, fetchFn, now: () => t, log });
  const send = (obj, { secret = SECRET, raw, header } = {}) => {
    const body = raw ?? JSON.stringify(obj);
    return relay.handle(header ?? signRelayRequest(secret, body, { nowS: Math.floor(t / 1000) }), body);
  };
  return { relay, posts, send, signer, advance: (ms) => (t += ms) };
}

test('protocol.js matches the connector test vectors (canonical JSON)', () => {
  const v = JSON.parse(readFileSync(new URL('../../test-vectors/v1.json', import.meta.url), 'utf8'));
  assert.ok(v.canonical.length > 0);
  for (const c of v.canonical) assert.equal(canonicalJson(c.input), c.output);
});

test('a signed request becomes a level-0 tenant signal, signed by the relay and verifiable', async () => {
  const s = setup();
  const out = await s.send({ kind: 'fb_sms_loft', count: 40, windowMin: 1440 });
  assert.equal(out.status, 202);
  assert.equal(s.posts.length, 1);
  const { url, body } = s.posts[0];
  assert.equal(url, 'https://panel.example.test/api/v1/enforcers/enf_relaytest/signals');
  const sig = body.signal ?? body.request.signal;
  assert.equal(sig.level, 0);
  assert.deepEqual(sig.scope, { type: 'tenant' });
  assert.equal(sig.source, 'fagerholmbiler');
  assert.equal(sig.kind, 'fb_sms_loft');
  assert.equal(sig.count, 40);
  assert.equal(sig.windowMin, 1440);
  assert.equal(sig.label, null);
  assert.equal(sig.country, null);
  assert.match(sig.id, /^[A-Za-z0-9_-]{8,80}$/);
  assert.ok(verifyBytes(s.signer.publicKey, requestBytes(body.request), body.sig), 'signature verifies');
});

test('the test kind is always allowed; other kinds are not', async () => {
  const s = setup();
  assert.equal((await s.send({ kind: 'fb_test' })).status, 202);
  assert.equal((await s.send({ kind: 'nordcell_new_device' })).body.error, 'kind_not_allowed');
});

test('wrong secret, stale time, a replayed nonce and a missing header are refused', async () => {
  const s = setup();
  const body = JSON.stringify({ kind: 'fb_test' });
  assert.equal((await s.send({ kind: 'fb_test' }, { secret: 'y'.repeat(48) })).status, 401);
  const old = signRelayRequest(SECRET, body, { nowS: Math.floor(Date.parse('2026-12-07T17:50:00Z') / 1000) });
  assert.equal((await s.relay.handle(old, body)).status, 401);
  const h = signRelayRequest(SECRET, body, { nowS: Math.floor(Date.parse('2026-12-07T18:00:00Z') / 1000) });
  assert.equal((await s.relay.handle(h, body)).status, 202);
  assert.equal((await s.relay.handle(h, body)).status, 401, 'same nonce twice');
  assert.equal((await s.relay.handle(null, body)).status, 401);
  // The HMAC covers the body: the same header with another body fails.
  const h2 = signRelayRequest(SECRET, body, { nowS: Math.floor(Date.parse('2026-12-07T18:00:00Z') / 1000) });
  assert.equal((await s.relay.handle(h2, JSON.stringify({ kind: 'fb_sms_loft' }))).status, 401);
  assert.equal(s.posts.length, 1);
});

test('only kind, count and windowMin: an extra field (a mail, a name) is refused', async () => {
  const s = setup();
  assert.equal((await s.send({ kind: 'fb_test', label: 'anna@example.com' })).body.error, 'unknown_field');
  assert.equal((await s.send({ kind: 'fb_test', count: -1 })).body.error, 'bad_number');
  assert.equal((await s.send({ kind: 'fb_test', count: 1.5 })).body.error, 'bad_number');
  assert.equal((await s.send({ kind: 'fb_test', count: '3' })).body.error, 'bad_number');
  assert.equal((await s.send(null, { raw: '[1]' })).body.error, 'bad_json');
  assert.equal((await s.send(null, { raw: 'x'.repeat(2000) })).status, 413);
  assert.equal(s.posts.length, 0);
});

test('rate limits: per kind and in total per hour, then free again', async () => {
  const s = setup({ env: { ...ENV, KS_RELAY_KINDS: Array.from({ length: 10 }, (_, i) => `fb_k${i}`).join(',') } });
  for (let i = 0; i < PER_KIND_PER_HOUR; i++) assert.equal((await s.send({ kind: 'fb_k0' })).status, 202);
  assert.equal((await s.send({ kind: 'fb_k0' })).status, 429);
  let n = PER_KIND_PER_HOUR;
  for (let k = 1; n < TOTAL_PER_HOUR; k++) for (let i = 0; i < PER_KIND_PER_HOUR && n < TOTAL_PER_HOUR; i++, n++) assert.equal((await s.send({ kind: `fb_k${k}` })).status, 202);
  assert.equal((await s.send({ kind: 'fb_k9' })).status, 429, 'total limit');
  s.advance(3600e3 + 1);
  assert.equal((await s.send({ kind: 'fb_k0' })).status, 202);
});

test('`at` grows from signal to signal, also within the same millisecond', async () => {
  const s = setup();
  await s.send({ kind: 'fb_test' });
  await s.send({ kind: 'fb_sms_loft' });
  const [a, b] = s.posts.map((p) => Date.parse(p.body.request.at));
  assert.ok(b > a);
});

test('not configured: 503 with the names of what is missing, never a value', async () => {
  const s = setup({ env: { ...ENV, KS_RELAY_SECRET: '@Microsoft.KeyVault(SecretUri=https://x)' } });
  const out = await s.send({ kind: 'fb_test' });
  assert.equal(out.status, 503);
  assert.deepEqual(relayConfig({ ...ENV, KS_RELAY_SECRET: 'short' }).missing, ['KS_RELAY_SECRET']);
  assert.deepEqual(relayConfig({ ...ENV, KS_CONTROL_PLANE_URL: 'http://panel.example.test/' }).missing, ['KS_CONTROL_PLANE_URL']);
  assert.deepEqual(relayConfig({ ...ENV, KS_RELAY_KINDS: 'Bad-Kind' }).missing, ['KS_RELAY_KINDS']);
});

test('a signature that does not match the key is never sent', async () => {
  const good = localSigner();
  const other = localSigner();
  const s = setup({ signer: { publicKey: good.publicKey, sign: other.sign } });
  assert.equal((await s.send({ kind: 'fb_test' })).status, 502);
  assert.equal(s.posts.length, 0);
});

test('control plane refusing gives 502 with its status', async () => {
  const s = setup({ status: 409 });
  const out = await s.send({ kind: 'fb_test' });
  assert.equal(out.status, 502);
  assert.equal(out.body.status, 409);
});

test('keyVaultSigner: reads the public key, converts Key Vault r||s to DER, fingerprint is stable', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const bytes = requestBytes({ v: 1, type: 'signal' });
  const fetchFn = async (url, init) => {
    if (!init?.method) return { ok: true, json: async () => ({ key: { kty: 'EC-HSM', crv: 'P-256', x: jwk.x, y: jwk.y } }) };
    // Key Vault gets the SHA-256 digest and answers with r||s (IEEE P1363).
    assert.equal(JSON.parse(init.body).value, createHash('sha256').update(bytes).digest('base64url'));
    const rs = cryptoSign('sha256', bytes, { key: privateKey, dsaEncoding: 'ieee-p1363' });
    return { ok: true, json: async () => ({ value: rs.toString('base64url') }) };
  };
  const signer = await keyVaultSigner(ENV.KS_SOURCE_KEY_ID, async () => 'tok', fetchFn);
  const sig = await signer.sign(bytes);
  assert.ok(verifyBytes(publicKey, bytes, sig));
  assert.equal(fingerprintOf(signer.publicKey), fingerprintOf(publicKey));
  assert.throws(() => p1363ToDer(Buffer.alloc(10)));
  await assert.rejects(keyVaultSigner('https://evil.example/keys/x/1', async () => 't'));
});
