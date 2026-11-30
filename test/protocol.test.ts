import assert from 'node:assert/strict';
import { createPrivateKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  canonicalJson,
  fingerprintOf,
  decide,
  kidOf,
  publicKeyFrom,
  signBytes,
  signingBytes,
  verifyBytes,
  type EnforcerConfig,
  type EnforcerState,
  type Json,
  type Level,
} from '../src/protocol/index.ts';

const vectors = JSON.parse(readFileSync(new URL('../test-vectors/v1.json', import.meta.url), 'utf8'));

function configFrom(v: typeof vectors): EnforcerConfig {
  const key = (name: string) => publicKeyFrom(v.keys[name].publicKeySpki);
  const map = (names: string[]) => new Map(names.map((n) => [v.keys[n].kid as string, key(n)]));
  return {
    tenant: v.config.tenant,
    enforcer: v.config.enforcer,
    platformKeys: map(v.config.platformKeys),
    controllerKeys: map(v.config.controllerKeys),
    platformMaxLevel: v.config.platformMaxLevel as Level,
    requireTwoForTenantLockdown: v.config.requireTwoForTenantLockdown,
  };
}

test('canonical JSON matches the vectors', () => {
  for (const c of vectors.canonical) assert.equal(canonicalJson(c.input), c.output);
  assert.throws(() => canonicalJson(1.5 as Json), /safe integers/);
});

test('kid is the first 22 base64url chars of SHA-256(SPKI DER)', () => {
  for (const [name, k] of Object.entries<{ kid: string; publicKeySpki: string }>(vectors.keys)) {
    assert.equal(kidOf(publicKeyFrom(k.publicKeySpki)), k.kid, name);
  }
});

test('only P-256 keys are accepted', () => {
  assert.throws(() => publicKeyFrom('AAAA'));
});

test('a signature made now verifies, and fails on other bytes', () => {
  const k = vectors.keys.controllerA;
  const priv = createPrivateKey({ key: Buffer.from(k.privateKeyPkcs8, 'base64url'), format: 'der', type: 'pkcs8' });
  const bytes = signingBytes({ a: 1 });
  const sig = signBytes(priv, bytes);
  assert.ok(verifyBytes(publicKeyFrom(k.publicKeySpki), bytes, sig));
  assert.ok(!verifyBytes(publicKeyFrom(k.publicKeySpki), signingBytes({ a: 2 }), sig));
  assert.ok(!verifyBytes(publicKeyFrom(k.publicKeySpki), bytes, 'not-a-signature'));
});

const config = configFrom(vectors);
for (const c of vectors.cases) {
  test(`vector: ${c.name}`, () => {
    const state = structuredClone(c.state) as EnforcerState;
    const before = structuredClone(state);
    const d = decide(config, state, structuredClone(c.command), Date.parse(c.now));
    assert.equal(d.decision, c.expect.decision, `${c.name}: ${c.description}`);
    if (c.expect.code) assert.equal(d.decision === 'rejected' ? d.code : undefined, c.expect.code, c.name);
    if (c.expect.state) assert.deepEqual(d.state, c.expect.state, c.name);
    if (d.decision === 'rejected') assert.deepEqual(d.state, before, 'a rejected command never changes the state');
    assert.deepEqual(state, before, 'decide() never mutates its input state');
  });
}

test('the vectors cover every reject code', () => {
  const codes = new Set(vectors.cases.filter((c: { expect: { code?: string } }) => c.expect.code).map((c: { expect: { code: string } }) => c.expect.code));
  for (const code of ['bad_command', 'bad_envelope', 'wrong_target', 'bad_validity', 'not_yet_valid', 'expired', 'replay', 'unknown_key', 'role_mismatch', 'bad_signature', 'not_authorized']) {
    assert.ok(codes.has(code), `missing a vector for ${code}`);
  }
});

test('platformMaxLevel is the enforcer’s own setting, not the command’s', () => {
  const strict = { ...config, platformMaxLevel: 0 as Level };
  const c = vectors.cases.find((x: { name: string }) => x.name === 'platform-raise-user-1');
  const d = decide(strict, structuredClone(c.state), structuredClone(c.command), Date.parse(c.now));
  assert.equal(d.decision, 'rejected');
  assert.equal(d.decision === 'rejected' && d.code, 'not_authorized');
});

test('fingerprint (PROTOCOL.md §9.3) of the platform test key', () => {
  assert.equal(fingerprintOf(publicKeyFrom(vectors.keys.platform.publicKeySpki)), 'NZNK-M5IL-ACUE');
});
