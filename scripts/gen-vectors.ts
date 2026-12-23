/**
 * Generates test-vectors/v1.json (PROTOCOL.md §8). Run with `npm run vectors`.
 *
 * Keys are reused from the existing file when it is there, so regenerating only changes the
 * signatures (ECDSA signatures are randomised). The private keys in the file are TEST KEYS ONLY.
 * The expected decisions are written by hand below, not computed by the implementation, so the
 * tests check the implementation against the protocol and not against itself.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { canonicalJson, signingBytes, type Json } from '../src/protocol/canonical.ts';
import { b64url, kidOf, signBytes, spkiDer } from '../src/protocol/keys.ts';

const OUT = new URL('../test-vectors/v1.json', import.meta.url);
const NAMES = ['platform', 'platform2', 'controllerA', 'controllerB', 'controllerC', 'outsider'] as const;
type Name = (typeof NAMES)[number];

const old = existsSync(OUT) ? JSON.parse(readFileSync(OUT, 'utf8')) : null;
const priv: Record<Name, KeyObject> = {} as Record<Name, KeyObject>;
for (const n of NAMES) {
  const stored = old?.keys?.[n]?.privateKeyPkcs8;
  priv[n] = stored
    ? createPrivateKey({ key: Buffer.from(stored, 'base64url'), format: 'der', type: 'pkcs8' })
    : generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
}
const pub = (n: Name) => createPublicKey(priv[n]);
const kid = (n: Name) => kidOf(pub(n));

const TENANT = 'org_vectors';
const ENFORCER = 'enf_vectors';
const NOW = '2026-12-01T12:00:00.000Z';
const at = (offsetSec: number) => new Date(Date.parse(NOW) + offsetSec * 1000).toISOString();

const config = {
  tenant: TENANT,
  enforcer: ENFORCER,
  platformKeys: ['platform', 'platform2'],
  controllerKeys: ['controllerA', 'controllerB', 'controllerC'],
  platformMaxLevel: 1,
  requireTwoForTenantLockdown: true,
};

type Env = Record<string, Json>;
let nonceN = 0;
function env(over: Partial<Env> = {}): Env {
  nonceN += 1;
  return {
    v: 1,
    id: `cmd_${String(nonceN).padStart(4, '0')}`,
    tenant: TENANT,
    enforcer: ENFORCER,
    seq: 10,
    action: 'raise',
    scope: { type: 'user', id: '11111111-2222-3333-4444-555555555555' },
    level: 1,
    expiresAt: null,
    reason: 'risky_user',
    issuedAt: at(-30),
    notAfter: at(240),
    nonce: b64url(Buffer.from(`vector-nonce-${String(nonceN).padStart(3, '0')}`).subarray(0, 16)),
    ...over,
  };
}
function sig(e: Env, n: Name, role?: 'platform' | 'controller') {
  return { kid: kid(n), role: role ?? (n.startsWith('platform') ? 'platform' : 'controller'), sig: signBytes(priv[n], signingBytes(e)) };
}
const cmd = (e: Env, ...signers: Name[]) => ({ envelope: e, signatures: signers.map((n) => sig(e, n)) });
const empty = { lastSeq: 9, levels: {} };

type Expect = { decision: 'applied' | 'noop' | 'rejected'; code?: string; state?: Json };
const cases: Array<{ name: string; description: string; now: string; state: Json; command: Json; expect: Expect }> = [];
function add(name: string, description: string, command: unknown, expect: Expect, state: Json = empty, now = NOW) {
  cases.push({ name, description, now, state, command: command as Json, expect });
}
const USER = 'user:11111111-2222-3333-4444-555555555555';

// --- allowed ---
add('platform-raise-user-1', 'The control plane alone may raise a user to level 1 (= platformMaxLevel).',
  cmd(env(), 'platform'), { decision: 'applied', state: { lastSeq: 10, levels: { [USER]: { level: 1, expiresAt: null } } } });
add('platform2-rotation', 'A second pinned control-plane key (rotation) is accepted.',
  cmd(env(), 'platform2'), { decision: 'applied', state: { lastSeq: 10, levels: { [USER]: { level: 1, expiresAt: null } } } });
add('platform-raise-tenant-1-expiry', 'Tenant-wide level 1 with an expiry.',
  cmd(env({ scope: { type: 'tenant' }, expiresAt: at(7200) }), 'platform'),
  { decision: 'applied', state: { lastSeq: 10, levels: { tenant: { level: 1, expiresAt: at(7200) } } } });
add('controller-raise-user-2', 'One controller may raise above platformMaxLevel.',
  cmd(env({ level: 2 }), 'controllerA'), { decision: 'applied', state: { lastSeq: 10, levels: { [USER]: { level: 2, expiresAt: null } } } });
add('platform-plus-controller-group-3', 'Group level 3 with one controller (two are only required tenant-wide).',
  cmd(env({ scope: { type: 'group', id: 'grp-finance' }, level: 3 }), 'platform', 'controllerA'),
  { decision: 'applied', state: { lastSeq: 10, levels: { 'group:grp-finance': { level: 3, expiresAt: null } } } });
add('two-controllers-tenant-3', 'Tenant-wide lockdown with two controllers.',
  cmd(env({ scope: { type: 'tenant' }, level: 3 }), 'controllerA', 'controllerB'),
  { decision: 'applied', state: { lastSeq: 10, levels: { tenant: { level: 3, expiresAt: null } } } });
const closed2 = { lastSeq: 9, levels: { [USER]: { level: 2, expiresAt: null } } };
add('release-two-controllers', 'Opening takes two controllers.',
  cmd(env({ action: 'release', level: 0 }), 'controllerA', 'controllerB'), { decision: 'applied', state: { lastSeq: 10, levels: {} } }, closed2);
add('release-partial', 'Lowering from 2 to 1 is a release and takes two controllers.',
  cmd(env({ action: 'release', level: 1 }), 'controllerB', 'controllerC'),
  { decision: 'applied', state: { lastSeq: 10, levels: { [USER]: { level: 1, expiresAt: null } } } }, closed2);
{
  const e = env();
  const reordered: Record<string, Json> = {};
  for (const k of Object.keys(e).reverse()) reordered[k] = e[k];
  add('key-order-irrelevant', 'The signature covers the canonical form, so key order in transit does not matter.',
    { signatures: [sig(e, 'platform')], envelope: reordered }, { decision: 'applied', state: { lastSeq: 10, levels: { [USER]: { level: 1, expiresAt: null } } } });
}

// --- no-ops (authorised, nothing tightens or opens; seq still advances) ---
add('raise-not-tightening', 'Raising to the level already in force without expiry is a no-op.',
  cmd(env({ level: 2 }), 'controllerA'), { decision: 'noop', state: { lastSeq: 10, levels: closed2.levels } }, closed2);
const exp1 = { lastSeq: 9, levels: { [USER]: { level: 1, expiresAt: at(3600) } } };
add('raise-extends-expiry', 'Same level, later expiry: tightens.',
  cmd(env({ expiresAt: at(7200) }), 'platform'), { decision: 'applied', state: { lastSeq: 10, levels: { [USER]: { level: 1, expiresAt: at(7200) } } } }, exp1);
add('raise-shorter-expiry', 'Same level, earlier expiry: not a tightening, so a no-op (shortening is opening).',
  cmd(env({ expiresAt: at(600) }), 'platform'), { decision: 'noop', state: { lastSeq: 10, levels: exp1.levels } }, exp1);
add('raise-permanent', 'Same level, no expiry over an expiring level: tightens.',
  cmd(env(), 'platform'), { decision: 'applied', state: { lastSeq: 10, levels: { [USER]: { level: 1, expiresAt: null } } } }, exp1);
const expired3 = { lastSeq: 9, levels: { [USER]: { level: 3, expiresAt: at(-60) } } };
add('expired-counts-as-zero', 'An expired level counts as 0, so level 1 tightens it.',
  cmd(env(), 'platform'), { decision: 'applied', state: { lastSeq: 10, levels: { [USER]: { level: 1, expiresAt: null } } } }, expired3);
add('release-not-lower', 'Releasing to a level that is not lower than the one in force is a no-op.',
  cmd(env({ action: 'release', level: 2 }), 'controllerA', 'controllerB'), { decision: 'noop', state: { lastSeq: 10, levels: closed2.levels } }, closed2);

// --- rejected: authorisation ---
add('platform-above-max', 'The control plane alone cannot go above platformMaxLevel.',
  cmd(env({ level: 2 }), 'platform'), { decision: 'rejected', code: 'not_authorized' });
add('tenant-3-one-controller', 'Tenant-wide lockdown needs two controllers (requireTwoForTenantLockdown).',
  cmd(env({ scope: { type: 'tenant' }, level: 3 }), 'platform', 'controllerA'), { decision: 'rejected', code: 'not_authorized' });
add('release-one-controller', 'One controller cannot open.',
  cmd(env({ action: 'release', level: 0 }), 'controllerA'), { decision: 'rejected', code: 'not_authorized' }, closed2);
add('release-platform-plus-one', 'The control plane never counts towards opening.',
  cmd(env({ action: 'release', level: 0 }), 'platform', 'controllerA'), { decision: 'rejected', code: 'not_authorized' }, closed2);
{
  const e = env({ action: 'release', level: 0 });
  add('release-same-controller-twice', 'The same controller twice counts once.',
    { envelope: e, signatures: [sig(e, 'controllerA'), sig(e, 'controllerA')] }, { decision: 'rejected', code: 'not_authorized' }, closed2);
}

// --- rejected: signatures ---
add('unknown-key', 'A key the enforcer does not know rejects the command, even next to valid ones.',
  cmd(env(), 'platform', 'outsider'), { decision: 'rejected', code: 'unknown_key' });
{
  const e = env({ level: 2 });
  add('role-mismatch', 'A controller key presented as platform (or the reverse) is rejected.',
    { envelope: e, signatures: [sig(e, 'controllerA', 'platform')] }, { decision: 'rejected', code: 'role_mismatch' });
}
{
  const e = env();
  const s = sig(e, 'platform');
  add('tampered-envelope', 'A field changed after signing (level 1 → 3) breaks the signature.',
    { envelope: { ...e, level: 3 }, signatures: [s] }, { decision: 'rejected', code: 'bad_signature' });
  const other = env({ id: 'cmd_other' });
  add('signature-from-other-command', 'A valid signature over another envelope does not count.',
    { envelope: e, signatures: [{ ...sig(other, 'platform') }] }, { decision: 'rejected', code: 'bad_signature' });
}

// --- rejected: envelope, target, time, replay ---
add('wrong-tenant', 'A command for another organisation.', cmd(env({ tenant: 'org_other' }), 'platform'), { decision: 'rejected', code: 'wrong_target' });
add('wrong-enforcer', 'A command for another enforcer.', cmd(env({ enforcer: 'enf_other' }), 'platform'), { decision: 'rejected', code: 'wrong_target' });
add('expired', 'Past notAfter.', cmd(env({ issuedAt: at(-400), notAfter: at(-100) }), 'platform'), { decision: 'rejected', code: 'expired' });
add('not-yet-valid', 'issuedAt more than 2 minutes in the future.',
  cmd(env({ issuedAt: at(180), notAfter: at(400) }), 'platform'), { decision: 'rejected', code: 'not_yet_valid' });
add('validity-too-long', 'notAfter more than 5 minutes after issuedAt.',
  cmd(env({ notAfter: at(300) }), 'platform'), { decision: 'rejected', code: 'bad_validity' });
add('replay', 'A seq not higher than the last one applied.', cmd(env({ seq: 9 }), 'platform'), { decision: 'rejected', code: 'replay' });
add('unknown-field', 'An extra field in the envelope.', cmd({ ...env(), extra: 'x' }, 'platform'), { decision: 'rejected', code: 'bad_envelope' });
add('raise-to-zero', 'raise must be to level 1–3.', cmd(env({ level: 0 }), 'platform'), { decision: 'rejected', code: 'bad_envelope' });
add('release-with-expiry', 'An opened level never expires back to closed.',
  cmd(env({ action: 'release', level: 0, expiresAt: at(600) }), 'controllerA', 'controllerB'), { decision: 'rejected', code: 'bad_envelope' }, closed2);
add('bad-timestamp', 'Timestamps are toISOString() form exactly.',
  cmd(env({ issuedAt: '2026-12-01T11:59:30Z' }), 'platform'), { decision: 'rejected', code: 'bad_envelope' });
add('no-signatures', 'At least one signature.', { envelope: env(), signatures: [] }, { decision: 'rejected', code: 'bad_command' });

const keys: Record<string, Json> = {};
for (const n of NAMES) {
  keys[n] = {
    kid: kid(n),
    publicKeySpki: b64url(spkiDer(pub(n))),
    privateKeyPkcs8: b64url(priv[n].export({ format: 'der', type: 'pkcs8' }) as Buffer),
  };
}
const canonicalInputs: Json[] = [
  { b: 2, a: [3, { d: null, c: true }], 'é': 'ø' },
  { scope: { type: 'user', id: 'x' }, level: 1 },
  // A status request (§6) with the optional `userPolicies` field.
  {
    v: 1, type: 'status', enforcer: 'enf_1', lastSeq: 42, levels: [], results: [],
    userPolicies: [{ level: 1, state: 'enabledForReportingButNotEnforced' }, { level: 2, state: 'enabled' }],
    at: '2026-12-23T12:00:00.000Z', nonce: 'AAAAAAAAAAAAAAAAAAAAAA',
  },
];
const canonicalExamples = canonicalInputs.map((input) => ({ input, output: canonicalJson(input) }));

const doc = {
  description: 'Kill-Switch protocol v1 test vectors (PROTOCOL.md §8). Private keys are TEST KEYS ONLY.',
  protocol: 1,
  signingPrefix: 'KS-CMD-v1\\n',
  keys,
  config,
  canonical: canonicalExamples,
  cases,
};
writeFileSync(OUT, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${cases.length} cases to test-vectors/v1.json`);
