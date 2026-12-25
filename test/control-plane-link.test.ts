import assert from 'node:assert/strict';
import { createPrivateKey, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  ControlPlaneSource,
  FileEnforcerKey,
  loadSettings,
  MemoryStateStore,
  p1363ToDer,
  pairWithControlPlane,
  runCycle,
  type M365,
} from '../src/connector/index.ts';
import {
  fingerprintOf,
  kidOf,
  levelsInForce,
  publicKeyFrom,
  requestBytes,
  signBytes,
  signingBytes,
  spkiDer,
  verifyBytes,
  type EnforcerRequest,
  type Json,
} from '../src/protocol/index.ts';
import { PLATFORM_KEYS } from '../src/release/platform-keys.ts';

const T0 = Date.parse('2026-12-01T10:00:00.000Z');
const GROUP = '0b7c2a1e-1111-4111-8111-111111111111';

function enforcerKey() {
  return FileEnforcerKey.fromKey(generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey);
}

/** A fake control plane that records what it got and checks the signature like the real one. */
function fakeControlPlane(key: FileEnforcerKey, answer: unknown[] = [], status = 200) {
  const seen: { url: string; request: EnforcerRequest; ok: boolean }[] = [];
  const fetchFn = async (url: string, init: RequestInit) => {
    const body = JSON.parse(String(init.body)) as { request: EnforcerRequest; sig: string };
    seen.push({ url, request: body.request, ok: verifyBytes(key.publicKey, requestBytes(body.request), body.sig) });
    return new Response(JSON.stringify(status === 200 ? { commands: answer } : { error: 'x' }), { status });
  };
  return { seen, fetchFn };
}

test('status: signed with the enforcer key, carries levels and results, `at` strictly increasing', async () => {
  const key = enforcerKey();
  const cp = fakeControlPlane(key);
  const src = new ControlPlaneSource('https://cp.example/api', 'enf_1', async () => key, cp.fetchFn, () => T0);
  src.report([{ seq: 3, result: 'applied' }]);
  await src.fetch(3, [{ scope: { type: 'user', id: 'u1' }, level: 1, expiresAt: null }]);
  await src.fetch(3);
  assert.equal(cp.seen[0]?.url, 'https://cp.example/api/v1/enforcers/enf_1/status');
  assert.ok(cp.seen.every((x) => x.ok), 'every request verifies with the enforcer key');
  const [a, b] = cp.seen.map((x) => x.request) as [Extract<EnforcerRequest, { type: 'status' }>, Extract<EnforcerRequest, { type: 'status' }>];
  assert.equal(a.lastSeq, 3);
  assert.deepEqual(a.results, [{ seq: 3, result: 'applied' }]);
  assert.equal(a.levels.length, 1);
  assert.deepEqual(b.results, [], 'delivered results are not sent again');
  assert.ok(b.at > a.at, 'a later status has a later `at`, even within the same millisecond');
  assert.notEqual(a.nonce, b.nonce);
  assert.deepEqual(a.features, ['planned_travel'], 'says it understands planned trips (§1.2.1)');
  src.reportOnly = true;
  await src.fetch(3);
  assert.deepEqual((cp.seen[2]!.request as { features?: string[] }).features, ['planned_travel', 'report_only'], 'the test week is said in every status (§7)');
  assert.equal((a as { allowedCountries?: unknown }).allowedCountries, undefined, 'no allowed countries set: not said');
});

test('status: carries the allowed countries, sorted (§7)', async () => {
  const key = enforcerKey();
  const cp = fakeControlPlane(key);
  const src = new ControlPlaneSource('https://cp.example/api', 'enf_1', async () => key, cp.fetchFn, () => T0);
  src.allowedCountries = ['SE', 'DK', 'NO'];
  await src.fetch(0);
  assert.deepEqual((cp.seen[0]?.request as { allowedCountries?: string[] }).allowedCountries, ['DK', 'NO', 'SE']);
  assert.ok(cp.seen[0]?.ok, 'and it is signed with the rest');
});

test('status: carries the user level policies once the connector has read them (§6)', async () => {
  const key = enforcerKey();
  const cp = fakeControlPlane(key);
  const src = new ControlPlaneSource('https://cp.example/api', 'enf_1', async () => key, cp.fetchFn, () => T0);
  await src.fetch(0);
  assert.equal((cp.seen[0]?.request as { userPolicies?: unknown }).userPolicies, undefined, 'not read yet: not said');
  src.userPolicies([{ level: 1, state: 'enabledForReportingButNotEnforced' }, { level: 2, state: 'enabled' }]);
  await src.fetch(0);
  await src.fetch(0);
  for (const s of cp.seen.slice(1)) {
    assert.deepEqual((s.request as { userPolicies?: unknown }).userPolicies, [{ level: 1, state: 'enabledForReportingButNotEnforced' }, { level: 2, state: 'enabled' }], 'in every status');
    assert.ok(s.ok, 'and signed with the rest');
  }
});

test('status: results are kept when the control plane does not answer', async () => {
  const key = enforcerKey();
  const down = fakeControlPlane(key, [], 503);
  const src = new ControlPlaneSource('https://cp.example/api', 'enf_1', async () => key, down.fetchFn, () => T0);
  src.report([{ seq: 7, result: 'rejected:not_authorized' }]);
  await assert.rejects(src.fetch(7), /HTTP 503/);
  await assert.rejects(src.fetch(7), /HTTP 503/);
  assert.deepEqual((down.seen[1]?.request as { results: unknown }).results, [{ seq: 7, result: 'rejected:not_authorized' }]);
});

test('pairing: the code and the public key, signed with that key', async () => {
  const key = enforcerKey();
  let got: { request: EnforcerRequest; sig: string } | undefined;
  const out = await pairWithControlPlane('https://cp.example/api', 'abcd-efgh-ijkl-mnop', key, async (url, init) => {
    assert.equal(url, 'https://cp.example/api/v1/pair');
    got = JSON.parse(String(init.body));
    return new Response(JSON.stringify({ tenant: 'org_1', enforcer: 'enf_1', fingerprint: fingerprintOf(key.publicKey) }), { status: 201 });
  }, () => T0);
  assert.equal(out.enforcer, 'enf_1');
  assert.equal(got?.request.type, 'pair');
  assert.equal((got?.request as { code: string }).code, 'ABCD-EFGH-IJKL-MNOP');
  assert.equal((got?.request as { spki: string }).spki, key.spki);
  assert.ok(verifyBytes(publicKeyFrom(key.spki), requestBytes(got!.request), got!.sig));
  await assert.rejects(
    pairWithControlPlane('https://cp.example/api', 'x', key, async () => new Response(JSON.stringify({ error: 'bad_code' }), { status: 400 })),
    /bad_code/,
  );
});

test('the cycle sends what is in force and reports its decisions', async () => {
  const platform = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const key = enforcerKey();
  const envelope = {
    v: 1, id: 'cmd_1', tenant: 't1', enforcer: 'e1', seq: 1, action: 'raise', scope: { type: 'user', id: '5f2b6c1e-0000-4000-8000-000000000001' },
    level: 1, expiresAt: null, reason: 'risky_user', issuedAt: new Date(T0).toISOString(), notAfter: new Date(T0 + 60_000).toISOString(),
    nonce: randomBytes(16).toString('base64url'),
  };
  const cmd = { envelope, signatures: [{ kid: kidOf(platform.publicKey), role: 'platform', sig: signBytes(platform.privateKey, signingBytes(envelope as Json)) }] };
  let calls = 0;
  const cp = fakeControlPlane(key);
  const source = new ControlPlaneSource('https://cp.example/api', 'e1', async () => key, async (u, i) => {
    calls++;
    return calls === 1 ? new Response(JSON.stringify({ commands: [cmd] })) : cp.fetchFn(u, i);
  }, () => T0);
  const m365: M365 = {
    listGroupUserIds: async () => new Set<string>(),
    getPolicy: async () => { throw new Error('none'); },
    setPolicyState: async () => {},
    addGroupMember: async () => {},
    removeGroupMember: async () => {},
    revokeSessions: async () => {},
    findGroups: async () => [],
    findPolicies: async () => [],
    createGroup: async () => { throw new Error('no'); },
    createPolicy: async () => { throw new Error('no'); },
    getUserConsent: async () => [],
    setUserConsent: async () => {},
    userDeviceIds: async () => [],
    findNamedLocations: async () => [],
    createNamedLocation: async () => { throw new Error('no'); },
    getLocationCountries: async () => [],
    setLocationCountries: async () => {},
  };
  const store = new MemoryStateStore();
  const deps = {
    config: { tenant: 't1', enforcer: 'e1', platformKeys: new Map([[kidOf(platform.publicKey), platform.publicKey]]), controllerKeys: new Map(), platformMaxLevel: 1 as const, requireTwoForTenantLockdown: true },
    mode: 'report-only' as const, level1GroupId: GROUP, store, source, m365, now: () => T0,
  };
  await runCycle(deps);
  // Reported in the same cycle, right after the decision, not 30 seconds later.
  assert.equal(calls, 2, 'one status to fetch, one to report at once');
  const second = cp.seen[0]?.request as Extract<EnforcerRequest, { type: 'status' }>;
  assert.deepEqual(second.results, [{ seq: 1, result: 'applied' }]);
  assert.equal(second.lastSeq, 1);
  assert.deepEqual(second.levels, [{ scope: envelope.scope, level: 1, expiresAt: null }]);
});

test('levels in force leave out expired levels', () => {
  const levels = levelsInForce({ lastSeq: 2, levels: { tenant: { level: 1, expiresAt: '2026-12-01T09:00:00.000Z' }, 'group:g1': { level: 2, expiresAt: null } } }, T0);
  assert.deepEqual(levels, [{ scope: { type: 'group', id: 'g1' }, level: 2, expiresAt: null }]);
});

test('Key Vault ES256 (r‖s) converts to DER that verifies', () => {
  const vectors = JSON.parse(readFileSync(new URL('../test-vectors/v1.json', import.meta.url), 'utf8'));
  const priv = createPrivateKey({ key: Buffer.from(vectors.keys.controllerA.privateKeyPkcs8, 'base64url'), format: 'der', type: 'pkcs8' });
  const pub = publicKeyFrom(vectors.keys.controllerA.publicKeySpki);
  for (let i = 0; i < 50; i++) {
    const bytes = randomBytes(33);
    const der = p1363ToDer(sign('sha256', bytes, { key: priv, dsaEncoding: 'ieee-p1363' }));
    assert.ok(verifyBytes(pub, bytes, der.toString('base64url')));
  }
});

test('the release pins the kill-switch.com key 7LIU-F3JX-2W3M', () => {
  assert.equal(PLATFORM_KEYS.length, 1);
  const k = publicKeyFrom(PLATFORM_KEYS[0] as string);
  assert.equal(kidOf(k), '-tFC7TfVtsVNP4kefxHo7b');
  assert.equal(fingerprintOf(k), '7LIU-F3JX-2W3M');
  assert.equal(spkiDer(k).toString('base64url'), PLATFORM_KEYS[0]);
});

test('a control plane needs the enforcer key', () => {
  const env = { KS_TENANT: 't1', KS_ENFORCER: 'e1', KS_LEVEL1_GROUP_ID: GROUP, KS_CONTROL_PLANE_URL: 'https://cp.example/api' };
  assert.throws(() => loadSettings(env, []), /KS_ENFORCER_KEY/);
  const s = loadSettings({ ...env, KS_ENFORCER_KEY: 'https://v.vault.azure.net/keys/enforcer-signing/0123456789abcdef0123456789abcdef' }, []);
  assert.equal(s.controlPlaneUrl, 'https://cp.example/api');
});

test('a status that cannot be sent at once keeps its results for the next cycle', async () => {
  const key = enforcerKey();
  let n = 0;
  const seen: EnforcerRequest[] = [];
  const src = new ControlPlaneSource('https://cp.example/api', 'e1', async () => key, async (_u, init) => {
    n++;
    seen.push(JSON.parse(String(init.body)).request);
    return n === 1 ? new Response('{}', { status: 503 }) : new Response(JSON.stringify({ commands: [] }));
  }, () => T0);
  src.report([{ seq: 4, result: 'applied' }]);
  await assert.rejects(src.flush(4, []));
  await src.fetch(4);
  assert.deepEqual((seen[1] as { results: unknown }).results, [{ seq: 4, result: 'applied' }]);
});

test('status: `pending: true` says the fingerprint is not confirmed yet; only information', async () => {
  const key = enforcerKey();
  let pending = true;
  const fetchFn = async () => new Response(JSON.stringify({ commands: [], ...(pending ? { pending: true } : {}) }), { status: 200 });
  const src = new ControlPlaneSource('https://cp.example/api', 'enf_1', async () => key, fetchFn, () => T0);
  assert.deepEqual(await src.fetch(0), []);
  assert.equal(src.awaitingConfirmation, true);
  pending = false;
  await src.fetch(0);
  assert.equal(src.awaitingConfirmation, false, 'confirmed: the log stops asking');
});
