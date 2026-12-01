import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, type KeyObject } from 'node:crypto';
import { test } from 'node:test';
import {
  BlobCommandSource,
  ConflictError,
  GraphClient,
  ControlPlaneSource,
  loadSettings,
  MemoryStateStore,
  runCycle,
  TableStateStore,
  type CommandSource,
  type M365,
  type PolicyInfo,
  type PolicyState,
} from '../src/connector/index.ts';
import { fingerprintOf, kidOf, signBytes, signingBytes, spkiDer, type EnforcerConfig, type Json } from '../src/protocol/index.ts';

const T0 = Date.parse('2026-12-01T10:00:00.000Z');
const GROUP = '0b7c2a1e-1111-4111-8111-111111111111';
const ALICE = '5f2b6c1e-0000-4000-8000-000000000001';
const BOB = '5f2b6c1e-0000-4000-8000-000000000002';
const GLASS = '9e9e9e9e-0000-4000-8000-00000000b6a5';
const POLICY = 'aa11bb22-0000-4000-8000-0000000000c1';

const keypair = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const platform = keypair();
const c1 = keypair();
const c2 = keypair();

function config(over: Partial<EnforcerConfig> = {}): EnforcerConfig {
  return {
    tenant: 't1',
    enforcer: 'e1',
    platformKeys: new Map([[kidOf(platform.publicKey), platform.publicKey]]),
    controllerKeys: new Map([
      [kidOf(c1.publicKey), c1.publicKey],
      [kidOf(c2.publicKey), c2.publicKey],
    ]),
    platformMaxLevel: 1,
    requireTwoForTenantLockdown: true,
    ...over,
  };
}

let seq = 0;
function command(
  o: { action?: 'raise' | 'release'; user?: string; group?: string; tenant?: boolean; level: number; expiresAt?: string | null; now?: number },
  signers: { kp: { privateKey: KeyObject; publicKey: KeyObject }; role: 'platform' | 'controller' }[],
) {
  const now = o.now ?? T0;
  const envelope = {
    v: 1,
    id: `cmd_${++seq}`,
    tenant: 't1',
    enforcer: 'e1',
    seq,
    action: o.action ?? 'raise',
    scope: o.tenant ? { type: 'tenant' } : o.group ? { type: 'group', id: o.group } : { type: 'user', id: o.user ?? ALICE },
    level: o.level,
    expiresAt: o.expiresAt ?? null,
    reason: 'test',
    issuedAt: new Date(now).toISOString(),
    notAfter: new Date(now + 60_000).toISOString(),
    nonce: randomBytes(16).toString('base64url'),
  };
  const bytes = signingBytes(envelope as Json);
  return {
    envelope,
    signatures: signers.map((s) => ({ kid: kidOf(s.kp.publicKey), role: s.role, sig: signBytes(s.kp.privateKey, bytes) })),
  };
}

class FakeM365 implements M365 {
  members = new Set<string>();
  calls: string[] = [];
  failAdd = false;
  failEnable = false;
  policies = new Map<string, PolicyInfo>([
    [POLICY, { id: POLICY, displayName: 'Kill-Switch Level 1 (organisation)', state: 'enabledForReportingButNotEnforced', excludeUsers: [GLASS] }],
  ]);
  async getPolicy(id: string): Promise<PolicyInfo> {
    const p = this.policies.get(id);
    if (!p) throw new Error('no such policy');
    return { ...p, excludeUsers: [...p.excludeUsers] };
  }
  async setPolicyState(id: string, state: PolicyState): Promise<void> {
    if (this.failEnable && state === 'enabled') throw new Error('graph down');
    this.calls.push(`policy ${id} ${state}`);
    const p = this.policies.get(id);
    if (p) p.state = state;
  }
  async listGroupUserIds(): Promise<Set<string>> {
    return new Set(this.members);
  }
  async addGroupMember(_g: string, u: string): Promise<void> {
    if (this.failAdd) throw new Error('graph down');
    this.calls.push(`add ${u}`);
    this.members.add(u);
  }
  async removeGroupMember(_g: string, u: string): Promise<void> {
    this.calls.push(`remove ${u}`);
    this.members.delete(u);
  }
  async revokeSessions(u: string): Promise<void> {
    this.calls.push(`revoke ${u}`);
  }
}

class Queue implements CommandSource {
  items: unknown[] = [];
  async fetch(): Promise<unknown[]> {
    const out = this.items;
    this.items = [];
    return out;
  }
}

function setup(mode: 'enforce' | 'report-only' = 'enforce', cfg = config()) {
  const store = new MemoryStateStore();
  const m365 = new FakeM365();
  const source = new Queue();
  const reportOnlyMemo: { last?: string; at?: number } = {};
  const rejectionMemo = new Map<string, number>();
  let now = T0;
  const run = () =>
    runCycle({
      config: cfg,
      mode,
      level1GroupId: GROUP,
      tenantLevel1PolicyIds: [POLICY],
      breakGlassUserIds: [GLASS],
      store,
      source,
      m365,
      reportOnlyMemo,
      rejectionMemo,
      now: () => now,
    });
  return { store, m365, source, run, setNow: (t: number) => (now = t) };
}

const stored = (s: MemoryStateStore) => JSON.parse(s.text ?? 'null');

test('report-only decides and remembers, but changes nothing in Microsoft 365', async () => {
  const { store, m365, source, run } = setup('report-only');
  source.items.push(command({ level: 1 }, [{ kp: c1, role: 'controller' }]));
  const r = await run();
  assert.equal(r.ok, true);
  assert.deepEqual(r.decisions.map((d) => d.decision), ['applied']);
  assert.deepEqual(r.plan?.add, [ALICE]);
  assert.deepEqual(r.plan?.revoke, [ALICE]);
  assert.deepEqual(m365.calls, []);
  assert.equal(stored(store).levels[`user:${ALICE}`].level, 1);
  assert.deepEqual(stored(store).applied, {});
});

test('level 1 for one user: added to the group and signed out, once', async () => {
  const { store, m365, source, run } = setup();
  source.items.push(command({ level: 1 }, [{ kp: c1, role: 'controller' }]));
  const r = await run();
  assert.equal(r.ok, true);
  assert.deepEqual(m365.calls, [`add ${ALICE}`, `revoke ${ALICE}`]);
  assert.equal(stored(store).applied[ALICE].level, 1);
  const r2 = await run();
  assert.equal(r2.ok, true);
  assert.deepEqual(m365.calls, [`add ${ALICE}`, `revoke ${ALICE}`], 'nothing more on the next cycle');
});

test('the control plane alone can raise to its limit, not above', async () => {
  const { m365, source, run } = setup();
  source.items.push(command({ level: 2, user: BOB }, [{ kp: platform, role: 'platform' }]));
  source.items.push(command({ level: 1 }, [{ kp: platform, role: 'platform' }]));
  const r = await run();
  assert.deepEqual(r.decisions.map((d) => d.code ?? d.decision), ['not_authorized', 'applied']);
  assert.deepEqual([...m365.members], [ALICE]);
});

test('opening needs two controllers; then the connector removes its own member', async () => {
  const { store, m365, source, run } = setup();
  source.items.push(command({ level: 1 }, [{ kp: c1, role: 'controller' }]));
  await run();
  source.items.push(command({ action: 'release', level: 0 }, [{ kp: c1, role: 'controller' }, { kp: platform, role: 'platform' }]));
  let r = await run();
  assert.equal(r.decisions[0]?.code, 'not_authorized');
  assert.ok(m365.members.has(ALICE));
  source.items.push(command({ action: 'release', level: 0 }, [{ kp: c1, role: 'controller' }, { kp: c2, role: 'controller' }]));
  r = await run();
  assert.equal(r.decisions[0]?.decision, 'applied');
  assert.deepEqual(r.done.removed, [ALICE]);
  assert.equal(m365.members.size, 0);
  assert.deepEqual(stored(store).applied, {});
});

test('an expired level is lifted by the next cycle', async () => {
  const { m365, source, run, setNow } = setup();
  source.items.push(command({ level: 1, expiresAt: new Date(T0 + 3_600_000).toISOString() }, [{ kp: platform, role: 'platform' }]));
  await run();
  assert.ok(m365.members.has(ALICE));
  setNow(T0 + 3_600_001);
  const r = await run();
  assert.deepEqual(r.done.removed, [ALICE]);
});

test('members the connector did not add are never removed, even after the state is lost', async () => {
  const { store, m365, source, run } = setup();
  m365.members.add(BOB); // put there by an administrator
  source.items.push(command({ level: 1 }, [{ kp: c1, role: 'controller' }]));
  await run();
  // The state store is wiped: an empty state must not open anything.
  store.text = null;
  const r = await run();
  assert.deepEqual(r.plan?.unmanaged, [ALICE, BOB]);
  assert.deepEqual(r.done.removed, []);
  assert.deepEqual([...m365.members].sort(), [ALICE, BOB]);
});

test('an unreadable state stops the cycle before anything happens', async () => {
  const { store, m365, source, run } = setup();
  store.broken = true;
  source.items.push(command({ level: 1 }, [{ kp: c1, role: 'controller' }]));
  const r = await run();
  assert.equal(r.ok, false);
  assert.equal(r.stopped, 'state_unreadable');
  assert.deepEqual(m365.calls, []);
});

test('the level is remembered before enforcing, and enforcement is retried', async () => {
  const { store, m365, source, run } = setup();
  m365.failAdd = true;
  source.items.push(command({ level: 1 }, [{ kp: c1, role: 'controller' }]));
  const r = await run();
  assert.equal(r.ok, false);
  assert.equal(stored(store).levels[`user:${ALICE}`].level, 1);
  assert.ok(stored(store).applied[ALICE], 'marked as ours before the add');
  m365.failAdd = false;
  const r2 = await run();
  assert.equal(r2.ok, true);
  assert.deepEqual(r2.done.added, [ALICE]);
});

test('level 2 for a user gets the level-1 measures for now, revoked once, reported as partial', async () => {
  const { store, m365, source, run } = setup();
  source.items.push(command({ level: 2 }, [{ kp: c1, role: 'controller' }]));
  const r = await run();
  assert.deepEqual(r.plan?.partial, [ALICE]);
  assert.equal(stored(store).applied[ALICE].level, 1);
  await run();
  assert.deepEqual(m365.calls.filter((c) => c.startsWith('revoke')), [`revoke ${ALICE}`]);
});

test('organisation-wide level 1 switches the policy on, and two controllers switch it back', async () => {
  const { store, m365, source, run } = setup();
  source.items.push(command({ tenant: true, level: 1 }, [{ kp: platform, role: 'platform' }]));
  let r = await run();
  assert.equal(r.ok, true, r.errors.join('; '));
  assert.deepEqual(r.done.enabled, [POLICY]);
  assert.equal(m365.policies.get(POLICY)?.state, 'enabled');
  assert.deepEqual(stored(store).policies[POLICY].previous, 'enabledForReportingButNotEnforced');
  r = await run();
  assert.deepEqual(m365.calls, [`policy ${POLICY} enabled`], 'nothing more on the next cycle');
  source.items.push(command({ tenant: true, action: 'release', level: 0 }, [{ kp: c1, role: 'controller' }, { kp: c2, role: 'controller' }]));
  r = await run();
  assert.deepEqual(r.done.restored, [POLICY]);
  assert.equal(m365.policies.get(POLICY)?.state, 'enabledForReportingButNotEnforced', 'back to its own earlier state');
  assert.deepEqual(stored(store).policies, {});
});

test('organisation-wide: the control plane alone cannot go above its limit', async () => {
  const { m365, source, run } = setup();
  source.items.push(command({ tenant: true, level: 2 }, [{ kp: platform, role: 'platform' }]));
  const r = await run();
  assert.equal(r.decisions[0]?.code, 'not_authorized');
  assert.deepEqual(m365.calls, []);
});

test('a policy that does not exclude the break-glass account is never switched on', async () => {
  const { m365, source, run } = setup();
  m365.policies.get(POLICY)!.excludeUsers = [];
  source.items.push(command({ tenant: true, level: 1 }, [{ kp: c1, role: 'controller' }]));
  const r = await run();
  assert.equal(r.ok, false);
  assert.deepEqual(r.tenant?.blocked, [{ id: POLICY, missing: [GLASS] }]);
  assert.equal(m365.policies.get(POLICY)?.state, 'enabledForReportingButNotEnforced');
});

test('a policy already on, not by the connector, is left on when the level ends', async () => {
  const { m365, source, run } = setup();
  m365.policies.get(POLICY)!.state = 'enabled';
  source.items.push(command({ tenant: true, level: 1 }, [{ kp: c1, role: 'controller' }]));
  let r = await run();
  assert.deepEqual(r.tenant?.unmanaged, [POLICY]);
  source.items.push(command({ tenant: true, action: 'release', level: 0 }, [{ kp: c1, role: 'controller' }, { kp: c2, role: 'controller' }]));
  r = await run();
  assert.deepEqual(r.done.restored, []);
  assert.equal(m365.policies.get(POLICY)?.state, 'enabled');
});

test('organisation-wide: recorded before switching on, retried after a failure', async () => {
  const { store, m365, source, run } = setup();
  m365.failEnable = true;
  source.items.push(command({ tenant: true, level: 1 }, [{ kp: c1, role: 'controller' }]));
  let r = await run();
  assert.equal(r.ok, false);
  assert.ok(stored(store).policies[POLICY], 'recorded as ours before the switch');
  m365.failEnable = false;
  r = await run();
  assert.deepEqual(r.done.enabled, [POLICY]);
  assert.equal(stored(store).policies[POLICY].previous, 'enabledForReportingButNotEnforced');
});

test('organisation-wide in report-only: nothing switched on', async () => {
  const { m365, source, run } = setup('report-only');
  source.items.push(command({ tenant: true, level: 1 }, [{ kp: c1, role: 'controller' }]));
  const r = await run();
  assert.deepEqual(r.tenant?.enable.map((p) => p.id), [POLICY]);
  assert.deepEqual(m365.calls, []);
});

test('a lost state never switches a policy off', async () => {
  const { store, m365, source, run } = setup();
  source.items.push(command({ tenant: true, level: 1 }, [{ kp: c1, role: 'controller' }]));
  await run();
  store.text = null;
  const r = await run();
  assert.deepEqual(r.done.restored, []);
  assert.equal(m365.policies.get(POLICY)?.state, 'enabled');
});

test('a break-glass account is never put in the level-1 group', async () => {
  const { m365, source, run } = setup();
  source.items.push(command({ level: 1, user: GLASS }, [{ kp: c1, role: 'controller' }]));
  const r = await run();
  assert.deepEqual(r.plan?.protected, [GLASS]);
  assert.deepEqual(m365.calls, []);
});

test('group scope is kept in the state and reported as not enforced yet', async () => {
  const { store, m365, source, run } = setup();
  source.items.push(command({ group: GROUP, level: 1 }, [{ kp: c1, role: 'controller' }]));
  const r = await run();
  assert.equal(r.ok, true);
  assert.ok(r.errors.includes(`not enforced yet: group:${GROUP}`));
  assert.equal(stored(store).levels[`group:${GROUP}`].level, 1);
  assert.deepEqual(m365.calls, []);
});

test('a user scope that is not an object id is not sent to Graph', async () => {
  const { m365, source, run } = setup();
  source.items.push(command({ level: 1, user: 'alice@example.com' }, [{ kp: c1, role: 'controller' }]));
  const r = await run();
  assert.deepEqual(r.plan?.badIds, ['user:alice@example.com']);
  assert.deepEqual(m365.calls, []);
});

test('resent old commands are not audited again', async () => {
  const { store, source, run } = setup();
  const cmd = command({ level: 1 }, [{ kp: c1, role: 'controller' }]);
  source.items.push(cmd);
  await run();
  source.items.push(cmd);
  const r = await run();
  assert.deepEqual(r.decisions, []);
  assert.equal(store.audit.filter((a) => a.kind === 'command').length, 1);
});

// ---- Graph client ----

function graphWith(responses: (url: string, init: RequestInit) => Response) {
  const seen: { url: string; method: string }[] = [];
  const g = new GraphClient(
    { token: async () => 'tok' },
    async (url, init) => {
      seen.push({ url, method: String(init.method) });
      return responses(url, init);
    },
    async () => {},
  );
  return { g, seen };
}

test('Graph: follows nextLink only inside Graph', async () => {
  const { g } = graphWith((url) =>
    url.includes('skiptoken')
      ? Response.json({ value: [{ id: BOB }], '@odata.nextLink': 'https://evil.example/steal' })
      : Response.json({ value: [{ id: ALICE.toUpperCase() }], '@odata.nextLink': 'https://graph.microsoft.com/v1.0/groups/x/members?$skiptoken=1' }),
  );
  await assert.rejects(g.listGroupUserIds(GROUP), /non-Graph URL/);
});

test('Graph: lists members, treats "already a member" as done, retries on 429', async () => {
  let n = 0;
  const { g, seen } = graphWith((url, init) => {
    if (init.method === 'GET') return Response.json({ value: [{ id: ALICE.toUpperCase() }, { id: 'not-a-guid' }] });
    if (url.endsWith('/members/$ref') && n++ === 0) return new Response('', { status: 429, headers: { 'Retry-After': '1' } });
    if (url.endsWith('/members/$ref')) return new Response('{"error":{"message":"One or more added object references already exist"}}', { status: 400 });
    return new Response(null, { status: 204 });
  });
  assert.deepEqual([...(await g.listGroupUserIds(GROUP))], [ALICE]);
  await g.addGroupMember(GROUP, ALICE);
  await g.revokeSessions(ALICE);
  assert.equal(seen.filter((s) => s.url.endsWith('/members/$ref')).length, 2);
  assert.ok(seen.some((s) => s.url === `https://graph.microsoft.com/v1.0/users/${ALICE}/revokeSignInSessions`));
  await assert.rejects(g.revokeSessions('../me'), /not an object id/);
});

// ---- Storage, source, settings, fingerprint ----

test('Table store: 404 is a first run, 412 is a conflict', async () => {
  const s = new TableStateStore('https://acct.table.core.windows.net', 'e1', { token: async () => 'tok' }, 'killswitch', async (url, init) => {
    if (init.method === 'GET') return new Response('', { status: 404 });
    if (init.method === 'PUT') return new Response('', { status: 412 });
    return new Response(null, { status: 204 });
  });
  const loaded = await s.load();
  assert.equal(loaded.etag, null);
  await assert.rejects(s.save(loaded.state, 'W/"x"'), ConflictError);
  assert.throws(() => new TableStateStore('https://evil.example', 'e1', { token: async () => 'tok' }), /table.core.windows.net/);
});

test('Control plane must be HTTPS', () => {
  const key = async () => {
    throw new Error('unused');
  };
  assert.throws(() => new ControlPlaneSource('http://kill-switch.example', 'e1', key), /HTTPS/);
  assert.doesNotThrow(() => new ControlPlaneSource('https://kill-switch.example', 'e1', key));
});

test('Settings: report-only by default, strict values', () => {
  const env = { KS_TENANT: 't1', KS_ENFORCER: 'e1', KS_LEVEL1_GROUP_ID: GROUP, KS_CONTROLLER_KEYS: spkiDer(c1.publicKey).toString('base64url') };
  const s = loadSettings(env, []);
  assert.equal(s.mode, 'report-only');
  assert.equal(s.config.platformMaxLevel, 1);
  assert.equal(s.config.requireTwoForTenantLockdown, true);
  assert.equal(s.config.controllerKeys.size, 1);
  assert.throws(() => loadSettings({ ...env, KS_MODE: 'on' }, []), /KS_MODE/);
  assert.throws(() => loadSettings({ ...env, KS_PLATFORM_MAX_LEVEL: '4' }, []), /MAX_LEVEL/);
  assert.throws(() => loadSettings({ ...env, KS_LEVEL1_GROUP_ID: 'x' }, []), /object id/);
  assert.throws(() => loadSettings({ ...env, KS_CONTROLLER_KEYS: 'abc' }, []), /P-256/);
  assert.throws(() => loadSettings({ ...env, KS_TENANT_LEVEL1_POLICY_IDS: POLICY }, []), /break-glass/);
  const t = loadSettings({ ...env, KS_TENANT_LEVEL1_POLICY_IDS: POLICY.toUpperCase(), KS_BREAK_GLASS_USER_IDS: GLASS }, []);
  assert.deepEqual(t.tenantLevel1PolicyIds, [POLICY]);
  assert.throws(() => loadSettings({ ...env, KS_BREAK_GLASS_USER_IDS: 'x' }, []), /object id/);
  const same = spkiDer(c1.publicKey).toString('base64url');
  assert.throws(() => loadSettings({ ...env, KS_CONTROLLER_KEYS: same }, [same]), /cannot be a platform key/);
});

test('Fingerprint: 12 base32 characters in groups of four, stable per key', () => {
  const f = fingerprintOf(c1.publicKey);
  assert.match(f, /^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$/);
  assert.equal(fingerprintOf(c1.publicKey), f);
  assert.notEqual(fingerprintOf(c2.publicKey), f);
});

test('Graph: reads a policy and only ever changes its state', async () => {
  const { g, seen } = graphWith((_url, init) =>
    init.method === 'GET'
      ? Response.json({ id: POLICY, displayName: 'KS', state: 'disabled', conditions: { users: { excludeUsers: [GLASS.toUpperCase()] } } })
      : new Response(null, { status: 204 }),
  );
  const p = await g.getPolicy(POLICY);
  assert.deepEqual(p.excludeUsers, [GLASS]);
  assert.equal(p.state, 'disabled');
  await g.setPolicyState(POLICY, 'enabled');
  const patch = seen.find((s) => s.method === 'PATCH');
  assert.equal(patch?.url, `https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies/${POLICY}`);
});

test('Commands blob: managed identity, no SAS, 404 is no commands', async () => {
  assert.throws(() => new BlobCommandSource('https://acct.blob.core.windows.net/c/x.json?sig=abc', { token: async () => 't' }), /SAS/);
  assert.throws(() => new BlobCommandSource('https://evil.example/c/x.json', { token: async () => 't' }), /blob.core.windows.net/);
  let auth = '';
  const src = new BlobCommandSource('https://acct.blob.core.windows.net/commands/commands.json', { token: async () => 'tok' }, async (_u, init) => {
    auth = String((init.headers as Record<string, string>).Authorization);
    return new Response('[{"a":1}]');
  });
  assert.deepEqual(await src.fetch(), [{ a: 1 }]);
  assert.equal(auth, 'Bearer tok');
  const missing = new BlobCommandSource('https://acct.blob.core.windows.net/commands/commands.json', { token: async () => 'tok' }, async () => new Response('', { status: 404 }));
  assert.deepEqual(await missing.fetch(), []);
});

test('report-only audits the same "would do" once, again when it changes or after a day', async () => {
  const { store, source, run, setNow } = setup('report-only');
  source.items.push(command({ level: 1 }, [{ kp: c1, role: 'controller' }]));
  await run();
  await run();
  await run();
  const wouldDo = () => store.audit.filter((a) => a.kind === 'enforce' && a.detail?.startsWith('report-only')).length;
  assert.equal(wouldDo(), 1, 'not every 30 seconds');
  source.items.push(command({ level: 1, user: BOB }, [{ kp: c1, role: 'controller' }]));
  await run();
  assert.equal(wouldDo(), 2, 'again when it changes');
  setNow(T0 + 24 * 60 * 60_000);
  source.items.push(command({ level: 1, expiresAt: null, now: T0 + 24 * 60 * 60_000 }, [{ kp: c1, role: 'controller' }]));
  await run();
  assert.equal(wouldDo(), 3, 'and at least once a day');
});

test('a rejected command that stays in the source is audited once, and again after a day', async () => {
  const { store, source, run, setNow } = setup('report-only');
  // As in the pilot: an expired command left in the commands blob.
  const stale = command({ level: 1, user: BOB, now: T0 - 10 * 60_000 }, [{ kp: platform, role: 'platform' }]);
  for (let i = 0; i < 3; i++) {
    source.items.push(stale);
    await run();
    setNow(T0 + (i + 1) * 30_000);
  }
  assert.equal(store.audit.filter((e) => e.code === 'expired').length, 1);
  setNow(T0 + 24 * 60 * 60_000 + 1);
  source.items.push(stale);
  const r = await run();
  assert.deepEqual(r.decisions.map((d) => d.code), ['expired']);
  assert.equal(store.audit.filter((e) => e.code === 'expired').length, 2);
});
