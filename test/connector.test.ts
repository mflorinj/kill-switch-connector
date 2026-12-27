import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, type KeyObject } from 'node:crypto';
import { test } from 'node:test';
import {
  BlobCommandSource,
  ConflictError,
  GraphClient,
  GraphError,
  ControlPlaneSource,
  loadSettings,
  MemoryStateStore,
  parseState,
  runCycle,
  TableStateStore,
  type CommandSource,
  type Defender,
  type M365,
  type PolicyInfo,
  type PolicyState,
} from '../src/connector/index.ts';
import { fingerprintOf, kidOf, signBytes, signingBytes, spkiDer, type EnforcerConfig, type Json } from '../src/protocol/index.ts';

const T0 = Date.parse('2026-12-01T10:00:00.000Z');
const GROUP = '0b7c2a1e-1111-4111-8111-111111111111';
const GROUP2 = '0b7c2a1e-2222-4222-8222-222222222222';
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
  o: { action?: 'raise' | 'release'; user?: string; group?: string; tenant?: boolean; country?: string; level: number; expiresAt?: string | null; now?: number },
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
    scope: o.tenant ? { type: 'tenant' } : o.country ? { type: 'country', id: o.country } : o.group ? { type: 'group', id: o.group } : { type: 'user', id: o.user ?? ALICE },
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
  members2 = new Set<string>();
  calls: string[] = [];
  failAdd = false;
  failEnable = false;
  consent: string[] = ['microsoft-user-default-low'];
  devices = new Map<string, string[]>();
  groups: { id: string; displayName: string }[] = [];
  created: Record<string, unknown>[] = [];
  policies = new Map<string, PolicyInfo>([
    [POLICY, { id: POLICY, displayName: 'Kill-Switch Level 1 (organisation)', state: 'enabledForReportingButNotEnforced', excludeUsers: [GLASS] }],
  ]);
  other = new Map<string, Set<string>>();
  private set(g: string): Set<string> {
    if (g === GROUP2) return this.members2;
    if (g === GROUP) return this.members;
    if (!this.other.has(g)) this.other.set(g, new Set());
    return this.other.get(g) as Set<string>;
  }
  async getPolicy(id: string): Promise<PolicyInfo> {
    const p = this.policies.get(id);
    if (!p) throw new Error('no such policy');
    return { ...p, excludeUsers: [...p.excludeUsers], ...(p.excludeGroups ? { excludeGroups: [...p.excludeGroups] } : {}) };
  }
  async setPolicyState(id: string, state: PolicyState): Promise<void> {
    if (this.failEnable && state === 'enabled') throw new Error('graph down');
    this.calls.push(`policy ${id} ${state}`);
    const p = this.policies.get(id);
    if (p) p.state = state;
  }
  async listGroupUserIds(g: string): Promise<Set<string>> {
    return new Set(this.set(g));
  }
  async addGroupMember(g: string, u: string): Promise<void> {
    if (this.failAdd) throw new Error('graph down');
    this.calls.push(g === GROUP2 ? `add2 ${u}` : g === GROUP ? `add ${u}` : `add ${g} ${u}`);
    this.set(g).add(u);
  }
  async removeGroupMember(g: string, u: string): Promise<void> {
    this.calls.push(g === GROUP2 ? `remove2 ${u}` : g === GROUP ? `remove ${u}` : `remove ${g} ${u}`);
    this.set(g).delete(u);
  }
  async revokeSessions(u: string): Promise<void> {
    this.calls.push(`revoke ${u}`);
  }
  async findGroups(name: string) {
    return this.groups.filter((g) => g.displayName === name);
  }
  async findPolicies(name: string) {
    return [...this.policies.values()].filter((p) => p.displayName === name).map((p) => ({ id: p.id, displayName: p.displayName }));
  }
  async createGroup(name: string): Promise<string> {
    const id = name === 'Kill-Switch Level 2' ? GROUP2 : name === 'Kill-Switch Level 1' ? GROUP : `ee000000-0000-4000-8000-${String(this.groups.length + 1).padStart(12, '0')}`;
    this.groups.push({ id, displayName: name });
    this.calls.push(`create group ${name}`);
    return id;
  }
  async createPolicy(body: Record<string, unknown>): Promise<string> {
    const id = `cc000000-0000-4000-8000-${String(this.created.length + 1).padStart(12, '0')}`;
    this.created.push(body);
    const users = (body.conditions as { users: { excludeUsers: string[]; excludeGroups?: string[]; includeGroups?: string[] } }).users;
    this.policies.set(id, {
      id,
      displayName: String(body.displayName),
      state: body.state as PolicyState,
      excludeUsers: [...users.excludeUsers],
      excludeGroups: [...(users.excludeGroups ?? [])],
      includeGroups: [...(users.includeGroups ?? [])],
    });
    this.calls.push(`create policy ${String(body.displayName)} ${String(body.state)}`);
    return id;
  }
  async getUserConsent(): Promise<string[]> {
    return [...this.consent];
  }
  async setUserConsent(ids: string[]): Promise<void> {
    this.calls.push(`consent ${ids.join(',') || 'none'}`);
    this.consent = [...ids];
  }
  async userDeviceIds(u: string): Promise<string[]> {
    return this.devices.get(u) ?? [];
  }
  locations = new Map<string, { displayName: string; countries: string[] }>();
  async findNamedLocations(name: string) {
    return [...this.locations].filter(([, l]) => l.displayName === name).map(([id, l]) => ({ id, displayName: l.displayName }));
  }
  async createNamedLocation(body: Record<string, unknown>): Promise<string> {
    const id = `dd000000-0000-4000-8000-${String(this.locations.size + 1).padStart(12, '0')}`;
    this.locations.set(id, { displayName: String(body.displayName), countries: [...(body.countriesAndRegions as string[])] });
    this.calls.push(`create location ${(body.countriesAndRegions as string[]).join(',')}`);
    return id;
  }
  async getLocationCountries(id: string): Promise<string[]> {
    const l = this.locations.get(id);
    if (!l) throw new Error('no such location');
    return [...l.countries].sort();
  }
  async setLocationCountries(id: string, countries: readonly string[]): Promise<void> {
    const l = this.locations.get(id);
    if (!l) throw new Error('no such location');
    l.countries = [...countries];
    this.calls.push(`location ${countries.join(',')}`);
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

function setup(mode: 'enforce' | 'report-only' = 'enforce', cfg = config(), extra: { allowedCountries?: ReadonlySet<string>; setup?: 'create' | 'off'; allowedOnly?: 'off' | 'report-only' | 'on' } = {}) {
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
      ...extra,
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

// ---------- Levels 2 and 3, setup ----------

class FakeDefender implements Defender {
  machines = new Map<string, string[]>();
  calls: string[] = [];
  async machinesForDevice(dev: string): Promise<string[]> {
    return this.machines.get(dev) ?? [];
  }
  async isolate(m: string): Promise<void> {
    this.calls.push(`isolate ${m}`);
  }
  async release(m: string): Promise<void> {
    this.calls.push(`release ${m}`);
  }
}

const P2 = 'aa11bb22-0000-4000-8000-0000000000c2';
const P3 = 'aa11bb22-0000-4000-8000-0000000000c3';
const DEV = 'dddddddd-0000-4000-8000-000000000001';
const MACHINE = 'a'.repeat(40);

function setupL2(mode: 'enforce' | 'report-only' = 'enforce', o: { defender?: boolean; consent?: boolean } = {}) {
  const store = new MemoryStateStore();
  const m365 = new FakeM365();
  m365.policies.set(P2, { id: P2, displayName: 'Kill-Switch Level 2 (organisation)', state: 'disabled', excludeUsers: [GLASS] });
  m365.policies.set(P3, { id: P3, displayName: 'Kill-Switch Level 3 (organisation)', state: 'disabled', excludeUsers: [GLASS] });
  const defender = o.defender ? new FakeDefender() : null;
  const source = new Queue();
  let now = T0;
  const run = () =>
    runCycle({
      config: config(),
      mode,
      level1GroupId: GROUP,
      level2GroupId: GROUP2,
      tenantLevel1PolicyIds: [POLICY],
      tenantLevel2PolicyIds: [P2],
      tenantLevel3PolicyIds: [P3],
      consentAtLevel2: o.consent ?? true,
      defender,
      breakGlassUserIds: [GLASS],
      store,
      source,
      m365,
      now: () => now,
    });
  return { store, m365, defender, source, run, setNow: (t: number) => (now = t) };
}

const both = [{ kp: c1, role: 'controller' as const }, { kp: c2, role: 'controller' as const }];

test('level 2 for a user: both groups, signed out; opening to 1 leaves level 2 only; 0 opens all', async () => {
  const { store, m365, source, run } = setupL2();
  source.items.push(command({ level: 2 }, [{ kp: c1, role: 'controller' }]));
  let r = await run();
  assert.equal(r.ok, true, r.errors.join('; '));
  assert.deepEqual(r.plan?.partial, []);
  assert.deepEqual(m365.calls, [`add ${ALICE}`, `add2 ${ALICE}`, `revoke ${ALICE}`]);
  assert.equal(stored(store).applied[ALICE].l2, true);
  assert.equal(stored(store).applied[ALICE].level, 2);
  await run();
  assert.equal(m365.calls.length, 3, 'nothing more on the next cycle');
  source.items.push(command({ action: 'release', level: 1 }, both));
  r = await run();
  assert.deepEqual(r.done.removed2, [ALICE]);
  assert.ok(m365.members.has(ALICE) && !m365.members2.has(ALICE), 'still at level 1');
  assert.equal(stored(store).applied[ALICE].l2, undefined);
  source.items.push(command({ action: 'release', level: 0 }, both));
  r = await run();
  assert.deepEqual(r.done.removed, [ALICE]);
  assert.deepEqual(stored(store).applied, {});
});

test('level 3 for a user gets the level-2 measures, not reported as partial', async () => {
  const { m365, source, run } = setupL2();
  source.items.push(command({ level: 3 }, [{ kp: c1, role: 'controller' }]));
  const r = await run();
  assert.deepEqual(r.plan?.partial, []);
  assert.ok(m365.members2.has(ALICE));
});

test('a level-2 member the connector did not add is never removed', async () => {
  const { m365, source, run } = setupL2();
  m365.members2.add(BOB);
  source.items.push(command({ level: 2 }, [{ kp: c1, role: 'controller' }]));
  await run();
  source.items.push(command({ action: 'release', level: 0 }, both));
  const r = await run();
  assert.ok(m365.members2.has(BOB));
  assert.ok(r.plan?.unmanaged.includes(BOB));
});

test('organisation-wide level 2: policies 1 and 2 on, consent off; opening restores both', async () => {
  const { store, m365, source, run } = setupL2();
  source.items.push(command({ tenant: true, level: 2 }, [{ kp: c1, role: 'controller' }]));
  let r = await run();
  assert.equal(r.ok, true, r.errors.join('; '));
  assert.deepEqual(r.done.enabled.sort(), [POLICY, P2].sort());
  assert.equal(m365.policies.get(P3)?.state, 'disabled', 'not lockdown');
  assert.deepEqual(m365.consent, []);
  assert.deepEqual(stored(store).consent.previous, ['microsoft-user-default-low']);
  source.items.push(command({ tenant: true, action: 'release', level: 0 }, both));
  r = await run();
  assert.deepEqual(r.done.restored.sort(), [POLICY, P2].sort());
  assert.deepEqual(m365.consent, ['microsoft-user-default-low'], 'consent as it was');
  assert.equal(stored(store).consent, undefined);
});

test('organisation-wide level 3 (lockdown): needs two controllers, switches every level on', async () => {
  const { m365, source, run } = setupL2();
  source.items.push(command({ tenant: true, level: 3 }, [{ kp: c1, role: 'controller' }]));
  let r = await run();
  assert.equal(r.decisions[0]?.code, 'not_authorized', 'one controller is not enough for lockdown');
  source.items.push(command({ tenant: true, level: 3 }, both));
  r = await run();
  assert.equal(r.ok, true, r.errors.join('; '));
  assert.equal(m365.policies.get(P3)?.state, 'enabled');
  assert.equal(r.tenant?.partial, false);
});

test('lockdown is never switched on if it does not exclude the break-glass account', async () => {
  const { m365, source, run } = setupL2();
  m365.policies.get(P3)!.excludeUsers = [];
  source.items.push(command({ tenant: true, level: 3 }, both));
  const r = await run();
  assert.deepEqual(r.tenant?.blocked, [{ id: P3, missing: [GLASS] }]);
  assert.equal(m365.policies.get(P3)?.state, 'disabled');
});

test('consent: a lost state never gives consent back', async () => {
  const { store, m365, source, run } = setupL2();
  source.items.push(command({ tenant: true, level: 2 }, [{ kp: c1, role: 'controller' }]));
  await run();
  const s = stored(store);
  delete s.consent;
  store.text = JSON.stringify(s);
  source.items.push(command({ tenant: true, action: 'release', level: 0 }, both));
  await run();
  assert.deepEqual(m365.consent, [], 'still off');
});

test('Defender: a user at level 2 has their devices isolated (recorded first), released on opening', async () => {
  const { store, m365, defender, source, run } = setupL2('enforce', { defender: true });
  m365.devices.set(ALICE, [DEV]);
  defender!.machines.set(DEV, [MACHINE]);
  source.items.push(command({ level: 2 }, [{ kp: c1, role: 'controller' }]));
  let r = await run();
  assert.deepEqual(r.done.isolated, [MACHINE]);
  assert.equal(stored(store).isolated[MACHINE].user, ALICE);
  await run();
  assert.deepEqual(defender!.calls, [`isolate ${MACHINE}`], 'once');
  source.items.push(command({ action: 'release', level: 1 }, both));
  r = await run();
  assert.deepEqual(r.done.released, [MACHINE]);
  assert.deepEqual(stored(store).isolated, {});
});

test('Defender in report-only: nothing isolated', async () => {
  const { m365, defender, source, run } = setupL2('report-only', { defender: true });
  m365.devices.set(ALICE, [DEV]);
  defender!.machines.set(DEV, [MACHINE]);
  source.items.push(command({ level: 2 }, [{ kp: c1, role: 'controller' }]));
  await run();
  assert.deepEqual(defender!.calls, []);
  assert.deepEqual(m365.calls, []);
});

function setupFresh(o: { breakGlass?: string[]; create?: boolean } = {}) {
  const store = new MemoryStateStore();
  const m365 = new FakeM365();
  m365.policies.clear();
  const source = new Queue();
  const run = () =>
    runCycle({
      config: config(),
      mode: 'report-only',
      setup: o.create === false ? 'off' : 'create',
      consentAtLevel2: true,
      breakGlassUserIds: o.breakGlass ?? [GLASS],
      lockdownExcludeUserIds: [BOB],
      store,
      source,
      m365,
      now: () => T0,
    });
  return { store, m365, source, run };
}

test('setup: a new organisation gets both groups and five policies, every one excluding break-glass', async () => {
  const { store, m365, run } = setupFresh();
  let r = await run();
  assert.equal(r.ok, true, r.errors.join('; '));
  assert.equal(r.created?.length, 5, 'groups and organisation-wide policies first');
  assert.ok(!m365.created.some((p) => String(p.displayName).endsWith('(users)')), 'group policies wait a cycle for the new groups');
  r = await run();
  assert.equal(r.ok, true, r.errors.join('; '));
  assert.equal(r.created?.length, 2, 'then the two group policies');
  assert.deepEqual(m365.groups.map((g) => g.displayName), ['Kill-Switch Level 1', 'Kill-Switch Level 2']);
  for (const p of m365.created) {
    const users = (p.conditions as { users: { excludeUsers: string[] } }).users;
    assert.ok(users.excludeUsers.includes(GLASS), `${String(p.displayName)} excludes break-glass`);
  }
  const byName = new Map(m365.created.map((p) => [String(p.displayName), p]));
  assert.equal(byName.get('Kill-Switch Level 1 (users)')?.state, 'enabled', 'group policy on: the new group is empty');
  assert.equal(byName.get('Kill-Switch Level 2 (users)')?.state, 'enabled');
  for (const n of ['Kill-Switch Level 1 (organisation)', 'Kill-Switch Level 2 (organisation)', 'Kill-Switch Level 3 (organisation)']) {
    assert.equal(byName.get(n)?.state, 'disabled', `${n} is off`);
  }
  const lockdown = byName.get('Kill-Switch Level 3 (organisation)') as { grantControls: { builtInControls: string[] }; conditions: { users: { excludeUsers: string[] } } };
  assert.deepEqual(lockdown.grantControls.builtInControls, ['block']);
  assert.ok(lockdown.conditions.users.excludeUsers.includes(BOB), 'the listed accounts keep working in a lockdown');
  const l2 = byName.get('Kill-Switch Level 2 (organisation)') as { grantControls: { builtInControls?: string[]; authenticationStrength?: { id: string } } };
  assert.equal(l2.grantControls.authenticationStrength?.id, '00000000-0000-0000-0000-000000000004', 'level 2: phishing-resistant MFA');
  assert.equal(l2.grantControls.builtInControls, undefined, 'no device management required');
  const layout = stored(store).layout;
  assert.equal(layout.level1Group, GROUP);
  assert.equal(layout.level2Group, GROUP2);
  assert.equal(layout.tenantPolicies['3'].length, 1);
  const n = m365.calls.length;
  r = await run();
  assert.equal(m365.calls.length, n, 'nothing created twice');
  assert.equal(r.created, undefined);
});

test('setup: existing groups and policies are used, not created again', async () => {
  const { m365, run } = setupFresh();
  m365.groups.push({ id: GROUP, displayName: 'Kill-Switch Level 1' });
  m365.policies.set(POLICY, { id: POLICY, displayName: 'Kill-Switch Level 1 (users)', state: 'enabledForReportingButNotEnforced', excludeUsers: [GLASS] });
  const r = await run();
  assert.ok(!m365.calls.includes('create group Kill-Switch Level 1'));
  assert.ok(!m365.calls.some((c) => c.startsWith('create policy Kill-Switch Level 1 (users)')));
  assert.ok(r.errors.some((e) => e.startsWith('note: policy "Kill-Switch Level 1 (users)" is enabledForReportingButNotEnforced')), 'tells that the group policy is not on');
});

test('setup: nothing is created without a break-glass account', async () => {
  const { m365, run } = setupFresh({ breakGlass: [] });
  const r = await run();
  assert.equal(m365.created.length, 0);
  assert.ok(r.errors.some((e) => e.includes('no break-glass account')));
});

test('setup: two groups with the Kill-Switch name: neither is used', async () => {
  const { m365, run } = setupFresh();
  m365.groups.push({ id: GROUP, displayName: 'Kill-Switch Level 1' }, { id: BOB, displayName: 'Kill-Switch Level 1' });
  const r = await run();
  assert.ok(r.errors.some((e) => e.includes('2 groups named "Kill-Switch Level 1"')));
  assert.ok(r.errors.some((e) => e.startsWith('no Kill-Switch Level 1 group')));
});

test('setup off: only finds', async () => {
  const { m365, run } = setupFresh({ create: false });
  const r = await run();
  assert.equal(m365.calls.length, 0);
  assert.ok(r.errors.some((e) => e.startsWith('setup: no group')));
});

test('Settings: setup by default, groups optional, new switches strict', () => {
  const base = { KS_TENANT: 't1', KS_ENFORCER: 'e1' };
  const s = loadSettings(base, []);
  assert.equal(s.setup, 'create');
  assert.equal(s.level1GroupId, undefined);
  assert.equal(s.consentAtLevel2, true);
  assert.equal(s.defenderIsolate, false);
  assert.throws(() => loadSettings({ ...base, KS_SETUP: 'off' }, []), /KS_LEVEL1_GROUP_ID/);
  assert.throws(() => loadSettings({ ...base, KS_DEFENDER_ISOLATE: 'yes' }, []), /true or false/);
  assert.throws(() => loadSettings({ ...base, KS_TENANT_LEVEL3_POLICY_IDS: POLICY }, []), /break-glass/);
});

test('State: the new records survive a round trip, and bad ones are refused', () => {
  const st = {
    v: 1, lastSeq: 3, levels: {}, applied: { [ALICE]: { level: 2, at: 'x', l2: true } }, policies: {},
    consent: { previous: ['p'], at: 'x' }, isolated: { [MACHINE]: { user: ALICE, at: 'x' } },
    layout: { level1Group: GROUP, level2Group: GROUP2, userPolicies: [POLICY], tenantPolicies: { 1: [POLICY], 2: [], 3: [] } },
  };
  assert.deepEqual(JSON.parse(JSON.stringify(parseState(JSON.stringify(st)))), JSON.parse(JSON.stringify(st)));
  assert.throws(() => parseState(JSON.stringify({ ...st, layout: { ...st.layout, level1Group: 'nope' } })), /layout/);
  assert.throws(() => parseState(JSON.stringify({ ...st, consent: { previous: [1], at: 'x' } })), /consent/);
});

test('a refused Graph call is reported with the call that was refused', async () => {
  const { m365, run } = setupFresh();
  m365.createGroup = async () => { throw new GraphError(403, 'Authorization_RequestDenied', 'create group: HTTP 403 Authorization_RequestDenied'); };
  const r = await run();
  assert.ok(r.errors.includes('setup: create group: HTTP 403 Authorization_RequestDenied'), r.errors.join('; '));
});

test('setup: a policy just created and not visible yet is a note, not an error', async () => {
  const { m365, run } = setupFresh();
  await run();
  await run();
  const real = m365.getPolicy.bind(m365);
  m365.getPolicy = async (id: string) => {
    if (id.startsWith('cc000000')) throw new GraphError(404, 'ResourceNotFound', 'read policy: HTTP 404 ResourceNotFound');
    return real(id);
  };
  const r = await run();
  assert.equal(r.ok, true, r.errors.join('; '));
  assert.ok(r.errors.some((e) => e.includes('was just created and is not visible yet')));
});

test('setup: a group that existed before gets its policy in report-only', async () => {
  const { m365, run } = setupFresh();
  m365.groups.push({ id: GROUP, displayName: 'Kill-Switch Level 1' });
  await run();
  await run();
  const byName = new Map(m365.created.map((p) => [String(p.displayName), p]));
  assert.equal(byName.get('Kill-Switch Level 1 (users)')?.state, 'enabledForReportingButNotEnforced');
  assert.equal(byName.get('Kill-Switch Level 2 (users)')?.state, 'enabled', 'the group setup created: on');
});

test('setup: with security defaults on, a group policy is created in report-only, and it says why', async () => {
  const { m365, run } = setupFresh();
  const real = m365.createPolicy.bind(m365);
  m365.createPolicy = async (body: Record<string, unknown>) => {
    if (body.state === 'enabled') throw new GraphError(400, 'BadRequest', 'create policy: HTTP 400 BadRequest');
    return real(body);
  };
  await run();
  const r = await run();
  assert.equal(r.ok, true, r.errors.join('; '));
  const users = m365.created.filter((p) => String(p.displayName).endsWith('(users)'));
  assert.deepEqual(users.map((p) => p.state), ['enabledForReportingButNotEnforced', 'enabledForReportingButNotEnforced']);
  assert.ok(r.errors.some((e) => e.startsWith('note:') && e.includes('security defaults')));
});

// ---- User level policies not On (PROTOCOL.md §6 `userPolicies`) ----

class StatusQueue extends Queue {
  sent: unknown[] = [];
  userPolicies(r: unknown[]): void {
    this.sent.push(r);
  }
}

function setupPolicies(o: { breakGlass?: string[]; mode?: 'enforce' | 'report-only' } = {}) {
  const store = new MemoryStateStore();
  const m365 = new FakeM365();
  m365.policies.clear();
  const source = new StatusQueue();
  const warnings: string[] = [];
  const memo: { last?: string; at?: number } = {};
  let now = T0;
  const run = () =>
    runCycle({
      config: config(),
      mode: o.mode ?? 'report-only',
      setup: 'create',
      breakGlassUserIds: o.breakGlass ?? [GLASS],
      store,
      source,
      m365,
      policyWarningMemo: memo,
      warn: (l) => warnings.push(l),
      now: () => now,
    });
  return { m365, source, run, warnings, setNow: (t: number) => (now = t) };
}

const userPolicy = (m365: FakeM365, level: 1 | 2) =>
  [...m365.policies.values()].find((p) => p.displayName === `Kill-Switch Level ${level} (users)`) as PolicyInfo;

test('user policies On, organisation-wide policies Off: no warning, and the status says both are enabled', async () => {
  const { m365, source, run, warnings } = setupPolicies();
  await run();
  const r = await run();
  assert.equal(r.ok, true, r.errors.join('; '));
  assert.ok([...m365.policies.values()].filter((p) => p.displayName.endsWith('(organisation)')).every((p) => p.state === 'disabled'), 'organisation-wide policies are Off by design');
  assert.deepEqual(r.userPolicies, [{ level: 1, state: 'enabled' }, { level: 2, state: 'enabled' }]);
  assert.deepEqual(source.sent.at(-1), r.userPolicies, 'handed to the source for the next status');
  assert.deepEqual(warnings, []);
});

test('a user policy in report-only: a warning in the log and in the status, in report-only and enforce mode', async () => {
  for (const mode of ['report-only', 'enforce'] as const) {
    const { m365, source, run, warnings } = setupPolicies({ mode });
    m365.groups.push({ id: GROUP, displayName: 'Kill-Switch Level 1' }); // existed before: its policy starts in report-only
    await run();
    const r = await run();
    assert.equal(userPolicy(m365, 1).state, 'enabledForReportingButNotEnforced');
    assert.deepEqual(r.userPolicies, [{ level: 1, state: 'enabledForReportingButNotEnforced' }, { level: 2, state: 'enabled' }], mode);
    assert.deepEqual(source.sent.at(-1), r.userPolicies);
    assert.equal(warnings.length, 1, mode);
    assert.match(warnings[0] as string, /^WARNING: user level policies not enforced: level 1 enabledForReportingButNotEnforced\./);
    assert.match(warnings[0] as string, /level 1 forces no new MFA sign-in, level 2 blocks no sign-in/);
  }
});

test('the warning: once while it lasts, again after an hour or when it changes, and gone once the policies are On', async () => {
  const { m365, run, warnings, setNow } = setupPolicies();
  await run();
  await run();
  userPolicy(m365, 1).state = 'enabledForReportingButNotEnforced';
  userPolicy(m365, 2).state = 'enabledForReportingButNotEnforced';
  await run();
  await run();
  assert.equal(warnings.length, 1, 'not every 30 seconds');
  assert.match(warnings[0] as string, /level 1 enabledForReportingButNotEnforced, level 2 enabledForReportingButNotEnforced/);
  setNow(T0 + 61 * 60_000);
  await run();
  assert.equal(warnings.length, 2, 'again after an hour');
  userPolicy(m365, 2).state = 'disabled';
  await run();
  assert.equal(warnings.length, 3, 'again when it changes');
  assert.match(warnings[2] as string, /level 2 disabled/);
  userPolicy(m365, 1).state = 'enabled';
  userPolicy(m365, 2).state = 'enabled';
  const r = await run();
  assert.equal(warnings.length, 3);
  assert.deepEqual(r.userPolicies, [{ level: 1, state: 'enabled' }, { level: 2, state: 'enabled' }]);
  userPolicy(m365, 1).state = 'disabled';
  await run();
  assert.equal(warnings.length, 4, 'a new warning after it was fixed');
});

test('a renamed user policy is still found by the group it includes', async () => {
  const { m365, run } = setupPolicies();
  await run();
  await run();
  const p = userPolicy(m365, 2);
  p.displayName = 'Our quarantine';
  p.state = 'disabled';
  const r = await run();
  assert.deepEqual(r.userPolicies, [{ level: 1, state: 'enabled' }, { level: 2, state: 'disabled' }]);
});

test('no user policy for an existing group: reported as missing', async () => {
  const { m365, run, warnings } = setupPolicies({ breakGlass: [] });
  m365.groups.push({ id: GROUP, displayName: 'Kill-Switch Level 1' }, { id: GROUP2, displayName: 'Kill-Switch Level 2' });
  const r = await run();
  assert.deepEqual(r.userPolicies, [{ level: 1, state: 'missing' }, { level: 2, state: 'missing' }]);
  assert.match(warnings[0] as string, /level 1 missing, level 2 missing/);
});

test('new groups whose policies come next cycle are not reported as missing', async () => {
  const { run, warnings } = setupPolicies();
  const r = await run();
  assert.deepEqual(r.userPolicies, []);
  assert.deepEqual(warnings, []);
});

test('an unreadable user policy is not reported as missing', async () => {
  const { m365, run } = setupPolicies();
  await run();
  await run();
  const id = userPolicy(m365, 2).id;
  const real = m365.getPolicy.bind(m365);
  m365.getPolicy = async (x: string) => {
    if (x === id) throw new GraphError(500, 'x', 'read policy: HTTP 500 x');
    return real(x);
  };
  const r = await run();
  assert.deepEqual(r.userPolicies, [{ level: 1, state: 'enabled' }], 'level 2 not said');
});

// ---- Country blocks (PROTOCOL.md §1.1) ----

const DK = new Set(['DK']);
const inHours = (h: number, from = T0) => new Date(from + h * 3600_000).toISOString();

test('country block: one controller blocks CN for 24 hours; the connector creates the location and policy and switches it on', async () => {
  const cfg = config({ allowedCountries: DK });
  const { store, m365, source, run, setNow } = setup('enforce', cfg, { allowedCountries: DK, setup: 'create' });
  source.items.push(command({ country: 'CN', level: 2, expiresAt: inHours(24) }, [{ kp: c1, role: 'controller' }]));
  const r = await run();
  assert.deepEqual(r.decisions.map((d) => d.decision), ['applied']);
  assert.equal(r.ok, true, r.errors.join('; '));
  const loc = [...m365.locations.values()][0];
  assert.deepEqual(loc?.countries, ['CN']);
  const pol = [...m365.policies.values()].find((p) => p.displayName === 'Kill-Switch blocked countries');
  assert.equal(pol?.state, 'enabled');
  assert.deepEqual(pol?.excludeUsers, [GLASS], 'break-glass excluded');
  assert.equal(r.done.countries, 'CN');
  assert.ok(stored(store).countries.on, 'the connector remembers it switched the policy on');
  assert.deepEqual(r.plan?.add, [], 'a country is not a user');

  // A second country joins the same location; nothing else changes.
  source.items.push(command({ country: 'RU', level: 2, expiresAt: inHours(24) }, [{ kp: c1, role: 'controller' }]));
  await run();
  assert.deepEqual(loc?.countries, ['CN', 'RU']);

  // After 25 hours both blocks have ended: the policy is switched off again, the list is left.
  setNow(T0 + 25 * 3600_000);
  const r3 = await run();
  assert.equal(pol?.state, 'disabled');
  assert.equal(r3.done.countries, 'off');
  assert.equal(stored(store).countries.on, undefined);
  assert.deepEqual(loc?.countries, ['CN', 'RU']);
});

test('country block: needs the organisation\'s own country list, never blocks one of its countries, never from the control plane alone above its limit', async () => {
  // No KS_ALLOWED_COUNTRIES: refused.
  {
    const { source, run, m365 } = setup('enforce', config(), { setup: 'create' });
    source.items.push(command({ country: 'CN', level: 2, expiresAt: inHours(24) }, [{ kp: c1, role: 'controller' }]));
    const r = await run();
    assert.deepEqual(r.decisions.map((d) => d.code), ['protected_scope']);
    assert.equal(m365.locations.size, 0);
  }
  const cfg = config({ allowedCountries: DK });
  const { source, run, m365 } = setup('enforce', cfg, { allowedCountries: DK, setup: 'create' });
  source.items.push(command({ country: 'DK', level: 2, expiresAt: inHours(24) }, [{ kp: c1, role: 'controller' }, { kp: c2, role: 'controller' }]));
  source.items.push(command({ country: 'CN', level: 2, expiresAt: inHours(24) }, [{ kp: platform, role: 'platform' }]));
  const r = await run();
  assert.deepEqual(r.decisions.map((d) => d.code), ['protected_scope', 'not_authorized']);
  assert.equal(m365.locations.size, 0);
});

test('country block: the envelope rules — level 2 with an expiry of at most 7 days, opened only to 0, by two', async () => {
  const cfg = config({ allowedCountries: DK });
  const { source, run, store } = setup('enforce', cfg, { allowedCountries: DK, setup: 'create' });
  source.items.push(command({ country: 'CN', level: 1, expiresAt: inHours(24) }, [{ kp: c1, role: 'controller' }]));
  source.items.push(command({ country: 'CN', level: 2, expiresAt: null }, [{ kp: c1, role: 'controller' }]));
  source.items.push(command({ country: 'CN', level: 2, expiresAt: inHours(24 * 8) }, [{ kp: c1, role: 'controller' }]));
  source.items.push(command({ country: 'cn', level: 2, expiresAt: inHours(24) }, [{ kp: c1, role: 'controller' }]));
  const r = await run();
  assert.deepEqual(r.decisions.map((d) => d.code), ['bad_envelope', 'bad_envelope', 'bad_envelope', 'bad_envelope']);
  source.items.push(command({ country: 'CN', level: 2, expiresAt: inHours(24) }, [{ kp: c1, role: 'controller' }]));
  source.items.push(command({ action: 'release', country: 'CN', level: 0 }, [{ kp: c1, role: 'controller' }]));
  source.items.push(command({ action: 'release', country: 'CN', level: 0 }, [{ kp: c1, role: 'controller' }, { kp: c2, role: 'controller' }]));
  const r2 = await run();
  assert.deepEqual(r2.decisions.map((d) => d.code ?? d.decision), ['applied', 'not_authorized', 'applied']);
  assert.equal(stored(store).levels['country:CN'], undefined);
});

test('country block: a policy that does not exclude the break-glass accounts is never switched on', async () => {
  const cfg = config({ allowedCountries: DK });
  const { source, run, m365 } = setup('enforce', cfg, { allowedCountries: DK, setup: 'create' });
  const P = 'ee000000-0000-4000-8000-000000000001';
  m365.policies.set(P, { id: P, displayName: 'Kill-Switch blocked countries', state: 'disabled', excludeUsers: [] });
  source.items.push(command({ country: 'CN', level: 2, expiresAt: inHours(24) }, [{ kp: c1, role: 'controller' }]));
  const r = await run();
  assert.equal(m365.policies.get(P)?.state, 'disabled');
  assert.ok(r.errors.some((e) => e.includes('break-glass not excluded')));
});

test('country block: report-only changes nothing and says what it would do', async () => {
  const cfg = config({ allowedCountries: DK });
  const { source, run, m365, store } = setup('report-only', cfg, { allowedCountries: DK, setup: 'create' });
  source.items.push(command({ country: 'CN', level: 2, expiresAt: inHours(24) }, [{ kp: c1, role: 'controller' }]));
  await run();
  assert.equal(m365.locations.size, 0);
  assert.ok(store.audit.some((a) => a.detail?.includes('countries=CN')));
});

// ---- Allowed countries only and travel exceptions (PROTOCOL.md §1.2, travel.ts) ----

const requester = keypair();
function travelCommand(o: { action?: 'grant' | 'revoke'; user?: string; country: string; days?: number; now?: number; startsInDays?: number }, signers: { kp: { privateKey: KeyObject; publicKey: KeyObject }; role: string }[]) {
  const now = o.now ?? T0;
  const grant = (o.action ?? 'grant') === 'grant';
  const envelope = {
    v: 1, id: `cmd_${++seq}`, tenant: 't1', enforcer: 'e1', seq, action: o.action ?? 'grant',
    scope: { type: 'travel', id: o.user ?? ALICE, country: o.country },
    level: grant ? 1 : 0,
    expiresAt: grant ? new Date(now + ((o.startsInDays ?? 0) + (o.days ?? 7)) * 24 * 3600_000).toISOString() : null,
    ...(o.startsInDays ? { startsAt: new Date(now + o.startsInDays * 24 * 3600_000).toISOString() } : {}),
    reason: 'travel', issuedAt: new Date(now).toISOString(), notAfter: new Date(now + 60_000).toISOString(), nonce: randomBytes(16).toString('base64url'),
  };
  const bytes = signingBytes(envelope as Json);
  return { envelope, signatures: signers.map((s) => ({ kid: kidOf(s.kp.publicKey), role: s.role, sig: signBytes(s.kp.privateKey, bytes) })) };
}
const travelConfig = () => config({ allowedCountries: DK, requesterKeys: new Map([[kidOf(requester.publicKey), requester.publicKey]]) });
const byName = (m: FakeM365, name: string) => [...m.policies.values()].find((p) => p.displayName === name);
const groupId = (m: FakeM365, name: string) => m.groups.find((g) => g.displayName === name)?.id as string;

test('allowed countries only: the base policy blocks everywhere but DK, excludes break-glass and travellers, and is switched on', async () => {
  const { m365, run, store } = setup('enforce', travelConfig(), { allowedCountries: DK, setup: 'create', allowedOnly: 'on' });
  const r = await run();
  assert.equal(r.ok, true, r.errors.join('; '));
  const base = byName(m365, 'Kill-Switch allowed countries only');
  assert.equal(base?.state, 'enabled');
  assert.deepEqual(base?.excludeUsers, [GLASS]);
  assert.deepEqual(base?.excludeGroups, [groupId(m365, 'Kill-Switch travellers')]);
  const loc = [...m365.locations.values()].find((l) => l.displayName === 'Kill-Switch allowed countries');
  assert.deepEqual(loc?.countries, ['DK']);
  assert.deepEqual(stored(store).travel.on, { previous: 'disabled', at: new Date(T0).toISOString() }, 'remembers it switched the policy on');
});

test('allowed countries only in report-only: the base policy is report-only, and off restores what the connector changed', async () => {
  const cfg = travelConfig();
  const a = setup('enforce', cfg, { allowedCountries: DK, setup: 'create', allowedOnly: 'report-only' });
  await a.run();
  const base = byName(a.m365, 'Kill-Switch allowed countries only');
  assert.equal(base?.state, 'enabledForReportingButNotEnforced');
  // Switched off in the settings: back to how it was before the connector changed it.
  const r = await runCycleWith(a, { allowedOnly: 'off' });
  assert.equal(base?.state, 'disabled');
  assert.ok(r.done.travel?.includes('allowed-only disabled'));
});

async function runCycleWith(s: ReturnType<typeof setup>, over: { allowedOnly: 'off' | 'report-only' | 'on' }) {
  const { runCycle: rc } = await import('../src/connector/index.ts');
  return rc({ config: travelConfig(), mode: 'enforce', level1GroupId: GROUP, tenantLevel1PolicyIds: [POLICY], breakGlassUserIds: [GLASS], store: s.store, source: s.source, m365: s.m365, now: () => T0, allowedCountries: DK, setup: 'create', ...over });
}

test('travel: ES for Alice — travel group first, out of the base policy a cycle later, home in the safe order', async () => {
  const { m365, run, source, setNow } = setup('enforce', travelConfig(), { allowedCountries: DK, setup: 'create', allowedOnly: 'on' });
  source.items.push(travelCommand({ country: 'ES' }, [{ kp: requester, role: 'requester' }, { kp: c1, role: 'controller' }]));
  const r1 = await run();
  assert.deepEqual(r1.decisions.map((d) => d.decision), ['applied']);
  assert.equal(r1.ok, true, r1.errors.join('; '));
  const travellers = groupId(m365, 'Kill-Switch travellers');
  const es = groupId(m365, 'Kill-Switch travel ES');
  const esPolicy = byName(m365, 'Kill-Switch travel ES');
  assert.equal(esPolicy?.state, 'enabled');
  assert.deepEqual(esPolicy?.excludeUsers, [GLASS]);
  assert.deepEqual([...m365.locations.values()].find((l) => l.displayName === 'Kill-Switch travel ES')?.countries, ['DK', 'ES']);
  assert.ok(m365.other.get(es)?.has(ALICE), 'in the travel group');
  assert.ok(!m365.other.get(travellers)?.has(ALICE), 'not yet out of the base policy');

  await run();
  assert.ok(m365.other.get(travellers)?.has(ALICE), 'a cycle later: out of the base policy');

  // The trip ends by itself after 7 days: back under the base policy first, out of the travel group next.
  setNow(T0 + 8 * 24 * 3600_000);
  await run();
  assert.ok(!m365.other.get(travellers)?.has(ALICE));
  assert.ok(m365.other.get(es)?.has(ALICE), 'still in the travel group this cycle');
  await run();
  assert.ok(!m365.other.get(es)?.has(ALICE), 'and out of it the cycle after');
});

test('travel: a planned trip (§1.2.1) is held at once but opens sign-in only from its start', async () => {
  const { m365, run, source, setNow } = setup('enforce', travelConfig(), { allowedCountries: DK, setup: 'create', allowedOnly: 'on' });
  source.items.push(travelCommand({ country: 'SE', startsInDays: 4, days: 3 }, [{ kp: requester, role: 'requester' }, { kp: c1, role: 'controller' }]));
  const r1 = await run();
  assert.deepEqual(r1.decisions.map((d) => d.decision), ['applied']);
  assert.equal(groupId(m365, 'Kill-Switch travel SE'), undefined, 'nothing for Sweden before the trip starts');
  const travellers = groupId(m365, 'Kill-Switch travellers');
  assert.ok(!travellers || !m365.other.get(travellers)?.has(ALICE), 'still under the base policy');
  // The start survives being saved and read again (it was lost until 27 Dec 2026: the trip opened at once).
  setNow(T0 + 30_000);
  await run();
  assert.equal(groupId(m365, 'Kill-Switch travel SE'), undefined, 'and nothing in the cycles after');
  setNow(T0 + 4 * 24 * 3600_000 + 60_000);
  await run();
  const se = groupId(m365, 'Kill-Switch travel SE');
  assert.ok(se && m365.other.get(se)?.has(ALICE), 'from the start: in the travel group');
  await run();
  assert.ok(m365.other.get(groupId(m365, 'Kill-Switch travellers'))?.has(ALICE), 'and a cycle later out of the base policy');
});

test('travel: two countries share one set; a break-glass account is never put in a group; off only notes', async () => {
  const { m365, run, source } = setup('enforce', travelConfig(), { allowedCountries: DK, setup: 'create', allowedOnly: 'on' });
  source.items.push(travelCommand({ country: 'ES' }, [{ kp: requester, role: 'requester' }, { kp: c1, role: 'controller' }]));
  source.items.push(travelCommand({ country: 'FR' }, [{ kp: requester, role: 'requester' }, { kp: c1, role: 'controller' }]));
  source.items.push(travelCommand({ country: 'ES', user: GLASS }, [{ kp: requester, role: 'requester' }, { kp: c1, role: 'controller' }]));
  const r = await run();
  assert.ok(byName(m365, 'Kill-Switch travel ES-FR'), 'one set for ES and FR');
  assert.equal(byName(m365, 'Kill-Switch travel ES'), undefined);
  assert.ok(r.errors.some((e) => e.includes('break-glass accounts ignored')));
  for (const members of m365.other.values()) assert.ok(!members.has(GLASS));

  const off = setup('enforce', travelConfig(), { allowedCountries: DK, setup: 'create' });
  off.source.items.push(travelCommand({ country: 'ES' }, [{ kp: requester, role: 'requester' }, { kp: c1, role: 'controller' }]));
  const r2 = await off.run();
  assert.ok(r2.errors.includes('note: travel exceptions not enforced, KS_ALLOWED_ONLY is off'));
  assert.equal(off.m365.locations.size, 0);
});

test('allowed countries only: settings need the countries and break-glass accounts', () => {
  const base = { KS_TENANT: 't1', KS_ENFORCER: 'e1', KS_ALLOWED_ONLY: 'on' };
  assert.throws(() => loadSettings({ ...base, KS_BREAK_GLASS_USER_IDS: GLASS }), /KS_ALLOWED_COUNTRIES/);
  assert.throws(() => loadSettings({ ...base, KS_ALLOWED_COUNTRIES: 'DK' }), /KS_BREAK_GLASS_USER_IDS/);
  assert.throws(() => loadSettings({ ...base, KS_ALLOWED_ONLY: 'yes' }), /off, report-only or on/);
  assert.equal(loadSettings({ ...base, KS_ALLOWED_COUNTRIES: 'DK', KS_BREAK_GLASS_USER_IDS: GLASS }).allowedOnly, 'on');
});

// --- What became of a command in Microsoft 365 (outcome.ts, PROTOCOL.md §6) ---

type Told = { seq: number; result: string };
function told(s: ReturnType<typeof setup>, o: { down?: boolean } = {}) {
  const sent: Told[] = [];
  let queue: Told[] = [];
  const src = s.source as CommandSource;
  src.report = (r) => { queue.push(...r); };
  src.flush = async () => {
    if (o.down) throw new Error('control plane: HTTP 503');
    sent.push(...queue);
    queue = [];
  };
  return { take: () => sent.splice(0).map((r) => r.result), o };
}
const byC1 = [{ kp: c1, role: 'controller' as const }];
const byBoth = [...byC1, { kp: c2, role: 'controller' as const }];

test('outcome: applied is told only when Microsoft 365 has done it, and a failure is told at once', async () => {
  const s = setup();
  const out = told(s);
  s.m365.failAdd = true;
  s.source.items.push(command({ level: 1 }, byC1));
  await s.run();
  assert.deepEqual(out.take(), ['failed:microsoft']);
  await s.run();
  assert.deepEqual(out.take(), [], 'the same trouble is told once');
  s.m365.failAdd = false;
  await s.run();
  assert.deepEqual(out.take(), ['applied'], 'and when it goes through');
  await s.run();
  assert.deepEqual(out.take(), []);
});

test('outcome: a group is accepted but never told as carried out', async () => {
  const s = setup();
  const out = told(s);
  s.source.items.push(command({ group: ALICE, level: 1, expiresAt: new Date(T0 + 60_000).toISOString() }, byC1));
  await s.run();
  assert.deepEqual(out.take(), ['failed:scope_not_supported']);
  assert.deepEqual(s.m365.calls, []);
  s.setNow(T0 + 120_000);
  await s.run();
  assert.deepEqual(out.take(), ['noop'], 'over: no longer a problem');
  assert.equal(stored(s.store).outcomes, undefined);
});

test('outcome: break-glass and a missing level-2 group are told', async () => {
  const s = setup();
  const out = told(s);
  s.source.items.push(command({ user: GLASS, level: 1 }, byC1), command({ user: BOB, level: 2 }, byC1));
  await s.run();
  assert.deepEqual(out.take().sort(), ['failed:break_glass', 'failed:level_2_missing']);
});

test('outcome: an expired closing that cannot be undone is told after two minutes, and when it is undone', async () => {
  const s = setup();
  const out = told(s);
  s.source.items.push(command({ level: 1, expiresAt: new Date(T0 + 60_000).toISOString() }, byC1));
  await s.run();
  assert.deepEqual(out.take(), ['applied']);
  const remove = s.m365.removeGroupMember.bind(s.m365);
  s.m365.removeGroupMember = async () => { throw new GraphError(403, 'Authorization_RequestDenied', 'remove member: HTTP 403 Authorization_RequestDenied'); };
  s.setNow(T0 + 90_000);
  for (let i = 0; i < 3; i++) await s.run();
  assert.deepEqual(out.take(), [], 'not for a passing error');
  await s.run();
  assert.deepEqual(out.take(), ['failed:cleanup_not_permitted']);
  s.m365.removeGroupMember = remove;
  await s.run();
  assert.deepEqual(out.take(), ['noop']);
  assert.ok(!s.m365.members.has(ALICE));
  assert.equal(stored(s.store).outcomes, undefined);
});

test('outcome: an opening that fails is told, and an organisation-wide closing without the policy', async () => {
  const s = setup();
  const out = told(s);
  s.source.items.push(command({ level: 1 }, byC1));
  await s.run();
  s.m365.removeGroupMember = async () => { throw new Error('graph down'); };
  s.source.items.push(command({ action: 'release', level: 0 }, byBoth));
  await s.run();
  assert.deepEqual(out.take(), ['applied', 'failed:microsoft']);
  s.m365.failEnable = true;
  s.source.items.push(command({ tenant: true, level: 1 }, byBoth));
  await s.run();
  assert.deepEqual(out.take(), ['failed:microsoft']);
});

test('outcome: not delivered is told again; report-only and rejections as before', async () => {
  const s = setup();
  const out = told(s, { down: true });
  s.source.items.push(command({ level: 1 }, byC1));
  await s.run();
  assert.equal(stored(s.store).outcomes[`user:${ALICE}`].told, undefined, 'not remembered as told');
  out.o.down = false;
  await s.run();
  assert.equal(out.take().at(-1), 'applied');
  const ro = setup('report-only');
  const o2 = told(ro);
  ro.source.items.push(command({ level: 1 }, byC1), command({ action: 'release', level: 0 }, byC1));
  await ro.run();
  assert.deepEqual(o2.take(), ['applied', 'rejected:not_authorized']);
  assert.equal(stored(ro.store).outcomes, undefined);
});

test('outcome: a failure code never carries an id, and the list is bounded', async () => {
  const { failureCode, bounded, MAX_OUTCOMES } = await import('../src/connector/outcome.ts');
  for (const e of [`add ${ALICE}: create: HTTP 403 Denied`, `policy ${POLICY}: break-glass not excluded (${GLASS})`, 'x: HTTP 429', 'weird']) assert.match(`failed:cleanup_${failureCode(e)}`, /^failed:[a-z0-9_]{1,40}$/);
  const many = Object.fromEntries(Array.from({ length: 80 }, (_, i) => [`user:${i}`, { seq: i, told: i === 0 ? 'microsoft' : 'ok' }]));
  const kept = bounded(many);
  assert.equal(Object.keys(kept).length, MAX_OUTCOMES);
  assert.ok(kept['user:0'] && kept['user:79'] && !kept['user:1'], 'a failure is kept, then the newest');
});

test('outcome: a closing whose policy is not on is not told as carried out', async () => {
  const s = setup('enforce', config(), { setup: 'create' });
  const out = told(s);
  await s.run();
  for (const p of s.m365.policies.values()) if (p.includeGroups?.includes(GROUP)) p.state = 'enabledForReportingButNotEnforced';
  s.setNow(T0 + 60 * 60_000);
  s.source.items.push(command({ level: 1, now: T0 + 60 * 60_000 }, byC1));
  await s.run();
  assert.deepEqual(out.take(), ['failed:policy_not_on']);
  for (const p of s.m365.policies.values()) if (p.includeGroups?.includes(GROUP)) p.state = 'enabled';
  await s.run();
  assert.deepEqual(out.take(), ['applied']);
});
