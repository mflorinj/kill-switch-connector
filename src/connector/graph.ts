/**
 * The few Microsoft Graph calls the connector makes, through its managed identity. Plain fetch, so
 * every request the connector can send is visible in this file.
 *
 * Application permissions (granted to the managed identity with the organisation's own consent):
 * - GroupMember.ReadWrite.All — membership of the Kill-Switch groups.
 * - User.RevokeSessions.All — sign a user out everywhere.
 * - Policy.Read.All and Policy.ReadWrite.ConditionalAccess — read the Kill-Switch policies and switch
 *   them on and off (organisation-wide levels). Setup creates the Kill-Switch policies once from the
 *   templates in templates.ts; after that the connector never edits or deletes a policy's
 *   conditions, it only changes its state.
 * - Group.Create — setup creates the two Kill-Switch groups once.
 * - Policy.ReadWrite.Authorization — organisation-wide level 2 switches off users' consent to apps.
 * - Directory.Read.All — only with Defender isolation: a user's devices.
 * - Policy.ReadWrite.ConditionalAccess also covers the one named location the connector keeps for
 *   country blocks (PROTOCOL.md §1.1): it creates it once and sets its list of countries.
 */
import { POLICY_STATES, type PolicyState } from './state.ts';
import { GRAPH_RESOURCE, type TokenProvider } from './tokens.ts';

const BASE = 'https://graph.microsoft.com/v1.0';
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_RETRIES = 3;
const MAX_PAGES = 100;

export const isGuid = (s: string): boolean => GUID.test(s);

export class GraphError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export type Fetch = (url: string, init: RequestInit) => Promise<Response>;

export interface PolicyInfo {
  id: string;
  displayName: string;
  state: PolicyState;
  /** Users excluded directly (lower-case object ids). */
  excludeUsers: string[];
  /** Groups excluded (lower-case object ids). Absent when not read. */
  excludeGroups?: string[];
  /** Groups included (lower-case object ids). Absent when not read. */
  includeGroups?: string[];
}

export interface NamedObject {
  id: string;
  displayName: string;
}

export interface M365 {
  getPolicy(policyId: string): Promise<PolicyInfo>;
  setPolicyState(policyId: string, state: PolicyState): Promise<void>;
  listGroupUserIds(groupId: string): Promise<Set<string>>;
  addGroupMember(groupId: string, userId: string): Promise<void>;
  removeGroupMember(groupId: string, userId: string): Promise<void>;
  revokeSessions(userId: string): Promise<void>;
  /** Setup: groups and policies with exactly this name. */
  findGroups(displayName: string): Promise<NamedObject[]>;
  findPolicies(displayName: string): Promise<NamedObject[]>;
  createGroup(displayName: string, description: string): Promise<string>;
  createPolicy(body: Record<string, unknown>): Promise<string>;
  /** Permission grant policies that let users consent to apps ([] = users cannot consent). */
  getUserConsent(): Promise<string[]>;
  setUserConsent(policyIds: string[]): Promise<void>;
  /** The Entra device ids of a user's registered and owned devices. */
  userDeviceIds(userId: string): Promise<string[]>;
  /** Country blocks: named locations with exactly this name, and the countries of one. */
  findNamedLocations(displayName: string): Promise<NamedObject[]>;
  createNamedLocation(body: Record<string, unknown>): Promise<string>;
  getLocationCountries(locationId: string): Promise<string[]>;
  setLocationCountries(locationId: string, countries: readonly string[]): Promise<void>;
}

const COUNTRY_CODE = /^[A-Z]{2}$/;

function requireGuid(id: string, what: string): string {
  if (!isGuid(id)) throw new GraphError(0, 'bad_id', `${what} is not an object id`);
  return id.toLowerCase();
}

export class GraphClient implements M365 {
  private readonly tokens: TokenProvider;
  private readonly fetchFn: Fetch;
  private readonly sleep: (ms: number) => Promise<void>;
  constructor(
    tokens: TokenProvider,
    fetchFn: Fetch = (u, i) => fetch(u, i),
    sleep: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms)),
  ) {
    this.tokens = tokens;
    this.fetchFn = fetchFn;
    this.sleep = sleep;
  }

  private async call(method: string, url: string, body?: unknown): Promise<Response> {
    if (!url.startsWith(`${BASE}/`)) throw new GraphError(0, 'bad_url', 'refusing a non-Graph URL');
    for (let attempt = 0; ; attempt++) {
      const token = await this.tokens.token(GRAPH_RESOURCE);
      const res = await this.fetchFn(url, {
        method,
        headers: {
          Authorization: `Bearer ${token}`,
          ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      if ((res.status === 429 || res.status === 503 || res.status === 504) && attempt < MAX_RETRIES) {
        const after = Number(res.headers.get('Retry-After'));
        await this.sleep(Math.min(Number.isFinite(after) && after > 0 ? after * 1000 : 2000 * (attempt + 1), 30_000));
        continue;
      }
      return res;
    }
  }

  private async fail(res: Response, what: string): Promise<never> {
    let code = 'http_error';
    try {
      const b = (await res.json()) as { error?: { code?: string } };
      if (typeof b.error?.code === 'string') code = b.error.code;
    } catch {
      /* body is not JSON */
    }
    throw new GraphError(res.status, code, `${what}: HTTP ${res.status} ${code}`);
  }

  async listGroupUserIds(groupId: string): Promise<Set<string>> {
    const g = requireGuid(groupId, 'group id');
    const ids = new Set<string>();
    let url: string | undefined = `${BASE}/groups/${g}/members/microsoft.graph.user?$select=id&$top=999`;
    for (let page = 0; url; page++) {
      if (page >= MAX_PAGES) throw new GraphError(0, 'too_many_pages', 'group has too many members');
      const res = await this.call('GET', url);
      if (!res.ok) await this.fail(res, 'list group members');
      const body = (await res.json()) as { value?: { id?: unknown }[]; '@odata.nextLink'?: unknown };
      for (const m of body.value ?? []) if (typeof m.id === 'string' && isGuid(m.id)) ids.add(m.id.toLowerCase());
      const next = body['@odata.nextLink'];
      url = typeof next === 'string' ? next : undefined; // call() refuses anything outside Graph
    }
    return ids;
  }

  async addGroupMember(groupId: string, userId: string): Promise<void> {
    const g = requireGuid(groupId, 'group id');
    const u = requireGuid(userId, 'user id');
    const res = await this.call('POST', `${BASE}/groups/${g}/members/$ref`, {
      '@odata.id': `${BASE}/directoryObjects/${u}`,
    });
    if (res.ok) return;
    // Already a member: Graph answers 400 "One or more added object references already exist".
    if (res.status === 400) {
      const text = await res.text();
      if (/already exist/i.test(text)) return;
      throw new GraphError(400, 'bad_request', 'add group member: HTTP 400');
    }
    await this.fail(res, 'add group member');
  }

  async removeGroupMember(groupId: string, userId: string): Promise<void> {
    const g = requireGuid(groupId, 'group id');
    const u = requireGuid(userId, 'user id');
    const res = await this.call('DELETE', `${BASE}/groups/${g}/members/${u}/$ref`);
    if (res.ok || res.status === 404) return;
    await this.fail(res, 'remove group member');
  }

  async getPolicy(policyId: string): Promise<PolicyInfo> {
    const id = requireGuid(policyId, 'policy id');
    const res = await this.call('GET', `${BASE}/identity/conditionalAccess/policies/${id}?$select=id,displayName,state,conditions`);
    if (!res.ok) await this.fail(res, 'read policy');
    const b = (await res.json()) as {
      displayName?: unknown;
      state?: unknown;
      conditions?: { users?: { excludeUsers?: unknown; excludeGroups?: unknown; includeGroups?: unknown } };
    };
    if (!POLICY_STATES.includes(b.state as PolicyState)) throw new GraphError(0, 'bad_policy', 'policy has an unknown state');
    const ex = b.conditions?.users?.excludeUsers;
    const exg = b.conditions?.users?.excludeGroups;
    const ing = b.conditions?.users?.includeGroups;
    const ids = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string').map((x) => x.toLowerCase()) : []);
    return {
      id,
      displayName: typeof b.displayName === 'string' ? b.displayName : '',
      state: b.state as PolicyState,
      excludeUsers: Array.isArray(ex) ? ex.filter((x): x is string => typeof x === 'string').map((x) => x.toLowerCase()) : [],
      excludeGroups: ids(exg),
      includeGroups: ids(ing),
    };
  }

  async setPolicyState(policyId: string, state: PolicyState): Promise<void> {
    const id = requireGuid(policyId, 'policy id');
    if (!POLICY_STATES.includes(state)) throw new GraphError(0, 'bad_state', 'unknown policy state');
    const res = await this.call('PATCH', `${BASE}/identity/conditionalAccess/policies/${id}`, { state });
    if (!res.ok) await this.fail(res, 'set policy state');
  }

  async findGroups(displayName: string): Promise<NamedObject[]> {
    const name = displayName.replace(/'/g, "''");
    const res = await this.call('GET', `${BASE}/groups?$filter=${encodeURIComponent(`displayName eq '${name}'`)}&$select=id,displayName`);
    if (!res.ok) await this.fail(res, 'find groups');
    const b = (await res.json()) as { value?: { id?: unknown; displayName?: unknown }[] };
    return (b.value ?? [])
      .filter((g) => typeof g.id === 'string' && isGuid(g.id) && g.displayName === displayName)
      .map((g) => ({ id: (g.id as string).toLowerCase(), displayName }));
  }

  async findPolicies(displayName: string): Promise<NamedObject[]> {
    const out: NamedObject[] = [];
    let url: string | undefined = `${BASE}/identity/conditionalAccess/policies?$select=id,displayName`;
    for (let page = 0; url; page++) {
      if (page >= MAX_PAGES) throw new GraphError(0, 'too_many_pages', 'too many policies');
      const res = await this.call('GET', url);
      if (!res.ok) await this.fail(res, 'list policies');
      const b = (await res.json()) as { value?: { id?: unknown; displayName?: unknown }[]; '@odata.nextLink'?: unknown };
      for (const p of b.value ?? []) {
        if (typeof p.id === 'string' && isGuid(p.id) && p.displayName === displayName) out.push({ id: p.id.toLowerCase(), displayName });
      }
      const next = b['@odata.nextLink'];
      url = typeof next === 'string' ? next : undefined;
    }
    return out;
  }

  async createGroup(displayName: string, description: string): Promise<string> {
    const nick = `ks-${displayName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')}`.slice(0, 60);
    const res = await this.call('POST', `${BASE}/groups`, {
      displayName,
      description,
      mailEnabled: false,
      mailNickname: nick,
      securityEnabled: true,
    });
    if (!res.ok) await this.fail(res, 'create group');
    const b = (await res.json()) as { id?: unknown };
    if (typeof b.id !== 'string' || !isGuid(b.id)) throw new GraphError(0, 'bad_answer', 'create group: no id');
    return b.id.toLowerCase();
  }

  async createPolicy(body: Record<string, unknown>): Promise<string> {
    const res = await this.call('POST', `${BASE}/identity/conditionalAccess/policies`, body);
    if (!res.ok) await this.fail(res, 'create policy');
    const b = (await res.json()) as { id?: unknown };
    if (typeof b.id !== 'string' || !isGuid(b.id)) throw new GraphError(0, 'bad_answer', 'create policy: no id');
    return b.id.toLowerCase();
  }

  async getUserConsent(): Promise<string[]> {
    const res = await this.call('GET', `${BASE}/policies/authorizationPolicy?$select=permissionGrantPolicyIdsAssignedToDefaultUserRole`);
    if (!res.ok) await this.fail(res, 'read consent policy');
    const b = (await res.json()) as { permissionGrantPolicyIdsAssignedToDefaultUserRole?: unknown };
    const ids = b.permissionGrantPolicyIdsAssignedToDefaultUserRole;
    if (!Array.isArray(ids) || !ids.every((x) => typeof x === 'string')) throw new GraphError(0, 'bad_answer', 'consent policy: unexpected shape');
    return ids as string[];
  }

  async setUserConsent(policyIds: string[]): Promise<void> {
    if (!policyIds.every((x) => /^[A-Za-z0-9._-]{1,120}$/.test(x))) throw new GraphError(0, 'bad_id', 'bad permission grant policy id');
    const res = await this.call('PATCH', `${BASE}/policies/authorizationPolicy`, { permissionGrantPolicyIdsAssignedToDefaultUserRole: policyIds });
    if (!res.ok) await this.fail(res, 'set consent policy');
  }

  async userDeviceIds(userId: string): Promise<string[]> {
    const u = requireGuid(userId, 'user id');
    const ids = new Set<string>();
    for (const rel of ['registeredDevices', 'ownedDevices']) {
      const res = await this.call('GET', `${BASE}/users/${u}/${rel}/microsoft.graph.device?$select=deviceId&$top=100`);
      if (!res.ok) await this.fail(res, `list ${rel}`);
      const b = (await res.json()) as { value?: { deviceId?: unknown }[] };
      for (const d of b.value ?? []) if (typeof d.deviceId === 'string' && isGuid(d.deviceId)) ids.add(d.deviceId.toLowerCase());
    }
    return [...ids].sort();
  }

  async findNamedLocations(displayName: string): Promise<NamedObject[]> {
    const name = displayName.replace(/'/g, "''");
    const res = await this.call('GET', `${BASE}/identity/conditionalAccess/namedLocations?$filter=${encodeURIComponent(`displayName eq '${name}'`)}`);
    if (!res.ok) await this.fail(res, 'find named locations');
    const b = (await res.json()) as { value?: { id?: unknown; displayName?: unknown }[] };
    return (b.value ?? [])
      .filter((l) => typeof l.id === 'string' && isGuid(l.id) && l.displayName === displayName)
      .map((l) => ({ id: (l.id as string).toLowerCase(), displayName }));
  }

  async createNamedLocation(body: Record<string, unknown>): Promise<string> {
    const res = await this.call('POST', `${BASE}/identity/conditionalAccess/namedLocations`, body);
    if (!res.ok) await this.fail(res, 'create named location');
    const b = (await res.json()) as { id?: unknown };
    if (typeof b.id !== 'string' || !isGuid(b.id)) throw new GraphError(0, 'bad_answer', 'create named location: no id');
    return b.id.toLowerCase();
  }

  async getLocationCountries(locationId: string): Promise<string[]> {
    const id = requireGuid(locationId, 'named location id');
    const res = await this.call('GET', `${BASE}/identity/conditionalAccess/namedLocations/${id}`);
    if (!res.ok) await this.fail(res, 'read named location');
    const b = (await res.json()) as { countriesAndRegions?: unknown };
    const c = b.countriesAndRegions;
    if (!Array.isArray(c) || !c.every((x) => typeof x === 'string' && COUNTRY_CODE.test(x))) {
      throw new GraphError(0, 'bad_answer', 'named location: not a list of countries');
    }
    return [...(c as string[])].sort();
  }

  async setLocationCountries(locationId: string, countries: readonly string[]): Promise<void> {
    const id = requireGuid(locationId, 'named location id');
    if (!countries.length || !countries.every((x) => COUNTRY_CODE.test(x))) throw new GraphError(0, 'bad_countries', 'not a list of countries');
    const res = await this.call('PATCH', `${BASE}/identity/conditionalAccess/namedLocations/${id}`, {
      '@odata.type': '#microsoft.graph.countryNamedLocation',
      countriesAndRegions: [...countries].sort(),
    });
    if (!res.ok) await this.fail(res, 'set named location countries');
  }

  async revokeSessions(userId: string): Promise<void> {
    const u = requireGuid(userId, 'user id');
    const res = await this.call('POST', `${BASE}/users/${u}/revokeSignInSessions`);
    if (!res.ok) await this.fail(res, 'revoke sessions');
  }
}
