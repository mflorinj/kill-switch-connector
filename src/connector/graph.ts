/**
 * The few Microsoft Graph calls the connector makes, through its managed identity. Plain fetch, so
 * every request the connector can send is visible in this file.
 *
 * Application permissions (granted to the managed identity with the organisation's own consent):
 * - GroupMember.ReadWrite.All — membership of the Kill-Switch groups.
 * - User.RevokeSessions.All — sign a user out everywhere.
 * - Policy.Read.All and Policy.ReadWrite.ConditionalAccess — read the Kill-Switch policies and switch
 *   them on and off (organisation-wide levels). The connector never creates, edits or deletes a
 *   policy's conditions; it only changes its state.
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
}

export interface M365 {
  getPolicy(policyId: string): Promise<PolicyInfo>;
  setPolicyState(policyId: string, state: PolicyState): Promise<void>;
  listGroupUserIds(groupId: string): Promise<Set<string>>;
  addGroupMember(groupId: string, userId: string): Promise<void>;
  removeGroupMember(groupId: string, userId: string): Promise<void>;
  revokeSessions(userId: string): Promise<void>;
}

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
      conditions?: { users?: { excludeUsers?: unknown } };
    };
    if (!POLICY_STATES.includes(b.state as PolicyState)) throw new GraphError(0, 'bad_policy', 'policy has an unknown state');
    const ex = b.conditions?.users?.excludeUsers;
    return {
      id,
      displayName: typeof b.displayName === 'string' ? b.displayName : '',
      state: b.state as PolicyState,
      excludeUsers: Array.isArray(ex) ? ex.filter((x): x is string => typeof x === 'string').map((x) => x.toLowerCase()) : [],
    };
  }

  async setPolicyState(policyId: string, state: PolicyState): Promise<void> {
    const id = requireGuid(policyId, 'policy id');
    if (!POLICY_STATES.includes(state)) throw new GraphError(0, 'bad_state', 'unknown policy state');
    const res = await this.call('PATCH', `${BASE}/identity/conditionalAccess/policies/${id}`, { state });
    if (!res.ok) await this.fail(res, 'set policy state');
  }

  async revokeSessions(userId: string): Promise<void> {
    const u = requireGuid(userId, 'user id');
    const res = await this.call('POST', `${BASE}/users/${u}/revokeSignInSessions`);
    if (!res.ok) await this.fail(res, 'revoke sessions');
  }
}
