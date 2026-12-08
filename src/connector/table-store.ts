/**
 * State and audit in Azure Table Storage, in the organisation's own storage account, reached with
 * the managed identity (role: Storage Table Data Contributor). REST, no SDK.
 *
 * State: table `{prefix}state`, one entity (PartitionKey "state", RowKey = enforcer id) with the
 * JSON in `json`. Optimistic concurrency with ETag / If-Match.
 * Audit: table `{prefix}audit`, append-only, PartitionKey = day, RowKey = time + random.
 */
import { randomBytes } from 'node:crypto';
import { ConflictError, emptyState, parseState, type AuditEntry, type ConnectorState, type Loaded, type StateStore } from './state.ts';
import { STORAGE_RESOURCE, type TokenProvider } from './tokens.ts';

const VERSION = '2020-12-06';
const KEY = /^[A-Za-z0-9_-]{1,80}$/;

export type Fetch = (url: string, init: RequestInit) => Promise<Response>;

export class TableStateStore implements StateStore {
  private readonly base: string;
  private readonly enforcer: string;
  private readonly tokens: TokenProvider;
  private readonly prefix: string;
  private readonly fetchFn: Fetch;
  constructor(endpoint: string, enforcer: string, tokens: TokenProvider, prefix = 'killswitch', fetchFn: Fetch = (u, i) => fetch(u, i)) {
    this.enforcer = enforcer;
    this.tokens = tokens;
    this.prefix = prefix;
    this.fetchFn = fetchFn;
    const url = new URL(endpoint);
    if (url.protocol !== 'https:' || !url.hostname.endsWith('.table.core.windows.net')) {
      throw new Error('state endpoint must be https://<account>.table.core.windows.net');
    }
    if (!KEY.test(enforcer) || !/^[A-Za-z][A-Za-z0-9]{0,40}$/.test(prefix)) throw new Error('bad enforcer id or table prefix');
    this.base = url.origin;
  }

  private async headers(extra: Record<string, string> = {}): Promise<Record<string, string>> {
    return {
      Authorization: `Bearer ${await this.tokens.token(STORAGE_RESOURCE)}`,
      'x-ms-version': VERSION,
      'x-ms-date': new Date().toUTCString(),
      Accept: 'application/json;odata=nometadata',
      ...extra,
    };
  }

  private entityUrl(): string {
    return `${this.base}/${this.prefix}state(PartitionKey='state',RowKey='${this.enforcer}')`;
  }

  async load(): Promise<Loaded> {
    const res = await this.fetchFn(this.entityUrl(), { method: 'GET', headers: await this.headers() });
    if (res.status === 404) {
      // A missing table or entity is a first run. (A deleted state also looks like this; that is why
      // the connector only ever undoes what `applied` says it did itself.)
      return { state: emptyState(), etag: null };
    }
    if (!res.ok) throw new Error(`state: HTTP ${res.status}`);
    const body = (await res.json()) as { json?: unknown };
    if (typeof body.json !== 'string') throw new Error('state: no json property');
    const etag = res.headers.get('ETag');
    if (!etag) throw new Error('state: no ETag');
    return { state: parseState(body.json), etag };
  }

  async save(state: ConnectorState, etag: string | null): Promise<string> {
    const json = JSON.stringify(state);
    if (json.length > 30_000) throw new Error('state too large for one entity'); // 64 KiB limit, UTF-16
    const entity = JSON.stringify({ PartitionKey: 'state', RowKey: this.enforcer, json });
    let res: Response;
    if (etag === null) {
      await this.ensureTable(`${this.prefix}state`);
      res = await this.fetchFn(`${this.base}/${this.prefix}state`, {
        method: 'POST',
        headers: await this.headers({ 'Content-Type': 'application/json', Prefer: 'return-no-content' }),
        body: entity,
      });
      if (res.status === 409) throw new ConflictError();
    } else {
      res = await this.fetchFn(this.entityUrl(), {
        method: 'PUT',
        headers: await this.headers({ 'Content-Type': 'application/json', 'If-Match': etag }),
        body: entity,
      });
      if (res.status === 412) throw new ConflictError();
    }
    if (!res.ok) throw new Error(`state save: HTTP ${res.status}`);
    const next = res.headers.get('ETag');
    if (!next) throw new Error('state save: no ETag');
    return next;
  }

  async appendAudit(entry: AuditEntry): Promise<void> {
    const table = `${this.prefix}audit`;
    const body = JSON.stringify({
      PartitionKey: entry.at.slice(0, 10),
      RowKey: `${entry.at}_${randomBytes(6).toString('hex')}`,
      entry: JSON.stringify(entry),
    });
    const post = async () =>
      this.fetchFn(`${this.base}/${table}`, {
        method: 'POST',
        headers: await this.headers({ 'Content-Type': 'application/json', Prefer: 'return-no-content' }),
        body,
      });
    let res = await post();
    if (res.status === 404) {
      await this.ensureTable(table);
      res = await post();
    }
    if (!res.ok) throw new Error(`audit: HTTP ${res.status}`);
  }

  private async ensureTable(name: string): Promise<void> {
    const res = await this.fetchFn(`${this.base}/Tables`, {
      method: 'POST',
      headers: await this.headers({ 'Content-Type': 'application/json', Prefer: 'return-no-content' }),
      body: JSON.stringify({ TableName: name }),
    });
    if (!res.ok && res.status !== 409) throw new Error(`create table ${name}: HTTP ${res.status}`);
  }
}

/**
 * The connector's own pairing (self-pair.ts): one entity in `{prefix}state`, PartitionKey
 * "pairing", RowKey "current". Inserted once; a second insert is refused (409), so two instances
 * can never keep different ids.
 */
export class TablePairingStore {
  private readonly base: string;
  private readonly tokens: TokenProvider;
  private readonly table: string;
  private readonly fetchFn: Fetch;
  constructor(endpoint: string, tokens: TokenProvider, prefix = 'killswitch', fetchFn: Fetch = (u, i) => fetch(u, i)) {
    const url = new URL(endpoint);
    if (url.protocol !== 'https:' || !url.hostname.endsWith('.table.core.windows.net')) {
      throw new Error('state endpoint must be https://<account>.table.core.windows.net');
    }
    if (!/^[A-Za-z][A-Za-z0-9]{0,40}$/.test(prefix)) throw new Error('bad table prefix');
    this.base = url.origin;
    this.tokens = tokens;
    this.table = `${prefix}state`;
    this.fetchFn = fetchFn;
  }

  private async headers(extra: Record<string, string> = {}): Promise<Record<string, string>> {
    return {
      Authorization: `Bearer ${await this.tokens.token(STORAGE_RESOURCE)}`,
      'x-ms-version': VERSION,
      'x-ms-date': new Date().toUTCString(),
      Accept: 'application/json;odata=nometadata',
      ...extra,
    };
  }

  async load(): Promise<{ tenant: string; enforcer: string; fingerprint: string; at: string } | null> {
    const res = await this.fetchFn(`${this.base}/${this.table}(PartitionKey='pairing',RowKey='current')`, { method: 'GET', headers: await this.headers() });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`pairing: HTTP ${res.status}`);
    const b = (await res.json()) as Record<string, unknown>;
    const s = (k: string) => (typeof b[k] === 'string' ? (b[k] as string) : '');
    if (!KEY.test(s('tenant')) || !KEY.test(s('enforcer'))) throw new Error('pairing: bad stored ids');
    return { tenant: s('tenant'), enforcer: s('enforcer'), fingerprint: s('fingerprint'), at: s('at') };
  }

  async save(p: { tenant: string; enforcer: string; fingerprint: string; at: string }): Promise<boolean> {
    const post = async () =>
      this.fetchFn(`${this.base}/${this.table}`, {
        method: 'POST',
        headers: await this.headers({ 'Content-Type': 'application/json', Prefer: 'return-no-content' }),
        body: JSON.stringify({ PartitionKey: 'pairing', RowKey: 'current', ...p }),
      });
    let res = await post();
    if (res.status === 404) {
      const t = await this.fetchFn(`${this.base}/Tables`, {
        method: 'POST',
        headers: await this.headers({ 'Content-Type': 'application/json', Prefer: 'return-no-content' }),
        body: JSON.stringify({ TableName: this.table }),
      });
      if (!t.ok && t.status !== 409) throw new Error(`create table ${this.table}: HTTP ${t.status}`);
      res = await post();
    }
    if (res.status === 409) return false;
    if (!res.ok) throw new Error(`pairing save: HTTP ${res.status}`);
    return true;
  }
}
