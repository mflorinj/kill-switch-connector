/**
 * The connector's own state (PROTOCOL.md §5): the protocol state plus what it has enforced in
 * Microsoft 365. Stored in the organisation's own environment.
 *
 * Safety rules:
 * - A state that cannot be read or parsed stops the cycle. The connector never acts on a guess,
 *   and never opens because it lost its memory.
 * - `applied` records what the connector itself did. It only ever undoes its own work.
 */
import { readFile, rename, writeFile } from 'node:fs/promises';
import type { EnforcerState, Level } from '../protocol/index.ts';
import type { Outcome } from './outcome.ts';

export interface AppliedUser {
  /** Level enforced for this user in Microsoft 365. */
  level: Level;
  at: string;
  /** The connector put the user in the level-2 group (recorded before it does). */
  l2?: true;
}

/** A Defender device the connector isolated (recorded before it does). */
export interface IsolatedMachine {
  user: string;
  at: string;
}

/** The Kill-Switch groups and policies in this tenant, found or created by the connector (setup.ts). */
export interface Layout {
  level1Group?: string;
  level2Group?: string;
  /** Policies targeting the groups (always on; an empty group is not affected). */
  userPolicies: string[];
  /** Organisation-wide policies, switched on at their level and above. */
  tenantPolicies: { 1: string[]; 2: string[]; 3: string[] };
  /** Groups and policies setup created, and when (Microsoft takes a while to show new objects). */
  created?: Record<string, string>;
}

export type PolicyState = 'enabled' | 'disabled' | 'enabledForReportingButNotEnforced';
export const POLICY_STATES: readonly PolicyState[] = ['enabled', 'disabled', 'enabledForReportingButNotEnforced'];

export interface AppliedPolicy {
  /** The state the policy had before the connector switched it on; restored when the level ends. */
  previous: Exclude<PolicyState, 'enabled'>;
  at: string;
}

export interface ConnectorState extends EnforcerState {
  v: 1;
  /** Entra object id → what the connector has enforced for the user. */
  applied: Record<string, AppliedUser>;
  /** Conditional Access policy id → the connector switched it on (organisation-wide levels). */
  policies: Record<string, AppliedPolicy>;
  /** User consent to apps: the connector switched it off (organisation-wide level 2). */
  consent?: { previous: string[]; at: string };
  /** Defender machine id → the connector isolated it (user level 2, optional). */
  isolated?: Record<string, IsolatedMachine>;
  /** What setup found or created. Settings with ids take precedence. */
  layout?: Layout;
  /** Country blocks (PROTOCOL.md §1.1): the named location and policy, and whether the connector switched the policy on. */
  countries?: CountryRecord;
  /** Sign-in only from the allowed countries, with travel exceptions (travel.ts). */
  travel?: TravelRecord;
  /** Scope key → what became of its latest command in Microsoft 365, and what was reported (outcome.ts). */
  outcomes?: Record<string, Outcome>;
}

export interface TravelRecord {
  /** "Kill-Switch allowed countries", "Kill-Switch travellers" and "Kill-Switch allowed countries only". */
  location?: string;
  group?: string;
  policy?: string;
  /** The connector switched the base policy (recorded before it does); restored with KS_ALLOWED_ONLY=off. */
  on?: AppliedPolicy;
  /** Travel set ("ES", "ES-FR") → its location, group and policy. */
  sets?: Record<string, { location?: string; group?: string; policy?: string }>;
}

export interface CountryRecord {
  location?: string;
  policy?: string;
  /** The connector switched the policy on (recorded before it does); restored when no country is blocked. */
  on?: AppliedPolicy;
}

export interface AuditEntry {
  at: string;
  kind: 'command' | 'enforce' | 'error';
  /** Envelope id and seq when the command could be parsed. */
  id?: string;
  seq?: number;
  decision?: 'applied' | 'noop' | 'rejected';
  code?: string;
  scope?: string;
  level?: number;
  action?: string;
  signers?: string[];
  detail?: string;
}

export interface Loaded {
  state: ConnectorState;
  /** Concurrency token. `null` means no state has been stored yet. */
  etag: string | null;
}

export class ConflictError extends Error {
  constructor() {
    super('state changed since it was read');
  }
}

export interface StateStore {
  /** Throws when the state exists but cannot be read or parsed. */
  load(): Promise<Loaded>;
  /** Saves if the stored state still has `etag`; throws ConflictError otherwise. Returns the new etag. */
  save(state: ConnectorState, etag: string | null): Promise<string>;
  appendAudit(entry: AuditEntry): Promise<void>;
}

export function emptyState(): ConnectorState {
  return { v: 1, lastSeq: 0, levels: {}, applied: {}, policies: {} };
}

const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const isLevel = (x: unknown): x is Level => x === 0 || x === 1 || x === 2 || x === 3;
const isObj = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);

/** Strict parse of a stored state. Throws on anything unexpected. */
export function parseState(text: string): ConnectorState {
  const v: unknown = JSON.parse(text);
  if (!isObj(v) || v.v !== 1) throw new Error('state: bad version');
  if (!Number.isSafeInteger(v.lastSeq) || (v.lastSeq as number) < 0) throw new Error('state: bad lastSeq');
  if (!isObj(v.levels) || !isObj(v.applied)) throw new Error('state: bad shape');
  const levels: ConnectorState['levels'] = {};
  for (const [k, s] of Object.entries(v.levels)) {
    if (!isObj(s) || !isLevel(s.level) || !(s.expiresAt === null || (typeof s.expiresAt === 'string' && TIME.test(s.expiresAt)))) {
      throw new Error(`state: bad level for ${k}`);
    }
    // A planned travel exception (PROTOCOL.md §1.2.1). Losing it would open sign-in before the trip.
    if (s.startsAt !== undefined && !(typeof s.startsAt === 'string' && TIME.test(s.startsAt))) throw new Error(`state: bad start for ${k}`);
    levels[k] = { level: s.level, expiresAt: s.expiresAt as string | null, ...(s.startsAt ? { startsAt: s.startsAt as string } : {}) };
  }
  const applied: ConnectorState['applied'] = {};
  for (const [k, a] of Object.entries(v.applied)) {
    if (!isObj(a) || !isLevel(a.level) || typeof a.at !== 'string' || (a.l2 !== undefined && a.l2 !== true)) throw new Error(`state: bad applied for ${k}`);
    applied[k] = a.l2 ? { level: a.level, at: a.at, l2: true } : { level: a.level, at: a.at };
  }
  const policies: ConnectorState['policies'] = {};
  if (v.policies !== undefined) {
    if (!isObj(v.policies)) throw new Error('state: bad policies');
    for (const [k, a] of Object.entries(v.policies)) {
      if (!isObj(a) || (a.previous !== 'disabled' && a.previous !== 'enabledForReportingButNotEnforced') || typeof a.at !== 'string') {
        throw new Error(`state: bad policy record for ${k}`);
      }
      policies[k] = { previous: a.previous, at: a.at };
    }
  }
  const out: ConnectorState = { v: 1, lastSeq: v.lastSeq as number, levels, applied, policies };
  if (v.consent !== undefined) {
    const c = v.consent;
    if (!isObj(c) || !Array.isArray(c.previous) || !c.previous.every((x) => typeof x === 'string') || typeof c.at !== 'string') {
      throw new Error('state: bad consent record');
    }
    out.consent = { previous: [...(c.previous as string[])], at: c.at };
  }
  if (v.isolated !== undefined) {
    if (!isObj(v.isolated)) throw new Error('state: bad isolated');
    const iso: Record<string, IsolatedMachine> = {};
    for (const [k, m] of Object.entries(v.isolated)) {
      if (!isObj(m) || typeof m.user !== 'string' || typeof m.at !== 'string') throw new Error(`state: bad isolated record for ${k}`);
      iso[k] = { user: m.user, at: m.at };
    }
    out.isolated = iso;
  }
  if (v.layout !== undefined) out.layout = parseLayout(v.layout);
  if (v.countries !== undefined) {
    const c = v.countries;
    if (!isObj(c)) throw new Error('state: bad countries');
    const rec: CountryRecord = {};
    for (const k of ['location', 'policy'] as const) {
      if (c[k] === undefined) continue;
      if (typeof c[k] !== 'string' || !GUID.test(c[k] as string)) throw new Error(`state: bad countries ${k}`);
      rec[k] = c[k] as string;
    }
    if (c.on !== undefined) {
      const a = c.on;
      if (!isObj(a) || (a.previous !== 'disabled' && a.previous !== 'enabledForReportingButNotEnforced') || typeof a.at !== 'string') {
        throw new Error('state: bad countries record');
      }
      rec.on = { previous: a.previous, at: a.at };
    }
    out.countries = rec;
  }
  if (v.travel !== undefined) out.travel = parseTravel(v.travel);
  if (v.outcomes !== undefined) {
    if (!isObj(v.outcomes)) throw new Error('state: bad outcomes');
    out.outcomes = {};
    for (const [k, o] of Object.entries(v.outcomes)) {
      if (!isObj(o) || !Number.isSafeInteger(o.seq) || (o.told !== undefined && typeof o.told !== 'string') || (o.bad !== undefined && !Number.isSafeInteger(o.bad))) {
        throw new Error(`state: bad outcome for ${k}`);
      }
      out.outcomes[k] = { seq: o.seq as number, ...(o.told !== undefined ? { told: o.told as string } : {}), ...(o.bad !== undefined ? { bad: o.bad as number } : {}) };
    }
  }
  return out;
}

function parseTravel(t: unknown): TravelRecord {
  if (!isObj(t)) throw new Error('state: bad travel');
  const id = (x: unknown, what: string): string | undefined => {
    if (x === undefined) return undefined;
    if (typeof x !== 'string' || !GUID.test(x)) throw new Error(`state: bad travel ${what}`);
    return x;
  };
  const out: TravelRecord = {};
  for (const k of ['location', 'group', 'policy'] as const) {
    const v = id(t[k], k);
    if (v) out[k] = v;
  }
  if (t.on !== undefined) {
    const a = t.on;
    if (!isObj(a) || (a.previous !== 'disabled' && a.previous !== 'enabledForReportingButNotEnforced') || typeof a.at !== 'string') {
      throw new Error('state: bad travel record');
    }
    out.on = { previous: a.previous, at: a.at };
  }
  if (t.sets !== undefined) {
    if (!isObj(t.sets)) throw new Error('state: bad travel sets');
    out.sets = {};
    for (const [k, r] of Object.entries(t.sets)) {
      if (!/^[A-Z]{2}(-[A-Z]{2})*$/.test(k) || !isObj(r)) throw new Error(`state: bad travel set ${k}`);
      const set: { location?: string; group?: string; policy?: string } = {};
      for (const f of ['location', 'group', 'policy'] as const) {
        const v = id(r[f], `${k} ${f}`);
        if (v) set[f] = v;
      }
      out.sets[k] = set;
    }
  }
  return out;
}

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function parseLayout(l: unknown): Layout {
  const ids = (x: unknown, what: string): string[] => {
    if (!Array.isArray(x) || !x.every((y) => typeof y === 'string' && GUID.test(y))) throw new Error(`state: bad layout ${what}`);
    return [...(x as string[])];
  };
  const one = (x: unknown, what: string): string | undefined => {
    if (x === undefined) return undefined;
    if (typeof x !== 'string' || !GUID.test(x)) throw new Error(`state: bad layout ${what}`);
    return x;
  };
  if (!isObj(l) || !isObj(l.tenantPolicies)) throw new Error('state: bad layout');
  const tp = l.tenantPolicies;
  const out: Layout = {
    level1Group: one(l.level1Group, 'level1Group'),
    level2Group: one(l.level2Group, 'level2Group'),
    userPolicies: ids(l.userPolicies, 'userPolicies'),
    tenantPolicies: { 1: ids(tp['1'], 'tenant 1'), 2: ids(tp['2'], 'tenant 2'), 3: ids(tp['3'], 'tenant 3') },
  };
  if (l.created !== undefined) {
    if (!isObj(l.created)) throw new Error('state: bad layout created');
    const created: Record<string, string> = {};
    for (const [k, at] of Object.entries(l.created)) {
      if (!GUID.test(k) || typeof at !== 'string') throw new Error('state: bad layout created');
      created[k] = at;
    }
    out.created = created;
  }
  return out;
}

export class MemoryStateStore implements StateStore {
  text: string | null = null;
  version = 0;
  audit: AuditEntry[] = [];
  /** Set to make load() fail, as an unreadable store would. */
  broken = false;

  async load(): Promise<Loaded> {
    if (this.broken) throw new Error('store unreadable');
    if (this.text === null) return { state: emptyState(), etag: null };
    return { state: parseState(this.text), etag: String(this.version) };
  }

  async save(state: ConnectorState, etag: string | null): Promise<string> {
    const current = this.text === null ? null : String(this.version);
    if (current !== etag) throw new ConflictError();
    this.text = JSON.stringify(state);
    this.version += 1;
    return String(this.version);
  }

  async appendAudit(entry: AuditEntry): Promise<void> {
    this.audit.push(entry);
  }
}

/** For running locally (scripts/run-once.ts). Not for production: no locking between processes. */
export class FileStateStore implements StateStore {
  private readonly path: string;
  private readonly auditPath: string;
  constructor(path: string, auditPath: string) {
    this.path = path;
    this.auditPath = auditPath;
  }

  async load(): Promise<Loaded> {
    let text: string;
    try {
      text = await readFile(this.path, 'utf8');
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') return { state: emptyState(), etag: null };
      throw e;
    }
    const state = parseState(text);
    return { state, etag: text };
  }

  async save(state: ConnectorState, etag: string | null): Promise<string> {
    const current = await readFile(this.path, 'utf8').catch(() => null);
    if (current !== etag) throw new ConflictError();
    const text = JSON.stringify(state, null, 2);
    await writeFile(`${this.path}.tmp`, text, { mode: 0o600 });
    await rename(`${this.path}.tmp`, this.path);
    return text;
  }

  async appendAudit(entry: AuditEntry): Promise<void> {
    await writeFile(this.auditPath, `${JSON.stringify(entry)}\n`, { flag: 'a', mode: 0o600 });
  }
}
