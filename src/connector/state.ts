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

export interface AppliedUser {
  /** Level enforced for this user in Microsoft 365. */
  level: Level;
  at: string;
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
    levels[k] = { level: s.level, expiresAt: s.expiresAt as string | null };
  }
  const applied: ConnectorState['applied'] = {};
  for (const [k, a] of Object.entries(v.applied)) {
    if (!isObj(a) || !isLevel(a.level) || typeof a.at !== 'string') throw new Error(`state: bad applied for ${k}`);
    applied[k] = { level: a.level, at: a.at };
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
  return { v: 1, lastSeq: v.lastSeq as number, levels, applied, policies };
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
