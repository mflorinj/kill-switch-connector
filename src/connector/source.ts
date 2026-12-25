/**
 * Where commands come from. The connector always fetches (outbound only, PROTOCOL.md §7); a command's
 * authenticity comes from its signatures, never from the transport.
 */
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import {
  b64url,
  ENFORCER_FEATURES,
  REPORT_ONLY_FEATURE,
  MAX_STATUS_RESULTS,
  requestBytes,
  type LevelReport,
  type PairRequest,
  type ResultReport,
  type StatusRequest,
  type UserPolicyReport,
} from '../protocol/index.ts';
import type { EnforcerKey } from './enforcer-key.ts';

export const MAX_COMMANDS_PER_FETCH = 100;
const MAX_RESPONSE_BYTES = 1_000_000;

export interface CommandSource {
  /**
   * Signed commands, possibly newer than `afterSeq`. Unparsed: the protocol checks them. `levels`
   * is what is in force now; a control plane source sends it as the heartbeat (§6).
   */
  fetch(afterSeq: number, levels?: LevelReport[]): Promise<unknown[]>;
  /** Results of this cycle's decisions, reported with the next fetch (§6). */
  report?(results: ResultReport[]): void;
  /** Sends the queued results now, with the new state. Commands in the answer wait for the next fetch. */
  flush?(lastSeq: number, levels: LevelReport[]): Promise<void>;
  /** The state of the user level policies, sent with every status from now on (§6). */
  userPolicies?(report: UserPolicyReport[]): void;
}

type Fetch = (url: string, init: RequestInit) => Promise<Response>;

function controlPlaneBase(base: string): URL {
  const url = new URL(base.endsWith('/') ? base : `${base}/`);
  const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  if (url.protocol !== 'https:' && !(local && url.protocol === 'http:')) throw new Error('the control plane must be reached over HTTPS');
  return url;
}

async function readJson(res: Response, what: string): Promise<unknown> {
  const text = await res.text();
  if (text.length > MAX_RESPONSE_BYTES) throw new Error(`${what}: response too large`);
  return JSON.parse(text);
}

/**
 * The control plane (PROTOCOL.md §6–7): POST {base}/v1/enforcers/{enforcer}/status with a status
 * signed by the enforcer key. The status is the heartbeat; the answer is `{ commands: [...] }`, the
 * published commands newer than `lastSeq`.
 */
export class ControlPlaneSource implements CommandSource {
  private readonly base: URL;
  private readonly enforcer: string;
  private readonly key: () => Promise<EnforcerKey>;
  private readonly fetchFn: Fetch;
  private readonly now: () => number;
  private lastAt = 0;
  private pending: ResultReport[] = [];
  /** The control plane's last answer said the fingerprint is not confirmed yet (PROTOCOL.md §7). */
  awaitingConfirmation = false;
  /** KS_ALLOWED_COUNTRIES, reported in the status (§7) so nobody asks to travel where they may already sign in. */
  allowedCountries: string[] = [];
  /** KS_MODE is report-only: said in every status (§7), so a result is never taken for a real closing. */
  reportOnly = false;
  /** The last state of the user level policies (§6); absent until the first cycle has read them. */
  private policies: UserPolicyReport[] | null = null;

  constructor(base: string, enforcer: string, key: () => Promise<EnforcerKey>, fetchFn: Fetch = (u, i) => fetch(u, { ...i, redirect: 'error' }), now: () => number = Date.now) {
    this.base = controlPlaneBase(base);
    this.enforcer = enforcer;
    this.key = key;
    this.fetchFn = fetchFn;
    this.now = now;
  }

  report(results: ResultReport[]): void {
    this.pending = [...this.pending, ...results].slice(-MAX_STATUS_RESULTS);
  }

  userPolicies(report: UserPolicyReport[]): void {
    this.policies = report.map((p) => ({ level: p.level, state: p.state }));
  }

  async flush(lastSeq: number, levels: LevelReport[]): Promise<void> {
    await this.fetch(lastSeq, levels);
  }

  async fetch(afterSeq: number, levels: LevelReport[] = []): Promise<unknown[]> {
    // Strictly increasing `at`: the control plane refuses a status not newer than the last one.
    const t = Math.max(this.now(), this.lastAt + 1);
    this.lastAt = t;
    const results = this.pending;
    const request: StatusRequest = {
      v: 1,
      type: 'status',
      enforcer: this.enforcer,
      lastSeq: afterSeq,
      levels,
      results,
      // §7: tells the control plane (and so the requester) that planned trips (§1.2.1) are understood.
      features: [...ENFORCER_FEATURES, ...(this.reportOnly ? [REPORT_ONLY_FEATURE] as const : [])],
      ...(this.allowedCountries.length ? { allowedCountries: [...this.allowedCountries].sort().slice(0, 250) } : {}),
      // §6: a user level policy in report-only, off or missing is shown as a warning at the control plane.
      ...(this.policies ? { userPolicies: this.policies.map((p) => ({ ...p })) } : {}),
      at: new Date(t).toISOString(),
      nonce: b64url(randomBytes(16)),
    };
    const key = await this.key();
    const body = JSON.stringify({ request, sig: await key.sign(requestBytes(request)) });
    const url = new URL(`v1/enforcers/${encodeURIComponent(this.enforcer)}/status`, this.base);
    const res = await this.fetchFn(url.toString(), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
    if (!res.ok) throw new Error(`control plane: HTTP ${res.status}`);
    const parsed = (await readJson(res, 'control plane')) as { commands?: unknown; pending?: unknown };
    if (!Array.isArray(parsed.commands)) throw new Error('control plane: no commands array');
    this.awaitingConfirmation = parsed.pending === true;
    // Delivered: drop exactly what was sent (more may have been queued meanwhile).
    this.pending = this.pending.slice(results.length);
    return parsed.commands.slice(0, MAX_COMMANDS_PER_FETCH);
  }
}

/**
 * Pairing (PROTOCOL.md §9.4): the enforcer sends the one-time code and its public key, signed with
 * that key. Returns the ids the control plane gave it and the fingerprint it computed.
 */
export async function pairWithControlPlane(
  base: string,
  code: string,
  key: EnforcerKey,
  fetchFn: Fetch = (u, i) => fetch(u, { ...i, redirect: 'error' }),
  now: () => number = Date.now,
): Promise<{ tenant: string; enforcer: string; fingerprint: string }> {
  const request: PairRequest = { v: 1, type: 'pair', code: code.trim().toUpperCase(), spki: key.spki, at: new Date(now()).toISOString(), nonce: b64url(randomBytes(16)) };
  const body = JSON.stringify({ request, sig: await key.sign(requestBytes(request)) });
  const res = await fetchFn(new URL('v1/pair', controlPlaneBase(base)).toString(), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
  const out = (await readJson(res, 'pairing')) as { tenant?: unknown; enforcer?: unknown; fingerprint?: unknown; error?: unknown };
  if (!res.ok) throw new Error(`pairing: HTTP ${res.status} ${typeof out.error === 'string' ? out.error : ''}`.trim());
  if (typeof out.tenant !== 'string' || typeof out.enforcer !== 'string' || typeof out.fingerprint !== 'string') throw new Error('pairing: bad response');
  return { tenant: out.tenant, enforcer: out.enforcer, fingerprint: out.fingerprint };
}

/** A JSON file with an array of signed commands. For local runs and the pilot before the control plane. */
export class FileCommandSource implements CommandSource {
  private readonly path: string;
  constructor(path: string) {
    this.path = path;
  }
  async fetch(): Promise<unknown[]> {
    const text = await readFile(this.path, 'utf8').catch((e: NodeJS.ErrnoException) => {
      if (e.code === 'ENOENT') return '[]';
      throw e;
    });
    const v: unknown = JSON.parse(text);
    if (!Array.isArray(v)) throw new Error('commands file must hold a JSON array');
    return v.slice(0, MAX_COMMANDS_PER_FETCH);
  }
}
