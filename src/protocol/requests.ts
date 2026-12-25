/**
 * Requests from the enforcer to the control plane (PROTOCOL.md §6, §7, §9.4), signed with the
 * enforcer's own P-256 key over
 *
 *     "KS-REQ-v1\n" + canonical(request)
 *
 * The body sent is `{ "request": …, "sig": "<base64url DER>" }`.
 */
import { canonicalJson, type Json } from './canonical.ts';
import { scopeKey, type Level, type Scope } from './envelope.ts';
import type { EnforcerState } from './enforce.ts';
import { levelInForce } from './enforce.ts';

export const REQUEST_PREFIX = 'KS-REQ-v1\n';
/** At most this many levels and results in one status (PROTOCOL.md §6). */
export const MAX_STATUS_LEVELS = 500;
export const MAX_STATUS_RESULTS = 100;

export interface PairRequest {
  v: 1;
  type: 'pair';
  code: string;
  spki: string;
  at: string;
  nonce: string;
}

export interface LevelReport {
  scope: Scope;
  level: Level;
  expiresAt: string | null;
  /** A planned travel exception (§1.2.1): held, but sign-in opens only from here. */
  startsAt?: string;
}

export interface ResultReport {
  seq: number;
  /** applied | noop | rejected:<code> | failed:<code> */
  result: string;
}

/**
 * The state of the policy that enforces a user level (§6 `userPolicies`): the Conditional Access
 * state, or `missing` when the enforcer has no such policy. Anything but `enabled` means closing a
 * user at that level does not do what the level promises.
 */
export const USER_POLICY_STATES = ['enabled', 'enabledForReportingButNotEnforced', 'disabled', 'missing'] as const;
export interface UserPolicyReport {
  level: 1 | 2;
  state: (typeof USER_POLICY_STATES)[number];
}

/** What this enforcer implements beyond the base protocol (§7). */
export const ENFORCER_FEATURES = ['planned_travel'] as const;
/** Reported (§7) while the enforcer checks commands but changes nothing: a state, not an ability. */
export const REPORT_ONLY_FEATURE = 'report_only';
export type EnforcerFeature = (typeof ENFORCER_FEATURES)[number] | typeof REPORT_ONLY_FEATURE;

export interface StatusRequest {
  v: 1;
  type: 'status';
  enforcer: string;
  lastSeq: number;
  levels: LevelReport[];
  results: ResultReport[];
  /** Optional (§7): e.g. "planned_travel" (§1.2.1). Absent: none. */
  features?: EnforcerFeature[];
  /**
   * Optional (§7): the countries sign-in is always allowed from (KS_ALLOWED_COUNTRIES), so a
   * requester can tell a person no travel exception is needed. Country codes only. Absent: not said.
   */
  allowedCountries?: string[];
  /** Optional (§6): the state of the user level 1 and 2 policies. Absent: not said. */
  userPolicies?: UserPolicyReport[];
  at: string;
  nonce: string;
}

export type EnforcerRequest = PairRequest | StatusRequest;

export function requestBytes(request: EnforcerRequest): Buffer {
  return Buffer.from(REQUEST_PREFIX + canonicalJson(request as unknown as Json), 'utf8');
}

/** scopeKey() back to a scope ("tenant", "user:<id>", "group:<id>", "country:<code>", "travel:<id>:<code>"). */
export function scopeFromKey(key: string): Scope | null {
  if (key === 'tenant') return { type: 'tenant' };
  const t = /^travel:(.+):([A-Z]{2})$/.exec(key);
  if (t) return { type: 'travel', id: t[1] as string, country: t[2] as string };
  const m = /^(user|group|country):(.+)$/.exec(key);
  return m ? { type: m[1] as 'user' | 'group' | 'country', id: m[2] as string } : null;
}

/** The levels in force at `nowMs`, for a status report. Expired and level-0 entries are left out. */
export function levelsInForce(state: EnforcerState, nowMs: number): LevelReport[] {
  const out: LevelReport[] = [];
  for (const [k, s] of Object.entries(state.levels)) {
    const level = levelInForce(s, nowMs);
    const scope = scopeFromKey(k);
    if (level === 0 || !scope || scopeKey(scope) !== k) continue;
    out.push({ scope, level, expiresAt: s.expiresAt, ...(s.startsAt ? { startsAt: s.startsAt } : {}) });
  }
  out.sort((a, b) => (scopeKey(a.scope) < scopeKey(b.scope) ? -1 : 1));
  return out.slice(0, MAX_STATUS_LEVELS);
}
