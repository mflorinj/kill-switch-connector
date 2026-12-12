/**
 * The enforcer's decision (PROTOCOL.md §5): a pure function from (config, state, command, now) to
 * a decision and the next state. No I/O — the connector stores the state and performs the
 * enforcement in Microsoft 365 afterwards. Rejected commands never change the state.
 */
import type { KeyObject } from 'node:crypto';
import { signingBytes } from './canonical.ts';
import { envelopeJson, parseEnvelope, parseSignedCommand, parseTime, scopeKey, type Envelope, type Level } from './envelope.ts';
import { verifyBytes } from './keys.ts';

/** Clock skew tolerated for `issuedAt` in the future. */
export const MAX_FUTURE_SKEW_MS = 2 * 60_000;
/** Longest allowed validity window (`notAfter - issuedAt`). */
export const MAX_VALIDITY_MS = 5 * 60_000;

export interface EnforcerConfig {
  tenant: string;
  enforcer: string;
  /** Pinned at install. More than one during a key rotation. */
  platformKeys: Map<string, KeyObject>;
  /** Enrolled controllers, approved by the organisation's administrator. kid → key. */
  controllerKeys: Map<string, KeyObject>;
  /** Highest level the control plane may reach alone (0–3, default 1). */
  platformMaxLevel: Level;
  /** Tenant-wide level 3 needs two controllers. */
  requireTwoForTenantLockdown: boolean;
  /**
   * Countries the organisation works from (ISO codes). A command that blocks one of them is
   * rejected (`protected_scope`), whoever signed it. Absent or empty: no country may be blocked.
   */
  allowedCountries?: ReadonlySet<string>;
  /**
   * Requester keys (§1.2): the system people ask for a travel exception from (a workplace app), which signs
   * only after the person confirmed on their own device. Enrolled by the organisation's
   * administrator, like controller keys. kid → key. Absent: no travel exception can be granted
   * without two controllers.
   */
  requesterKeys?: Map<string, KeyObject>;
  /**
   * Travel countries the organisation approves in advance (ISO codes): a travel exception to one of
   * them needs the requester alone; any other country also needs a controller.
   */
  travelCountries?: ReadonlySet<string>;
}

export interface ScopeState {
  level: Level;
  expiresAt: string | null;
  /** A planned travel exception (§1.2.1): held now, opens sign-in only from here. */
  startsAt?: string;
}

/** Whether a travel exception has started at `nowMs` (one without `startsAt` has). */
export function started(s: ScopeState | undefined, nowMs: number): boolean {
  return !s?.startsAt || (parseTime(s.startsAt) ?? 0) <= nowMs;
}

export interface EnforcerState {
  /** Highest seq applied or accepted as a no-op. */
  lastSeq: number;
  /** scopeKey → level in force. A missing scope is level 0. */
  levels: Record<string, ScopeState>;
}

export type RejectCode =
  | 'bad_command'
  | 'bad_envelope'
  | 'wrong_target'
  | 'bad_validity'
  | 'not_yet_valid'
  | 'expired'
  | 'replay'
  | 'unknown_key'
  | 'role_mismatch'
  | 'bad_signature'
  | 'not_authorized'
  | 'protected_scope';

export type Decision =
  | { decision: 'applied' | 'noop'; state: EnforcerState; platform: boolean; controllers: string[]; requester?: boolean }
  | { decision: 'rejected'; code: RejectCode; state: EnforcerState };

/** The level a scope still holds at `nowMs` (an expired level is 0). */
export function levelInForce(s: ScopeState | undefined, nowMs: number): Level {
  if (!s) return 0;
  if (s.expiresAt !== null && (parseTime(s.expiresAt) ?? 0) <= nowMs) return 0;
  return s.level;
}

/** Whether raising `prev` to `next` tightens (higher level, or same level for longer). */
export function tightens(prev: ScopeState | undefined, next: ScopeState, nowMs: number): boolean {
  const old = levelInForce(prev, nowMs);
  if (next.level > old) return true;
  if (next.level < old || !prev || old === 0) return false;
  if (prev.expiresAt === null) return false; // already permanent at this level
  if (next.expiresAt === null) return true;
  return (parseTime(next.expiresAt) ?? 0) > (parseTime(prev.expiresAt) ?? 0);
}

function reject(code: RejectCode, state: EnforcerState): Decision {
  return { decision: 'rejected', code, state };
}

export function decide(config: EnforcerConfig, state: EnforcerState, command: unknown, nowMs: number): Decision {
  // 1. Shape, target, time, replay.
  const signed = parseSignedCommand(command);
  if (!signed) return reject('bad_command', state);
  const e: Envelope | null = parseEnvelope(signed.envelope);
  if (!e) return reject('bad_envelope', state);
  if (e.tenant !== config.tenant || e.enforcer !== config.enforcer) return reject('wrong_target', state);
  const issued = parseTime(e.issuedAt) as number;
  const notAfter = parseTime(e.notAfter) as number;
  if (notAfter <= issued || notAfter - issued > MAX_VALIDITY_MS) return reject('bad_validity', state);
  if (issued > nowMs + MAX_FUTURE_SKEW_MS) return reject('not_yet_valid', state);
  if (nowMs > notAfter) return reject('expired', state);
  if (e.seq <= state.lastSeq) return reject('replay', state);

  // 2. Every signature, against the enforcer's own keys. One bad signature rejects the command.
  const bytes = signingBytes(envelopeJson(e));
  let platform = false;
  let requester = false;
  const controllers = new Set<string>();
  for (const s of signed.signatures) {
    const pk = config.platformKeys.get(s.kid);
    const ck = config.controllerKeys.get(s.kid);
    const rk = config.requesterKeys?.get(s.kid);
    const key = pk ?? ck ?? rk;
    if (!key) return reject('unknown_key', state);
    if ((pk && s.role !== 'platform') || (ck && s.role !== 'controller') || (rk && s.role !== 'requester')) return reject('role_mismatch', state);
    if (!verifyBytes(key, bytes, s.sig)) return reject('bad_signature', state);
    if (pk) platform = true;
    else if (ck) controllers.add(s.kid);
    else requester = true;
  }

  // 3–4. Who may do what.
  const c = controllers.size;
  if (e.scope.type === 'travel') {
    // §1.2: opening takes two — the person (through the requester) and a controller, or the
    // organisation's own list of travel countries; or two controllers. The control plane never
    // counts. Ending a travel exception early only tightens: any one known signer.
    const preApproved = config.travelCountries?.has(e.scope.country) ?? false;
    const allowed = e.action === 'grant' ? (requester && (c >= 1 || preApproved)) || c >= 2 : platform || requester || c >= 1;
    if (!allowed) return reject('not_authorized', state);
  } else if (e.action === 'raise') {
    const needsTwo = e.scope.type === 'tenant' && e.level === 3 && config.requireTwoForTenantLockdown;
    const allowed = needsTwo ? c >= 2 : e.level <= config.platformMaxLevel ? platform || c >= 1 : c >= 1;
    if (!allowed) return reject('not_authorized', state);
  } else if (c < 2) {
    return reject('not_authorized', state);
  }
  // A country block needs the organisation's own list of countries it works from, and never hits one.
  if (e.action === 'raise' && e.scope.type === 'country') {
    const allowed = config.allowedCountries;
    if (!allowed || allowed.size === 0 || allowed.has(e.scope.id)) return reject('protected_scope', state);
  }

  // 5–6. The effect. Only an authorised command moves lastSeq.
  const key = scopeKey(e.scope);
  const prev = state.levels[key];
  const levels = { ...state.levels };
  let changed = false;
  if (e.action === 'grant') {
    // A new travel exception, or the same one for longer. Never a shorter one: that is a revoke.
    // The new grant replaces the old one as signed, start included: a window is never widened by
    // joining two grants, so nothing opens that nobody signed (§1.2.1).
    const old = levelInForce(prev, nowMs) ? (parseTime(prev?.expiresAt) ?? 0) : 0;
    if ((parseTime(e.expiresAt) ?? 0) > old) {
      levels[key] = { level: 1, expiresAt: e.expiresAt, ...(e.startsAt ? { startsAt: e.startsAt } : {}) };
      changed = true;
    }
  } else if (e.action === 'revoke') {
    if (prev) {
      delete levels[key];
      changed = levelInForce(prev, nowMs) > 0;
    }
  } else if (e.action === 'raise') {
    const next: ScopeState = { level: e.level, expiresAt: e.expiresAt };
    if (tightens(prev, next, nowMs)) {
      levels[key] = next;
      changed = true;
    }
  } else if (e.level < levelInForce(prev, nowMs)) {
    if (e.level === 0) delete levels[key];
    else levels[key] = { level: e.level, expiresAt: null };
    changed = true;
  }
  const next: EnforcerState = { lastSeq: e.seq, levels: changed ? levels : state.levels };
  return { decision: changed ? 'applied' : 'noop', state: next, platform, controllers: [...controllers].sort(), ...(requester ? { requester } : {}) };
}
