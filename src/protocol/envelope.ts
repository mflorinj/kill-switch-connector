/**
 * The command envelope and the signed command (PROTOCOL.md §3–4), with a strict parser: unknown
 * fields, wrong types or out-of-range values make the whole command invalid. A strict parser means
 * two implementations can never disagree about what was signed.
 */
import type { Json } from './canonical.ts';

export type Level = 0 | 1 | 2 | 3;
export type Scope =
  | { type: 'tenant' }
  | { type: 'group'; id: string }
  | { type: 'user'; id: string }
  | { type: 'country'; id: string }
  | { type: 'travel'; id: string; country: string };
/** raise/release close and open levels (§1); grant/revoke open and close a travel exception (§1.2). */
export type Action = 'raise' | 'release' | 'grant' | 'revoke';

export interface Envelope {
  v: 1;
  id: string;
  tenant: string;
  enforcer: string;
  seq: number;
  action: Action;
  scope: Scope;
  level: Level;
  expiresAt: string | null;
  /**
   * A planned travel exception (§1.2.1): `grant` only, optional. The exception is held from the
   * moment it is applied but opens sign-in only from `startsAt`. Absent: from now.
   */
  startsAt?: string;
  reason: string;
  issuedAt: string;
  notAfter: string;
  nonce: string;
}

export type Role = 'platform' | 'controller' | 'requester';
export interface Signature {
  kid: string;
  role: Role;
  sig: string;
}
export interface SignedCommand {
  envelope: Envelope;
  signatures: Signature[];
}

/** Maximum signatures on one command (one platform + controllers). */
export const MAX_SIGNATURES = 6;

const ID = /^[A-Za-z0-9_-]{1,80}$/;
const SCOPE_ID = /^[A-Za-z0-9._@-]{1,128}$/;
/** A country scope: an ISO 3166-1 alpha-2 code in capitals (PROTOCOL.md §1.1). */
const COUNTRY = /^[A-Z]{2}$/;
/** A country block always ends by itself, at most this long after it was issued. */
export const MAX_COUNTRY_BLOCK_MS = 7 * 24 * 60 * 60_000;
/** A travel exception always ends by itself, at most this long after it starts (§1.2). */
export const MAX_TRAVEL_MS = 30 * 24 * 60 * 60_000;
/** A planned travel exception starts at most this long after it was issued (§1.2.1). */
export const MAX_TRAVEL_LEAD_MS = 30 * 24 * 60 * 60_000;
const REASON = /^[a-z0-9_]{1,40}$/;
const NONCE = /^[A-Za-z0-9_-]{22}$/;
const KID = /^[A-Za-z0-9_-]{22}$/;
const SIG = /^[A-Za-z0-9_-]{8,100}$/;
/** RFC 3339 in UTC with exactly millisecond precision, as Date.prototype.toISOString. */
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

const ENVELOPE_KEYS = ['action', 'enforcer', 'expiresAt', 'id', 'issuedAt', 'level', 'nonce', 'notAfter', 'reason', 'scope', 'seq', 'tenant', 'v'];

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function exactKeys(o: Record<string, unknown>, keys: string[]): boolean {
  const got = Object.keys(o).sort();
  const want = [...keys].sort();
  return got.length === want.length && got.every((k, i) => k === want[i]);
}

/** Milliseconds since epoch for a protocol timestamp, or null when it is not one. */
export function parseTime(s: unknown): number | null {
  if (typeof s !== 'string' || !TIME.test(s)) return null;
  const ms = Date.parse(s);
  // Reject impossible dates (Date.parse rolls 2026-02-30 over; toISOString would differ).
  return Number.isFinite(ms) && new Date(ms).toISOString() === s ? ms : null;
}

function parseScope(v: unknown): Scope | null {
  if (!isObject(v)) return null;
  if (v.type === 'tenant') return exactKeys(v, ['type']) ? { type: 'tenant' } : null;
  if ((v.type === 'group' || v.type === 'user') && exactKeys(v, ['id', 'type']) && typeof v.id === 'string' && SCOPE_ID.test(v.id)) {
    return { type: v.type, id: v.id };
  }
  if (v.type === 'country' && exactKeys(v, ['id', 'type']) && typeof v.id === 'string' && COUNTRY.test(v.id)) {
    return { type: 'country', id: v.id };
  }
  // A travel exception (§1.2): one user, one country.
  if (
    v.type === 'travel' &&
    exactKeys(v, ['country', 'id', 'type']) &&
    typeof v.id === 'string' &&
    SCOPE_ID.test(v.id) &&
    typeof v.country === 'string' &&
    COUNTRY.test(v.country)
  ) {
    return { type: 'travel', id: v.id, country: v.country };
  }
  return null;
}

/** The envelope, or null when anything about it is not exactly as PROTOCOL.md §3 says. */
export function parseEnvelope(v: unknown): Envelope | null {
  // `startsAt` is the one optional key (§1.2.1). An older enforcer, which does not know it, rejects
  // the whole command — it never opens a planned trip early.
  const hasStart = isObject(v) && Object.prototype.hasOwnProperty.call(v, 'startsAt');
  if (!isObject(v) || !exactKeys(v, hasStart ? [...ENVELOPE_KEYS, 'startsAt'] : ENVELOPE_KEYS)) return null;
  if (v.v !== 1) return null;
  for (const k of ['id', 'tenant', 'enforcer'] as const) if (typeof v[k] !== 'string' || !ID.test(v[k] as string)) return null;
  if (typeof v.seq !== 'number' || !Number.isSafeInteger(v.seq) || v.seq < 1) return null;
  if (v.action !== 'raise' && v.action !== 'release' && v.action !== 'grant' && v.action !== 'revoke') return null;
  const scope = parseScope(v.scope);
  if (!scope) return null;
  if (typeof v.level !== 'number' || !Number.isInteger(v.level)) return null;
  // grant/revoke are for travel exceptions only, and travel exceptions only take grant/revoke (§1.2):
  // granted is level 1 for a limited time, revoked is level 0.
  const travelAction = v.action === 'grant' || v.action === 'revoke';
  if (travelAction !== (scope.type === 'travel')) return null;
  if (travelAction) {
    if (v.action === 'grant' ? v.level !== 1 : v.level !== 0) return null;
  } else if (v.action === 'raise' ? v.level < 1 || v.level > 3 : v.level < 0 || v.level > 2) {
    // raise to 1–3; release (lower) to 0–2.
    return null;
  }
  if (typeof v.reason !== 'string' || !REASON.test(v.reason)) return null;
  if (typeof v.nonce !== 'string' || !NONCE.test(v.nonce)) return null;
  const issued = parseTime(v.issuedAt);
  const notAfter = parseTime(v.notAfter);
  if (issued === null || notAfter === null) return null;
  if (v.expiresAt !== null) {
    if (v.action === 'release' || v.action === 'revoke') return null; // an opened level never expires back to closed
    const exp = parseTime(v.expiresAt);
    if (exp === null || exp <= issued) return null;
  }
  // A country is blocked (level 2) for a limited time, or opened (level 0). Nothing in between.
  if (scope.type === 'country') {
    if (v.action === 'release' ? v.level !== 0 : v.level !== 2) return null;
    if (v.action === 'raise') {
      const exp = parseTime(v.expiresAt);
      if (exp === null || exp - issued > MAX_COUNTRY_BLOCK_MS) return null;
    }
  }
  // A travel exception always ends by itself, at most 30 days after it starts; a planned one
  // starts after it was issued, at most 30 days ahead, and before it ends (§1.2.1).
  let start: number | null = null;
  if (hasStart) {
    if (v.action !== 'grant') return null;
    start = parseTime(v.startsAt);
    if (start === null || start <= issued || start - issued > MAX_TRAVEL_LEAD_MS) return null;
  }
  if (v.action === 'grant') {
    const exp = parseTime(v.expiresAt);
    if (exp === null || exp - (start ?? issued) > MAX_TRAVEL_MS) return null;
    if (start !== null && exp <= start) return null;
  }
  return {
    v: 1,
    id: v.id as string,
    tenant: v.tenant as string,
    enforcer: v.enforcer as string,
    seq: v.seq,
    action: v.action,
    scope,
    level: v.level as Level,
    expiresAt: v.expiresAt as string | null,
    ...(hasStart ? { startsAt: v.startsAt as string } : {}),
    reason: v.reason,
    issuedAt: v.issuedAt as string,
    notAfter: v.notAfter as string,
    nonce: v.nonce,
  };
}

/** The signed command, or null when its shape is wrong (the envelope is parsed separately). */
export function parseSignedCommand(v: unknown): { envelope: unknown; signatures: Signature[] } | null {
  if (!isObject(v) || !exactKeys(v, ['envelope', 'signatures']) || !Array.isArray(v.signatures)) return null;
  if (v.signatures.length < 1 || v.signatures.length > MAX_SIGNATURES) return null;
  const signatures: Signature[] = [];
  for (const s of v.signatures) {
    if (!isObject(s) || !exactKeys(s, ['kid', 'role', 'sig'])) return null;
    if (typeof s.kid !== 'string' || !KID.test(s.kid)) return null;
    if (s.role !== 'platform' && s.role !== 'controller' && s.role !== 'requester') return null;
    if (typeof s.sig !== 'string' || !SIG.test(s.sig)) return null;
    signatures.push({ kid: s.kid, role: s.role, sig: s.sig });
  }
  return { envelope: v.envelope, signatures };
}

export function scopeKey(scope: Scope): string {
  if (scope.type === 'tenant') return 'tenant';
  if (scope.type === 'travel') return `travel:${scope.id}:${scope.country}`;
  return `${scope.type}:${scope.id}`;
}

export function envelopeJson(e: Envelope): Json {
  return e as unknown as Json;
}
