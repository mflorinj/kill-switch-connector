/**
 * Country blocks (PROTOCOL.md §1.1): every country scope at level 2 in force becomes one entry in the
 * named location "Kill-Switch blocked countries", and the policy of the same name blocks sign-in
 * from those countries for everyone except the break-glass accounts.
 *
 * Safety rules, as for the other levels:
 * - A country the organisation works from (KS_ALLOWED_COUNTRIES) is never blocked, whatever the state
 *   says; without that setting no country is blocked at all.
 * - The policy is only switched on when it excludes every break-glass account.
 * - The connector only switches the policy off again when it switched it on itself (recorded before
 *   it does). Losing its memory never opens anything.
 * - The list of countries is only ever set while at least one country is blocked; when the last block
 *   ends, the policy is switched off and the list is left as it was.
 */
import { levelInForce } from '../protocol/index.ts';
import type { ConnectorState } from './state.ts';

const COUNTRY_KEY = /^country:([A-Z]{2})$/;

/** The countries to block now: in force, and not one the organisation works from. Sorted. */
export function countriesInForce(state: ConnectorState, nowMs: number, allowed: ReadonlySet<string>): string[] {
  if (!allowed.size) return [];
  const out = new Set<string>();
  for (const [key, s] of Object.entries(state.levels)) {
    const m = COUNTRY_KEY.exec(key);
    if (m && levelInForce(s, nowMs) >= 1 && !allowed.has(m[1] as string)) out.add(m[1] as string);
  }
  return [...out].sort();
}

/** Country scopes in force that are not blocked, because the organisation works from them or has no list. */
export function countriesRefused(state: ConnectorState, nowMs: number, allowed: ReadonlySet<string>): string[] {
  const out: string[] = [];
  for (const [key, s] of Object.entries(state.levels)) {
    const m = COUNTRY_KEY.exec(key);
    if (m && levelInForce(s, nowMs) >= 1 && (!allowed.size || allowed.has(m[1] as string))) out.push(m[1] as string);
  }
  return out.sort();
}
