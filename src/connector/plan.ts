/**
 * What to change in Microsoft 365 for a given state. Pure: no I/O, so it can be tested exhaustively.
 *
 * This version enforces level 1 for single users:
 * - the user is a member of the organisation's Kill-Switch level-1 group, which a Conditional
 *   Access policy targets (new sign-in with MFA, short sessions);
 * - the user's sessions are revoked when the level is first enforced or raised.
 *
 * A user at level 2 or 3 gets the level-1 measures for now (reported as partial). Group and tenant
 * scopes are kept in the state and reported as not yet enforced.
 */
import { levelInForce, type Level } from '../protocol/index.ts';
import { isGuid } from './graph.ts';
import type { ConnectorState } from './state.ts';

export const HIGHEST_ENFORCED_LEVEL: Level = 1;

/** The level this version actually enforces for a desired level. */
export function enforceableLevel(level: Level): Level {
  return Math.min(level, HIGHEST_ENFORCED_LEVEL) as Level;
}

export interface UserPlan {
  /** Effective level per user (Entra object id, lower case). */
  desired: Map<string, Level>;
  /** Add to the level-1 group. */
  add: string[];
  /** Revoke sessions (first enforcement, or a higher level than enforced so far). */
  revoke: string[];
  /** Remove from the group: the connector added them and their level is now 0. */
  remove: string[];
  /** `applied` records to drop: level 0 and no longer in the group. */
  forget: string[];
  /** In the group, but not put there by the connector. Never touched. */
  unmanaged: string[];
  /** Users at a level above what this version enforces (they get level 1). */
  partial: string[];
  /** Scopes in force that this version does not enforce yet (scope keys). */
  unsupported: string[];
  /** User scopes whose id is not an Entra object id. */
  badIds: string[];
}

export function desiredUserLevels(state: ConnectorState, nowMs: number): Omit<UserPlan, 'add' | 'revoke' | 'remove' | 'forget' | 'unmanaged'> {
  const desired = new Map<string, Level>();
  const unsupported: string[] = [];
  const badIds: string[] = [];
  for (const [key, s] of Object.entries(state.levels)) {
    const level = levelInForce(s, nowMs);
    if (level === 0) continue;
    if (!key.startsWith('user:')) {
      unsupported.push(key);
      continue;
    }
    const id = key.slice('user:'.length);
    if (!isGuid(id)) {
      badIds.push(key);
      continue;
    }
    const u = id.toLowerCase();
    desired.set(u, Math.max(desired.get(u) ?? 0, level) as Level);
  }
  const partial = [...desired].filter(([, l]) => l > HIGHEST_ENFORCED_LEVEL).map(([u]) => u);
  return { desired, partial: partial.sort(), unsupported: unsupported.sort(), badIds: badIds.sort() };
}

export function planUsers(state: ConnectorState, members: Set<string>, nowMs: number): UserPlan {
  const base = desiredUserLevels(state, nowMs);
  const add: string[] = [];
  const revoke: string[] = [];
  const remove: string[] = [];
  const forget: string[] = [];
  const unmanaged: string[] = [];
  for (const [u, level] of base.desired) {
    if (!members.has(u)) add.push(u);
    const enforced = state.applied[u]?.level ?? 0;
    if (enforced < enforceableLevel(level)) revoke.push(u);
  }
  for (const m of members) {
    if (base.desired.has(m)) continue;
    // Only undo the connector's own work. A member the connector did not add stays; so does
    // everyone if the state was lost (no `applied` records): losing memory never opens anything.
    if (state.applied[m]) remove.push(m);
    else unmanaged.push(m);
  }
  for (const u of Object.keys(state.applied)) {
    if (!base.desired.has(u) && !members.has(u)) forget.push(u);
  }
  return {
    ...base,
    add: add.sort(),
    revoke: revoke.sort(),
    remove: remove.sort(),
    forget: forget.sort(),
    unmanaged: unmanaged.sort(),
  };
}
