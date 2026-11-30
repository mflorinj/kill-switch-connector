/**
 * What to change in Microsoft 365 for a given state. Pure: no I/O, so it can be tested exhaustively.
 *
 * This version enforces level 1:
 * - For a user: membership of the organisation's Kill-Switch level-1 group, which a Conditional
 *   Access policy targets (new sign-in with MFA, short sessions), and the user's sessions revoked
 *   when the level is first enforced or raised.
 * - For the whole organisation: the organisation's level-1 Conditional Access policies switched on.
 *   A policy is only switched on if it excludes every break-glass account.
 *
 * Levels 2 and 3 get the level-1 measures for now (reported as partial). Group scopes are kept in
 * the state and reported as not yet enforced. Break-glass accounts are never put in a Kill-Switch
 * group.
 *
 * Everywhere: the connector only undoes its own work, recorded in the state before it acts.
 */
import { levelInForce, type Level } from '../protocol/index.ts';
import { isGuid, type PolicyInfo } from './graph.ts';
import type { AppliedPolicy, ConnectorState } from './state.ts';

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
  /** Break-glass accounts named in a user scope. Never enforced. */
  protected: string[];
}

export function desiredUserLevels(
  state: ConnectorState,
  nowMs: number,
  breakGlass: ReadonlySet<string> = new Set(),
): Pick<UserPlan, 'desired' | 'partial' | 'unsupported' | 'badIds' | 'protected'> {
  const desired = new Map<string, Level>();
  const unsupported: string[] = [];
  const badIds: string[] = [];
  const prot: string[] = [];
  for (const [key, s] of Object.entries(state.levels)) {
    const level = levelInForce(s, nowMs);
    if (level === 0 || key === 'tenant') continue;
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
    if (breakGlass.has(u)) {
      prot.push(u);
      continue;
    }
    desired.set(u, Math.max(desired.get(u) ?? 0, level) as Level);
  }
  const partial = [...desired].filter(([, l]) => l > HIGHEST_ENFORCED_LEVEL).map(([u]) => u);
  return { desired, partial: partial.sort(), unsupported: unsupported.sort(), badIds: badIds.sort(), protected: prot.sort() };
}

export function planUsers(state: ConnectorState, members: Set<string>, nowMs: number, breakGlass: ReadonlySet<string> = new Set()): UserPlan {
  const base = desiredUserLevels(state, nowMs, breakGlass);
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

export interface TenantPlan {
  /** Organisation-wide level in force. */
  level: Level;
  /** Switch on, remembering the state before. */
  enable: { id: string; previous: AppliedPolicy['previous'] }[];
  /** Switch back to the state they had before the connector switched them on. */
  restore: { id: string; to: AppliedPolicy['previous'] }[];
  /** Records to drop: someone else changed the policy since. */
  forget: string[];
  /** Already on, and not by the connector. Left on when the level ends. */
  unmanaged: string[];
  /** Not switched on: a break-glass account is not excluded. */
  blocked: { id: string; missing: string[] }[];
  /** The level is above what this version enforces (level 1 measures applied). */
  partial: boolean;
  /** A level is in force but there is nothing to enforce it with. */
  notConfigured: boolean;
}

export function planTenant(
  state: ConnectorState,
  policies: readonly PolicyInfo[],
  breakGlass: ReadonlySet<string>,
  nowMs: number,
): TenantPlan {
  const level = levelInForce(state.levels.tenant, nowMs);
  const plan: TenantPlan = {
    level,
    enable: [],
    restore: [],
    forget: [],
    unmanaged: [],
    blocked: [],
    partial: level > HIGHEST_ENFORCED_LEVEL,
    notConfigured: level > 0 && (policies.length === 0 || breakGlass.size === 0),
  };
  for (const p of policies) {
    const ours = state.policies[p.id];
    if (level >= 1) {
      if (p.state === 'enabled') {
        if (!ours) plan.unmanaged.push(p.id);
        continue;
      }
      // Never switch on a policy that could lock out the break-glass accounts.
      const missing = [...breakGlass].filter((b) => !p.excludeUsers.includes(b)).sort();
      if (breakGlass.size === 0 || missing.length) {
        plan.blocked.push({ id: p.id, missing });
        continue;
      }
      plan.enable.push({ id: p.id, previous: ours?.previous ?? p.state });
    } else if (ours) {
      if (p.state === 'enabled') plan.restore.push({ id: p.id, to: ours.previous });
      else plan.forget.push(p.id); // someone switched it off already
    }
  }
  // Records for policies no longer configured are kept: never drop memory of what is switched on.
  return plan;
}
