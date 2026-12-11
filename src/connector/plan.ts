/**
 * What to change in Microsoft 365 for a given state. Pure: no I/O, so it can be tested exhaustively.
 *
 * For a user (Entra object id):
 * - Level 1: member of the Kill-Switch Level 1 group (a Conditional Access policy requires a new
 *   sign-in with MFA every time), and the user's sessions revoked.
 * - Level 2 and 3: also member of the Kill-Switch Level 2 group (a policy blocks sign-in), sessions
 *   revoked again, and, if switched on, the user's devices isolated in Microsoft Defender. Lockdown
 *   is organisation-wide; a user at level 3 gets the level-2 measures.
 * - Without a level-2 group, levels 2 and 3 get the level-1 measures (reported as partial).
 *
 * For the whole organisation, the organisation-wide policies of every level up to the level in force
 * are switched on (level 2 also switches off users' consent to apps, in cycle.ts). A policy is only
 * switched on if it excludes every break-glass account.
 *
 * Group scopes are kept in the state and reported as not yet enforced. Break-glass accounts are
 * never put in a Kill-Switch group.
 *
 * Everywhere: the connector only undoes its own work, recorded in the state before it acts.
 */
import { levelInForce, type Level } from '../protocol/index.ts';
import { isGuid, type PolicyInfo } from './graph.ts';
import type { AppliedPolicy, ConnectorState } from './state.ts';

/** The highest level the connector enforces for a user, with or without a level-2 group. */
export function enforceableLevel(level: Level, hasLevel2 = false): Level {
  return Math.min(level, hasLevel2 ? 3 : 1) as Level;
}

export interface UserPlan {
  /** Effective level per user (Entra object id, lower case). */
  desired: Map<string, Level>;
  /** Add to the level-1 group. */
  add: string[];
  /** Add to the level-2 group. */
  add2: string[];
  /** Revoke sessions (first enforcement, or a higher level than enforced so far). */
  revoke: string[];
  /** Users newly at level 2 or higher: their devices are isolated when Defender is switched on. */
  isolate: string[];
  /** Remove from the level-1 group: the connector added them and their level is now 0. */
  remove: string[];
  /** Remove from the level-2 group: the connector added them and their level is now below 2. */
  remove2: string[];
  /** `applied` records to drop: level 0 and in neither group. */
  forget: string[];
  /** In a group, but not put there by the connector. Never touched. */
  unmanaged: string[];
  /** Users at a level above what this tenant's setup enforces (they get level 1). */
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
  hasLevel2 = false,
): Pick<UserPlan, 'desired' | 'partial' | 'unsupported' | 'badIds' | 'protected'> {
  const desired = new Map<string, Level>();
  const unsupported: string[] = [];
  const badIds: string[] = [];
  const prot: string[] = [];
  for (const [key, s] of Object.entries(state.levels)) {
    const level = levelInForce(s, nowMs);
    // Country scopes are not users: they become the country block (countries.ts). Travel exceptions
    // open, they never close anyone: reported separately (cycle.ts).
    if (level === 0 || key === 'tenant' || key.startsWith('country:') || key.startsWith('travel:')) continue;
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
  const partial = hasLevel2 ? [] : [...desired].filter(([, l]) => l > 1).map(([u]) => u);
  return { desired, partial: partial.sort(), unsupported: unsupported.sort(), badIds: badIds.sort(), protected: prot.sort() };
}

/**
 * @param members   the level-1 group's members
 * @param members2  the level-2 group's members, or null when there is no level-2 group
 */
export function planUsers(
  state: ConnectorState,
  members: Set<string>,
  nowMs: number,
  breakGlass: ReadonlySet<string> = new Set(),
  members2: Set<string> | null = null,
): UserPlan {
  const hasLevel2 = members2 !== null;
  const base = desiredUserLevels(state, nowMs, breakGlass, hasLevel2);
  const add: string[] = [];
  const add2: string[] = [];
  const revoke: string[] = [];
  const isolate: string[] = [];
  const remove: string[] = [];
  const remove2: string[] = [];
  const forget: string[] = [];
  const unmanaged = new Set<string>();
  for (const [u, level] of base.desired) {
    if (!members.has(u)) add.push(u);
    if (hasLevel2 && level >= 2 && !members2.has(u)) add2.push(u);
    const enforced = state.applied[u]?.level ?? 0;
    const target = enforceableLevel(level, hasLevel2);
    if (enforced < target) revoke.push(u);
    if (hasLevel2 && target >= 2 && enforced < 2) isolate.push(u);
  }
  for (const m of members) {
    if (base.desired.has(m)) continue;
    // Only undo the connector's own work. A member the connector did not add stays; so does
    // everyone if the state was lost (no `applied` records): losing memory never opens anything.
    if (state.applied[m]) remove.push(m);
    else unmanaged.add(m);
  }
  for (const m of members2 ?? []) {
    if ((base.desired.get(m) ?? 0) >= 2) continue;
    if (state.applied[m]?.l2) remove2.push(m);
    else unmanaged.add(m);
  }
  for (const [u, a] of Object.entries(state.applied)) {
    if (base.desired.has(u) || members.has(u)) continue;
    if (a.l2 && members2?.has(u)) continue;
    forget.push(u);
  }
  return {
    ...base,
    add: add.sort(),
    add2: add2.sort(),
    revoke: revoke.sort(),
    isolate: isolate.sort(),
    remove: remove.sort(),
    remove2: remove2.sort(),
    forget: forget.sort(),
    unmanaged: [...unmanaged].sort(),
  };
}

/** An organisation-wide policy and the level it belongs to. */
export type LevelledPolicy = PolicyInfo & { level: 1 | 2 | 3 };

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
  /** The level is above what this tenant's setup enforces. */
  partial: boolean;
  /** A level is in force but there is nothing to enforce it with. */
  notConfigured: boolean;
}

/**
 * @param consentAtLevel2  users' consent to apps is switched off at level 2 (counts as a level-2 measure)
 */
export function planTenant(
  state: ConnectorState,
  policies: readonly (PolicyInfo | LevelledPolicy)[],
  breakGlass: ReadonlySet<string>,
  nowMs: number,
  consentAtLevel2 = false,
): TenantPlan {
  const level = levelInForce(state.levels.tenant, nowMs);
  const lv = (p: PolicyInfo | LevelledPolicy): number => ('level' in p ? p.level : 1);
  const has = (l: number) => policies.some((p) => lv(p) === l);
  const plan: TenantPlan = {
    level,
    enable: [],
    restore: [],
    forget: [],
    unmanaged: [],
    blocked: [],
    partial: (level === 3 && !has(3)) || (level === 2 && !has(2) && !consentAtLevel2),
    notConfigured: level > 0 && (!policies.some((p) => lv(p) <= level) || breakGlass.size === 0),
  };
  for (const p of policies) {
    const ours = state.policies[p.id];
    if (level >= lv(p)) {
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
