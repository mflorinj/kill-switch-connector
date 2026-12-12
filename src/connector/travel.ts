/**
 * Sign-in only from the organisation's own countries, with travel exceptions (PROTOCOL.md §1.2).
 *
 * In Microsoft 365:
 * - "Kill-Switch allowed countries" (named location) holds KS_ALLOWED_COUNTRIES, and the policy
 *   "Kill-Switch allowed countries only" blocks sign-in from everywhere else, for everyone except the
 *   break-glass accounts and the group "Kill-Switch travellers". KS_ALLOWED_ONLY sets the policy to
 *   report-only or on; off leaves it alone (and restores what the connector changed).
 * - People travelling to the same set of countries share a travel group, location and policy:
 *   "Kill-Switch travel ES" blocks sign-in for that group from everywhere outside the allowed
 *   countries and ES. One country more, never the whole world, and MFA as always.
 *
 * Safety rules:
 * - A person is only excluded from the base policy (put in "Kill-Switch travellers") once they are
 *   already a member of their travel group, seen at the start of a cycle, and its policy is in the
 *   same state as the base policy. Going home is the other way round: out of "Kill-Switch travellers"
 *   first, and out of the travel group only in a later cycle. Microsoft applies group changes with a
 *   delay; this order means a person is never outside both policies, whatever arrives first.
 * - Break-glass accounts are never put in a group, and every policy must exclude all of them.
 * - The base policy is only switched on when it excludes the break-glass accounts and the travellers
 *   group. The connector never loosens a policy someone else made stricter, and only restores a state
 *   it changed itself (recorded before it does).
 * - A country block (§1.1) still applies to a traveller: it is a separate policy.
 */
import { levelInForce, started } from '../protocol/index.ts';
import { isGuid, type M365, type PolicyInfo } from './graph.ts';
import type { ConnectorState, PolicyState, TravelRecord } from './state.ts';
import {
  ALLOWED_LOCATION_NAME,
  ALLOWED_POLICY_NAME,
  TRAVELLERS_GROUP_DESCRIPTION,
  TRAVELLERS_GROUP_NAME,
  namedCountriesTemplate,
  outsideLocationPolicyTemplate,
  travelGroupDescription,
  travelName,
} from './templates.ts';

export type AllowedOnly = 'off' | 'report-only' | 'on';

const TRAVEL_KEY = /^travel:(.+):([A-Z]{2})$/;

export interface Travellers {
  /** Entra object id (lower case) → the countries the person may sign in from besides the allowed ones. */
  byUser: Map<string, string[]>;
  /** Travel scopes whose id is not an object id. */
  badIds: string[];
  /** Break-glass accounts: never put in a group. */
  protected: string[];
}

/** The travel exceptions in force, per person. Countries the organisation works from are left out. */
export function travellersInForce(state: ConnectorState, nowMs: number, allowed: ReadonlySet<string>, breakGlass: ReadonlySet<string>): Travellers {
  const byUser = new Map<string, Set<string>>();
  const badIds: string[] = [];
  const prot = new Set<string>();
  for (const [key, s] of Object.entries(state.levels)) {
    const m = TRAVEL_KEY.exec(key);
    // A planned trip (§1.2.1) is held but opens nothing before it starts.
    if (!m || levelInForce(s, nowMs) === 0 || !started(s, nowMs)) continue;
    const [, id, country] = m as unknown as [string, string, string];
    if (!isGuid(id)) {
      badIds.push(key);
      continue;
    }
    const u = id.toLowerCase();
    if (breakGlass.has(u)) {
      prot.add(u);
      continue;
    }
    if (allowed.has(country)) continue;
    byUser.set(u, (byUser.get(u) ?? new Set()).add(country));
  }
  return {
    byUser: new Map([...byUser].map(([u, c]) => [u, [...c].sort()])),
    badIds: badIds.sort(),
    protected: [...prot].sort(),
  };
}

/** The travel set a person belongs to: "ES" or "ES-FR". */
export function setKey(countries: readonly string[]): string {
  return [...countries].sort().join('-');
}

export function desiredState(mode: AllowedOnly): PolicyState {
  return mode === 'on' ? 'enabled' : 'enabledForReportingButNotEnforced';
}

const STRENGTH: Record<PolicyState, number> = { disabled: 0, enabledForReportingButNotEnforced: 1, enabled: 2 };

export interface TravelContext {
  m365: M365;
  mode: AllowedOnly;
  allowed: ReadonlySet<string>;
  breakGlass: ReadonlySet<string>;
  travellers: Travellers;
  create: boolean;
  /** Saves the record before a policy is switched (so the connector knows what it changed). */
  persist: (rec: TravelRecord) => Promise<void>;
  iso: () => string;
  errors: string[];
  /** What changed, for the report. */
  done: string[];
}

/** Enforces the base policy and the travel exceptions. Returns the record to keep. */
export async function enforceTravel(ctx: TravelContext, prev: TravelRecord | undefined): Promise<TravelRecord | undefined> {
  const { m365, breakGlass, travellers } = ctx;
  const rec: TravelRecord = structuredClone(prev ?? {});
  const want = desiredState(ctx.mode);
  try {
    if (ctx.mode === 'off') {
      // Restore only what the connector itself changed.
      if (rec.on && rec.policy) {
        const p = await m365.getPolicy(rec.policy);
        if (p.state !== rec.on.previous) {
          await m365.setPolicyState(rec.policy, rec.on.previous);
          ctx.done.push(`allowed-only ${rec.on.previous}`);
        }
        delete rec.on;
      }
      return Object.keys(rec).length ? rec : prev;
    }
    if (!ctx.allowed.size) {
      ctx.errors.push('allowed countries only: KS_ALLOWED_COUNTRIES is not set, nothing switched on');
      return prev;
    }
    if (!breakGlass.size) {
      ctx.errors.push('allowed countries only: no break-glass accounts configured (KS_BREAK_GLASS_USER_IDS), nothing switched on');
      return prev;
    }
    const allowed = [...ctx.allowed].sort();

    // The base: location, travellers group, policy.
    const loc = await ensureLocation(ctx, ALLOWED_LOCATION_NAME, allowed, rec.location);
    rec.location = loc;
    const grp = await ensureGroup(ctx, TRAVELLERS_GROUP_NAME, TRAVELLERS_GROUP_DESCRIPTION, rec.group);
    rec.group = grp.id;
    const pol = await ensurePolicy(ctx, ALLOWED_POLICY_NAME, outsideLocationPolicyTemplate(ALLOWED_POLICY_NAME, loc, { excludeGroup: grp.id, breakGlass: [...breakGlass] }), rec.policy);
    rec.policy = pol.id;
    const base = pol.info;
    const missing = [...breakGlass].filter((b) => !base.excludeUsers.includes(b));
    if (missing.length || !(base.excludeGroups ?? []).includes(grp.id)) {
      ctx.errors.push(
        `allowed countries only ${pol.id}: ${missing.length ? `break-glass not excluded (${missing.join(',')})` : 'the travellers group is not excluded'}, not switched on`,
      );
      return rec;
    }

    // One travel set per combination of countries in force.
    const wantSet = new Map<string, string>(); // user → set key
    const sets = new Map<string, string[]>(); // set key → countries
    for (const [u, countries] of travellers.byUser) {
      const k = setKey(countries);
      wantSet.set(u, k);
      sets.set(k, countries);
    }
    rec.sets = { ...(rec.sets ?? {}) };
    const setPolicyOk = new Map<string, boolean>();
    for (const [k, countries] of sets) {
      const r = { ...(rec.sets[k] ?? {}) };
      const name = travelName(countries);
      r.location = await ensureLocation(ctx, name, [...allowed, ...countries], r.location);
      const g = await ensureGroup(ctx, name, travelGroupDescription(countries), r.group);
      r.group = g.id;
      const p = await ensurePolicy(ctx, name, outsideLocationPolicyTemplate(name, r.location, { includeGroup: g.id, breakGlass: [...breakGlass] }), r.policy);
      r.policy = p.id;
      rec.sets[k] = r;
      const lacks = [...breakGlass].filter((b) => !p.info.excludeUsers.includes(b));
      if (lacks.length) {
        ctx.errors.push(`travel policy ${p.id}: break-glass not excluded (${lacks.join(',')}), not switched on`);
        setPolicyOk.set(k, false);
        continue;
      }
      if (STRENGTH[p.info.state] < STRENGTH[want]) {
        await m365.setPolicyState(p.id, want);
        ctx.done.push(`travel ${k} ${want}`);
      }
      // A travel policy that is already as strict as the base (or stricter) covers the person.
      setPolicyOk.set(k, true);
    }

    // Memberships, in the safe order (see the top of this file).
    const t0 = grp.fresh ? new Set<string>() : await m365.listGroupUserIds(grp.id);
    const m0 = new Map<string, Set<string>>();
    for (const [k, r] of Object.entries(rec.sets)) {
      if (!r.group) continue;
      m0.set(k, await m365.listGroupUserIds(r.group));
    }
    // 1. Home again: back under the base policy first.
    for (const u of t0) {
      if (wantSet.has(u) || breakGlass.has(u)) continue;
      await m365.removeGroupMember(grp.id, u);
      ctx.done.push(`home ${u}`);
    }
    // 2. Into the travel group.
    for (const [u, k] of wantSet) {
      const r = rec.sets[k];
      if (!r?.group || m0.get(k)?.has(u) || setPolicyOk.get(k) === false) continue;
      await m365.addGroupMember(r.group, u);
      ctx.done.push(`travel ${k} ${u}`);
    }
    // 3. Out of the base policy, once already seen in the travel group.
    for (const [u, k] of wantSet) {
      if (t0.has(u) || !m0.get(k)?.has(u) || setPolicyOk.get(k) === false) continue;
      await m365.addGroupMember(grp.id, u);
      ctx.done.push(`traveller ${u}`);
    }
    // 4. Out of old travel groups: when no longer excluded from the base (seen at the start of this
    //    cycle), or when already seen in the new travel group.
    for (const [k, members] of m0) {
      const r = rec.sets[k];
      if (!r?.group) continue;
      for (const u of members) {
        const now = wantSet.get(u);
        if (now === k) continue;
        const covered = !t0.has(u) || (now !== undefined && Boolean(m0.get(now)?.has(u)));
        if (!covered) continue;
        await m365.removeGroupMember(r.group, u);
        ctx.done.push(`left ${k} ${u}`);
      }
    }

    // The base policy last: on (or report-only) once it is safe.
    if (STRENGTH[base.state] < STRENGTH[want]) {
      if (!rec.on && base.state !== 'enabled') rec.on = { previous: base.state as Exclude<PolicyState, 'enabled'>, at: ctx.iso() };
      await ctx.persist(rec);
      await m365.setPolicyState(pol.id, want);
      ctx.done.push(`allowed-only ${want}`);
    }
    return rec;
  } catch (e) {
    ctx.errors.push(`allowed countries only: ${e instanceof Error ? e.message : String(e)}`);
    return Object.keys(rec).length ? rec : prev;
  }
}

async function ensureLocation(ctx: TravelContext, name: string, countries: readonly string[], id: string | undefined): Promise<string> {
  const want = [...new Set(countries)].sort();
  if (!id) {
    const found = await ctx.m365.findNamedLocations(name);
    if (found.length > 1) throw new Error(`more than one named location "${name}"`);
    if (found[0]) id = found[0].id;
    else if (ctx.create) {
      const created = await ctx.m365.createNamedLocation(namedCountriesTemplate(name, want));
      ctx.done.push(`location ${name}`);
      return created;
    } else throw new Error(`no named location "${name}" (KS_SETUP=off)`);
  }
  const cur = await ctx.m365.getLocationCountries(id);
  if (cur.join(',') !== want.join(',')) {
    await ctx.m365.setLocationCountries(id, want);
    ctx.done.push(`location ${name} ${want.join(',')}`);
  }
  return id;
}

async function ensureGroup(ctx: TravelContext, name: string, description: string, id: string | undefined): Promise<{ id: string; fresh: boolean }> {
  if (id) return { id, fresh: false };
  const found = await ctx.m365.findGroups(name);
  if (found.length > 1) throw new Error(`more than one group "${name}"`);
  if (found[0]) return { id: found[0].id, fresh: false };
  if (!ctx.create) throw new Error(`no group "${name}" (KS_SETUP=off)`);
  const created = await ctx.m365.createGroup(name, description);
  ctx.done.push(`group ${name}`);
  return { id: created, fresh: true };
}

async function ensurePolicy(
  ctx: TravelContext,
  name: string,
  template: Record<string, unknown>,
  id: string | undefined,
): Promise<{ id: string; info: PolicyInfo }> {
  if (!id) {
    const found = await ctx.m365.findPolicies(name);
    if (found.length > 1) throw new Error(`more than one policy "${name}"`);
    if (found[0]) id = found[0].id;
    else if (ctx.create) {
      const created = await ctx.m365.createPolicy(template);
      ctx.done.push(`policy ${name}`);
      // Just created from the template: off, and excluding what the template excludes.
      const users = (template.conditions as { users: { excludeUsers: string[]; excludeGroups?: string[] } }).users;
      return { id: created, info: { id: created, displayName: name, state: 'disabled', excludeUsers: [...users.excludeUsers], excludeGroups: [...(users.excludeGroups ?? [])] } };
    } else throw new Error(`no policy "${name}" (KS_SETUP=off)`);
  }
  return { id, info: await ctx.m365.getPolicy(id) };
}
