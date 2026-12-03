/**
 * Setup: finds the Kill-Switch groups and policies in the tenant by their names, and creates what is
 * missing from templates.ts, so a new organisation does not have to build them by hand. Runs at the
 * start of a cycle while something is missing (KS_SETUP=create, the default); with KS_SETUP=off it
 * only finds.
 *
 * - Ids in the settings win over names (an organisation that built its own keeps them).
 * - Two objects with the same Kill-Switch name: neither is used, and it is reported.
 * - Nothing is created without at least one break-glass account; every policy excludes them all.
 * - A group policy is created on only for a group setup created itself (empty); with a group that
 *   already existed it is created in report-only, and the organisation switches it on.
 * - Microsoft takes a moment to show a new group to Conditional Access: a group's policy is created
 *   in the cycle after the group.
 */
import { GraphError, type M365 } from './graph.ts';
import type { Layout } from './state.ts';
import { GROUP_DESCRIPTIONS, GROUP_NAMES, POLICY_NAMES, policyTemplate, type PolicyKey } from './templates.ts';

export interface LayoutOverrides {
  level1Group?: string;
  level2Group?: string;
  tenantPolicies?: { 1?: string[]; 2?: string[]; 3?: string[] };
}

export interface SetupResult {
  layout: Layout;
  created: string[];
  problems: string[];
}

export const SECURITY_DEFAULTS_HINT =
  'Kill-Switch needs Conditional Access: replace security defaults with your own policies (at least MFA for everyone and legacy sign-in blocked), then switch the Kill-Switch group policies On.';

export const emptyLayout = (): Layout => ({ userPolicies: [], tenantPolicies: { 1: [], 2: [], 3: [] } });

/** The layout to enforce with: settings first, then what setup stored. */
export function mergeLayout(stored: Layout | undefined, o: LayoutOverrides): Layout {
  const s = stored ?? emptyLayout();
  const pick = (l: 1 | 2 | 3) => (o.tenantPolicies?.[l]?.length ? [...o.tenantPolicies[l]] : [...s.tenantPolicies[l]]);
  return {
    level1Group: o.level1Group ?? s.level1Group,
    level2Group: o.level2Group ?? s.level2Group,
    userPolicies: [...s.userPolicies],
    tenantPolicies: { 1: pick(1), 2: pick(2), 3: pick(3) },
    ...(s.created ? { created: { ...s.created } } : {}),
  };
}

/** A group or policy setup created less than this long ago may not be visible everywhere yet. */
export const NEW_OBJECT_GRACE_MS = 10 * 60_000;

export function recentlyCreated(l: Layout, id: string, nowMs: number): boolean {
  const at = l.created?.[id];
  return Boolean(at && nowMs - Date.parse(at) < NEW_OBJECT_GRACE_MS);
}

/** Whether setup has anything left to find or create. */
export function layoutComplete(l: Layout): boolean {
  return Boolean(l.level1Group && l.level2Group && l.userPolicies.length >= 2 && l.tenantPolicies[1].length && l.tenantPolicies[2].length && l.tenantPolicies[3].length);
}

export async function ensureLayout(
  m365: M365,
  current: Layout,
  { create, breakGlass, lockdownExclude = [], now = Date.now }: { create: boolean; breakGlass: string[]; lockdownExclude?: string[]; now?: () => number },
): Promise<SetupResult> {
  const layout: Layout = {
    ...current,
    userPolicies: [...current.userPolicies],
    tenantPolicies: { 1: [...current.tenantPolicies[1]], 2: [...current.tenantPolicies[2]], 3: [...current.tenantPolicies[3]] },
    created: { ...(current.created ?? {}) },
  };
  const at = () => new Date(now()).toISOString();
  const created: string[] = [];
  const problems: string[] = [];
  const newGroup: { 1: boolean; 2: boolean } = { 1: false, 2: false };

  for (const level of [1, 2] as const) {
    const field = level === 1 ? 'level1Group' : 'level2Group';
    if (layout[field]) continue;
    const found = await m365.findGroups(GROUP_NAMES[level]);
    if (found.length > 1) {
      problems.push(`setup: ${found.length} groups named "${GROUP_NAMES[level]}"; keep one, or set its id in the settings`);
    } else if (found.length === 1) {
      layout[field] = found[0].id;
    } else if (create) {
      const id = await m365.createGroup(GROUP_NAMES[level], GROUP_DESCRIPTIONS[level]);
      layout[field] = id;
      (layout.created as Record<string, string>)[id] = at();
      newGroup[level] = true;
      created.push(`group ${GROUP_NAMES[level]} ${layout[field]}`);
    } else {
      problems.push(`setup: no group "${GROUP_NAMES[level]}"`);
    }
  }

  const wanted: { key: PolicyKey; has: () => boolean; put: (id: string) => void; group?: 1 | 2 }[] = [
    { key: 'user1', group: 1, has: () => false, put: (id) => layout.userPolicies.push(id) },
    { key: 'user2', group: 2, has: () => false, put: (id) => layout.userPolicies.push(id) },
    { key: 'tenant1', has: () => layout.tenantPolicies[1].length > 0, put: (id) => layout.tenantPolicies[1].push(id) },
    { key: 'tenant2', has: () => layout.tenantPolicies[2].length > 0, put: (id) => layout.tenantPolicies[2].push(id) },
    { key: 'tenant3', has: () => layout.tenantPolicies[3].length > 0, put: (id) => layout.tenantPolicies[3].push(id) },
  ];
  for (const w of wanted) {
    if (w.has()) continue;
    const found = await m365.findPolicies(POLICY_NAMES[w.key]);
    if (found.length > 1) {
      problems.push(`setup: ${found.length} policies named "${POLICY_NAMES[w.key]}"; keep one, or set its id in the settings`);
      continue;
    }
    if (found.length === 1) {
      if (!layout.userPolicies.includes(found[0].id)) w.put(found[0].id);
      continue;
    }
    if (!create) {
      problems.push(`setup: no policy "${POLICY_NAMES[w.key]}"`);
      continue;
    }
    if (!breakGlass.length) {
      problems.push('setup: no break-glass account configured (KS_BREAK_GLASS_USER_IDS); no policy created');
      continue;
    }
    const groupId = w.group ? layout[w.group === 1 ? 'level1Group' : 'level2Group'] : undefined;
    if (w.group && !groupId) continue; // reported above
    if (w.group && newGroup[w.group]) continue; // next cycle, once Conditional Access can see the group
    const ours = Boolean(groupId && layout.created?.[groupId]);
    let state: 'enabled' | 'disabled' | 'enabledForReportingButNotEnforced' = w.group ? (ours ? 'enabled' : 'enabledForReportingButNotEnforced') : 'disabled';
    const body = () => policyTemplate(w.key, { groups: { 1: layout.level1Group, 2: layout.level2Group }, breakGlass, lockdownExclude, state });
    let id: string;
    try {
      id = await m365.createPolicy(body());
    } catch (e) {
      // Microsoft refuses a policy that is On while the tenant uses security defaults. Create it in
      // report-only instead, and say why: the organisation must replace security defaults with
      // Conditional Access before Kill-Switch can enforce anything.
      if (!(state === 'enabled' && e instanceof GraphError && e.status === 400)) throw e;
      state = 'enabledForReportingButNotEnforced';
      id = await m365.createPolicy(body());
      problems.push(`note: "${POLICY_NAMES[w.key]}" could not be created On (security defaults still on?); created in report-only. ${SECURITY_DEFAULTS_HINT}`);
    }
    w.put(id);
    (layout.created as Record<string, string>)[id] = at();
    created.push(`policy ${POLICY_NAMES[w.key]} ${id} (${state})`);
  }
  if (!Object.keys(layout.created ?? {}).length) delete layout.created;
  return { layout, created, problems };
}
