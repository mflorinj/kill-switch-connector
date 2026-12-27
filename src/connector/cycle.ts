/**
 * One connector cycle:
 *
 * 1. Load the state. Unreadable: stop, change nothing.
 * 2. Fetch commands and decide each with the protocol (src/protocol). Every decision is audited.
 * 3. Save the new protocol state BEFORE enforcing it, so a crash can never leave Microsoft 365
 *    tighter than the state remembers (and later open it by mistake), only the other way round,
 *    which the next cycle repairs.
 * 4. Enforce the state in force (including levels that expired) and save what was enforced.
 * 5. Tell the control plane what became of the commands in Microsoft 365 (outcome.ts): `applied` only
 *    once it has gone through, `failed:<code>` when it has not.
 *
 * In report-only mode (the default, and the first week after setup) step 4 only reads Microsoft 365
 * and reports what it would have changed.
 */
import { createHash } from 'node:crypto';
import { decide, levelsInForce, parseEnvelope, parseSignedCommand, scopeKey, type EnforcerConfig, type ResultReport, type UserPolicyReport } from '../protocol/index.ts';
import { levelInForce } from '../protocol/index.ts';
import type { Defender } from './defender.ts';
import { GraphError, type M365, type PolicyInfo } from './graph.ts';
import { countriesInForce, countriesRefused } from './countries.ts';
import { enforceTravel, travellersInForce, type AllowedOnly } from './travel.ts';
import { enforceableLevel, planTenant, planUsers, type LevelledPolicy, type TenantPlan, type UserPlan } from './plan.ts';
import { COUNTRY_LOCATION_NAME, COUNTRY_POLICY_NAME, countryLocationTemplate, countryPolicyTemplate, POLICY_NAMES } from './templates.ts';
import { ensureLayout, layoutComplete, mergeLayout, recentlyCreated, SECURITY_DEFAULTS_HINT } from './setup.ts';
import type { CommandSource } from './source.ts';
import { bounded, failureCode, settle, type Facts, type Failures } from './outcome.ts';
import { ConflictError, type AuditEntry, type ConnectorState, type StateStore } from './state.ts';

export type Mode = 'report-only' | 'enforce';

const MAX_REJECTION_MEMO = 1000;

/** The warning about user policies that are not on is logged again after this long while it lasts. */
export const POLICY_WARNING_REPEAT_MS = 60 * 60_000;

/** A report-only "would do" (or a rejection) that stays the same is audited again after this long. */
export const REPORT_ONLY_REPEAT_MS = 24 * 60 * 60_000;

export interface CycleDeps {
  config: EnforcerConfig;
  mode: Mode;
  /** The organisation's Kill-Switch groups (Entra object ids). Without them, setup finds or creates them. */
  level1GroupId?: string;
  level2GroupId?: string;
  /** Conditional Access policies switched on for organisation-wide levels 1, 2 and 3. */
  tenantLevel1PolicyIds?: readonly string[];
  tenantLevel2PolicyIds?: readonly string[];
  tenantLevel3PolicyIds?: readonly string[];
  /** Find (and with 'create', create) the Kill-Switch groups and policies (setup.ts). Default: neither. */
  setup?: 'create' | 'off';
  /** Organisation-wide level 2 also switches off users' consent to apps. */
  consentAtLevel2?: boolean;
  /** Isolate a user's devices at level 2 (Defender). Null or absent: not switched on. */
  defender?: Defender | null;
  /** Accounts excluded from the lockdown policy setup creates. */
  lockdownExcludeUserIds?: readonly string[];
  /** Break-glass accounts (Entra object ids): never targeted, must be excluded from every policy. */
  breakGlassUserIds?: readonly string[];
  /** Countries the organisation works from: never blocked. Empty: no country is blocked. */
  allowedCountries?: ReadonlySet<string>;
  /** Sign-in only from the allowed countries, with travel exceptions (travel.ts). Default off. */
  allowedOnly?: AllowedOnly;
  store: StateStore;
  source: CommandSource;
  m365: M365;
  now?: () => number;
  /**
   * Kept by the caller across cycles (the Function keeps one per instance). In report-only mode the
   * same "would do" is audited once, again only when it changes, and at least once a day.
   */
  reportOnlyMemo?: { last?: string; at?: number };
  /**
   * Kept by the caller across cycles. A source may hold the same rejected command for a long time
   * (an expired command left in the pilot's commands blob); it is audited and reported once, and
   * again at most once a day, not every 30 seconds.
   */
  rejectionMemo?: Map<string, number>;
  /**
   * Kept by the caller across cycles. The warning about user policies that are not on is logged when
   * it changes and again every hour while it lasts (it is in every status regardless).
   */
  policyWarningMemo?: { last?: string; at?: number };
  log?: (line: string) => void;
  /** Warnings (the Function: ctx.warn). Default: log. */
  warn?: (line: string) => void;
}

export interface CycleReport {
  ok: boolean;
  mode: Mode;
  /** Why the cycle stopped early, if it did. */
  stopped?: 'state_unreadable' | 'state_conflict';
  decisions: { id?: string; seq?: number; decision: string; code?: string }[];
  plan?: Omit<UserPlan, 'desired'> & { desired: Record<string, number> };
  tenant?: TenantPlan;
  done: Done;
  /** What setup created this cycle. */
  created?: string[];
  /** The state of the user level policies (PROTOCOL.md §6), as sent in the next status. */
  userPolicies?: UserPolicyReport[];
  errors: string[];
}

export interface Done {
  added: string[];
  added2: string[];
  revoked: string[];
  removed: string[];
  removed2: string[];
  enabled: string[];
  restored: string[];
  isolated: string[];
  released: string[];
  consent?: 'off' | 'restored';
  /** The blocked countries were set (the list), or the country policy switched off. */
  countries?: string;
  /** Allowed countries only and travel exceptions (travel.ts). */
  travel?: string[];
}

const emptyDone = (): Done => ({ added: [], added2: [], revoked: [], removed: [], removed2: [], enabled: [], restored: [], isolated: [], released: [] });

function seqOf(cmd: unknown): number {
  const s = parseSignedCommand(cmd);
  const e = s && (s.envelope as { seq?: unknown });
  return e && Number.isSafeInteger(e.seq) ? (e.seq as number) : Number.MAX_SAFE_INTEGER;
}

function isNotYetVisible(e: unknown, layout: Parameters<typeof recentlyCreated>[0], id: string, nowMs: number): boolean {
  return e instanceof GraphError && e.status === 404 && recentlyCreated(layout, id, nowMs);
}

/**
 * Which user level a group policy enforces: the Kill-Switch group it includes, else its Kill-Switch
 * name. Null for a policy that is neither (left out of the status).
 */
function userPolicyLevel(p: PolicyInfo, layout: { level1Group?: string; level2Group?: string }): 1 | 2 | null {
  const inc = p.includeGroups ?? [];
  if (layout.level2Group && inc.includes(layout.level2Group)) return 2;
  if (layout.level1Group && inc.includes(layout.level1Group)) return 1;
  if (p.displayName === POLICY_NAMES.user2) return 2;
  if (p.displayName === POLICY_NAMES.user1) return 1;
  return null;
}

/** "missing" is said only when no user policy failed to be read (an unreadable one is not missing). */
function userPoliciesRead(errors: string[]): boolean {
  return !errors.some((e) => e.startsWith('read policy ') || e.includes('was just created and is not visible yet'));
}

function errText(e: unknown): string {
  // The message names the call ("create group: HTTP 403 Authorization_RequestDenied"), so a refused
  // permission shows which one. It never holds a token or a response body.
  if (e instanceof GraphError) return e.message;
  return e instanceof Error ? e.message : String(e);
}

export async function runCycle(d: CycleDeps): Promise<CycleReport> {
  const now = d.now ?? Date.now;
  const log = d.log ?? (() => {});
  const iso = () => new Date(now()).toISOString();
  const report: CycleReport = { ok: true, mode: d.mode, decisions: [], done: emptyDone(), errors: [] };
  const audit = async (e: Omit<AuditEntry, 'at'>) => {
    try {
      await d.store.appendAudit({ at: iso(), ...e });
    } catch (err) {
      report.errors.push(`audit: ${errText(err)}`);
    }
  };

  // 1. State.
  let state: ConnectorState;
  let etag: string | null;
  try {
    ({ state, etag } = await d.store.load());
  } catch (e) {
    log(`state unreadable, nothing changed: ${errText(e)}`);
    return { ...report, ok: false, stopped: 'state_unreadable', errors: [`state: ${errText(e)}`] };
  }

  // 2. Commands. A failing source does not stop enforcement of what is already in force (expiry).
  let commands: unknown[] = [];
  try {
    commands = await d.source.fetch(state.lastSeq, levelsInForce(state, now()));
  } catch (e) {
    report.errors.push(`commands: ${errText(e)}`);
  }
  commands.sort((a, b) => seqOf(a) - seqOf(b));
  let accepted = false;
  for (const cmd of commands) {
    const r = decide(d.config, state, cmd, now());
    const env = parseEnvelope(parseSignedCommand(cmd)?.envelope);
    const base = env ? { id: env.id, seq: env.seq } : {};
    if (r.decision === 'rejected') {
      // Old commands the control plane resends are expected; do not fill the audit with them.
      if (r.code !== 'replay') {
        const key = `${createHash('sha256').update(JSON.stringify(cmd) ?? '').digest('base64url')}:${r.code}`;
        const memo = d.rejectionMemo;
        const seen = memo?.get(key);
        if (seen !== undefined && now() - seen < REPORT_ONLY_REPEAT_MS) continue;
        if (memo) {
          memo.set(key, now());
          if (memo.size > MAX_REJECTION_MEMO) memo.delete(memo.keys().next().value as string);
        }
        report.decisions.push({ ...base, decision: 'rejected', code: r.code });
        await audit({ kind: 'command', ...base, decision: 'rejected', code: r.code });
      }
      continue;
    }
    state = { ...state, ...r.state, applied: state.applied };
    if (env && r.decision === 'applied' && d.mode === 'enforce') {
      state.outcomes = bounded({ ...(state.outcomes ?? {}), [scopeKey(env.scope)]: { seq: env.seq } });
    }
    accepted = true;
    report.decisions.push({ ...base, decision: r.decision });
    await audit({
      kind: 'command',
      ...base,
      decision: r.decision,
      action: env?.action,
      scope: env ? scopeKey(env.scope) : undefined,
      level: env?.level,
      signers: [...(r.platform ? ['platform'] : []), ...r.controllers],
    });
    log(`command seq=${env?.seq} ${env?.action} ${env ? scopeKey(env.scope) : '?'} → ${env?.level}: ${r.decision}`);
  }

  // 3. Remember before enforcing.
  if (accepted) {
    try {
      etag = await d.store.save(state, etag);
    } catch (e) {
      const stopped = e instanceof ConflictError ? 'state_conflict' : 'state_unreadable';
      log(`could not save state, nothing enforced: ${errText(e)}`);
      return { ...report, ok: false, stopped, errors: [...report.errors, `save: ${errText(e)}`] };
    }
  }

  // Results go back to the control plane (PROTOCOL.md §6). What was decided without changing anything is
  // known now; a command that must be carried out is reported when it has been (`tell`, below).
  const waiting = new Set(Object.values(state.outcomes ?? {}).map((o) => o.seq));
  const results: ResultReport[] = report.decisions
    .filter((x): x is typeof x & { seq: number } => typeof x.seq === 'number')
    .filter((x) => x.decision !== 'applied' || !waiting.has(x.seq))
    .map((x) => ({ seq: x.seq, result: x.decision === 'rejected' ? `rejected:${x.code}` : x.decision }));
  const failures: Failures = new Map();
  /** An error that keeps a scope from being as it should be: in the log, and for its commands. */
  const fail = (target: string, text: string) => {
    report.errors.push(text);
    if (!failures.has(target)) failures.set(target, failureCode(text));
  };
  /** Sent at once, so people see the outcome within seconds. False: not delivered, tell again next cycle. */
  const tell = async (): Promise<boolean> => {
    if (!results.length || !d.source.report) return true;
    d.source.report(results.splice(0));
    if (!d.source.flush) return true;
    try {
      await d.source.flush(state.lastSeq, levelsInForce(state, now()));
      return true;
    } catch (e) {
      log(`status not sent, results kept for the next cycle: ${errText(e)}`);
      return false;
    }
  };

  // Setup: the groups and policies to enforce with. Settings win; the rest is found by name and,
  // with 'create', created once from the templates. Stored in the state, so it is found only once.
  const breakGlass = new Set((d.breakGlassUserIds ?? []).map((x) => x.toLowerCase()));
  let layout = mergeLayout(state.layout, {
    level1Group: d.level1GroupId,
    level2Group: d.level2GroupId,
    tenantPolicies: { 1: [...(d.tenantLevel1PolicyIds ?? [])], 2: [...(d.tenantLevel2PolicyIds ?? [])], 3: [...(d.tenantLevel3PolicyIds ?? [])] },
  });
  if (d.setup && !layoutComplete(layout)) {
    try {
      const r = await ensureLayout(d.m365, layout, { create: d.setup === 'create', breakGlass: [...breakGlass], lockdownExclude: [...(d.lockdownExcludeUserIds ?? [])], now });
      layout = r.layout;
      for (const p of r.problems) report.errors.push(p);
      if (r.created.length) {
        report.created = r.created;
        log(`setup created: ${r.created.join('; ')}`);
        await audit({ kind: 'enforce', detail: `setup created: ${r.created.join('; ')}` });
      }
      const stored = mergeLayout(state.layout, {});
      if (JSON.stringify(stored) !== JSON.stringify(r.layout)) {
        etag = await d.store.save({ ...state, layout: r.layout }, etag);
        state = { ...state, layout: r.layout };
      }
    } catch (e) {
      report.errors.push(`setup: ${errText(e)}`);
    }
  }

  // 4. Enforce. Read first; a part that cannot be read is skipped (and reported), never guessed.
  let userPlan: UserPlan | null = null;
  if (!layout.level1Group) {
    fail('users', 'no Kill-Switch Level 1 group (setup has not found or created it)');
  } else {
    try {
      const members = await d.m365.listGroupUserIds(layout.level1Group);
      const members2 = layout.level2Group ? await d.m365.listGroupUserIds(layout.level2Group) : null;
      userPlan = planUsers(state, members, now(), breakGlass, members2);
      report.plan = { ...userPlan, desired: Object.fromEntries(userPlan.desired) };
      for (const k of userPlan.unsupported) report.errors.push(`not enforced yet: ${k}`);
      for (const k of userPlan.badIds) report.errors.push(`not an Entra object id: ${k}`);
      for (const u of userPlan.protected) report.errors.push(`break-glass account, not enforced: user:${u}`);
    } catch (e) {
      fail('users', `read groups: ${errText(e)}`);
    }
  }
  // The group policies must be on for group membership to do anything: say so if they are not, as
  // a warning in the log and in the status (PROTOCOL.md §6 `userPolicies`), every cycle. A policy in
  // report-only or off means level 1 forces no new MFA sign-in and level 2 blocks no sign-in: closing
  // a user then only adds them to the group and revokes their sessions.
  const userPolicies = new Map<1 | 2, UserPolicyReport['state']>();
  for (const id of layout.userPolicies) {
    try {
      const p = await d.m365.getPolicy(id);
      const level = userPolicyLevel(p, layout);
      // Two policies for one level: the weaker state is the one to report.
      if (level && userPolicies.get(level) !== 'disabled' && userPolicies.get(level) !== 'enabledForReportingButNotEnforced') userPolicies.set(level, p.state);
      if (p.state !== 'enabled') report.errors.push(`note: policy "${p.displayName}" is ${p.state}; its group's members are not affected until it is on`);
    } catch (e) {
      if (isNotYetVisible(e, layout, id, now())) report.errors.push(`note: policy ${id} was just created and is not visible yet`);
      else report.errors.push(`read policy ${id}: ${errText(e)}`);
    }
  }
  for (const level of [1, 2] as const) {
    const group = level === 1 ? layout.level1Group : layout.level2Group;
    // No policy for a group that exists (and is not brand new: its policy comes a cycle later).
    if (group && !recentlyCreated(layout, group, now()) && !userPolicies.has(level) && !layout.userPolicies.some((id) => recentlyCreated(layout, id, now()))) {
      if (userPoliciesRead(report.errors)) userPolicies.set(level, 'missing');
    }
  }
  const policyReport: UserPolicyReport[] = [...userPolicies].sort(([a], [b]) => a - b).map(([level, state]) => ({ level, state }));
  report.userPolicies = policyReport;
  d.source.userPolicies?.(policyReport);
  const notEnforced = policyReport.filter((p) => p.state !== 'enabled');
  const memo = d.policyWarningMemo;
  if (notEnforced.length) {
    const line =
      `WARNING: user level policies not enforced: ${notEnforced.map((p) => `level ${p.level} ${p.state}`).join(', ')}. ` +
      'Closing a user only adds them to the group and revokes their sessions: level 1 forces no new MFA sign-in, level 2 blocks no sign-in. ' +
      'Switch "Kill-Switch Level 1 (users)" and "Kill-Switch Level 2 (users)" On in the Entra admin centre (docs/DEPLOY.md, step 1b).';
    const t = now();
    if (!memo || memo.last !== line || t - (memo.at ?? 0) >= POLICY_WARNING_REPEAT_MS) {
      (d.warn ?? log)(line);
      if (memo) {
        memo.last = line;
        memo.at = t;
      }
    }
  } else if (memo) {
    memo.last = undefined;
  }
  let tenantPlan: TenantPlan | null = null;
  try {
    const policies: LevelledPolicy[] = [];
    const seen = new Set<string>();
    for (const level of [1, 2, 3] as const) {
      for (const id of layout.tenantPolicies[level]) {
        if (seen.has(id)) continue;
        seen.add(id);
        try {
          policies.push({ ...(await d.m365.getPolicy(id)), level });
        } catch (e) {
          // A policy setup has just created: Microsoft shows it within minutes. Until then it is
          // simply left out (it is off, so nothing is lost); anything else stops the tenant part.
          if (!isNotYetVisible(e, layout, id, now())) throw e;
          const note = `note: policy ${id} was just created and is not visible yet`;
          if (levelInForce(state.levels.tenant, now()) >= level) fail('tenant', note);
          else report.errors.push(note);
        }
      }
    }
    tenantPlan = planTenant(state, policies, breakGlass, now(), Boolean(d.consentAtLevel2));
    report.tenant = tenantPlan;
    if (tenantPlan.notConfigured) fail('tenant', 'tenant: level in force, but no organisation-wide policies or break-glass accounts configured');
    for (const b of tenantPlan.blocked) fail('tenant', `policy ${b.id}: break-glass not excluded (${b.missing.join(',') || 'none configured'}), not switched on`);
  } catch (e) {
    fail('tenant', `read policies: ${errText(e)}`);
  }

  // Users' consent to apps (organisation-wide level 2). Without a record the connector never gives
  // consent back: losing memory never opens anything.
  let consent: { action: 'off'; previous: string[] } | { action: 'restore'; to: string[] } | { action: 'forget' } | null = null;
  if (d.consentAtLevel2) {
    const tenantLevel = levelInForce(state.levels.tenant, now());
    try {
      if (tenantLevel >= 2) {
        const cur = await d.m365.getUserConsent();
        if (cur.length) consent = { action: 'off', previous: state.consent?.previous ?? cur };
      } else if (state.consent) {
        const cur = await d.m365.getUserConsent();
        consent = cur.length ? { action: 'forget' } : { action: 'restore', to: state.consent.previous };
      }
    } catch (e) {
      fail('tenant', `read consent: ${errText(e)}`);
    }
  }

  // Defender: the devices of users newly at level 2, and the devices to release.
  const toIsolate: { machine: string; user: string }[] = [];
  const toRelease: string[] = [];
  if (userPlan) {
    for (const [m, rec] of Object.entries(state.isolated ?? {})) {
      if ((userPlan.desired.get(rec.user) ?? 0) < 2) toRelease.push(m);
    }
    if (d.defender && userPlan.isolate.length) {
      for (const u of userPlan.isolate) {
        try {
          for (const dev of await d.m365.userDeviceIds(u)) {
            for (const m of await d.defender.machinesForDevice(dev)) if (!state.isolated?.[m]) toIsolate.push({ machine: m, user: u });
          }
        } catch (e) {
          fail(`user:${u}`, `find devices ${u}: ${errText(e)}`);
        }
      }
    }
    if (toRelease.length && !d.defender) {
      report.errors.push(`isolated devices to release, but Defender isolation is off: ${toRelease.join(',')}`);
      for (const m of toRelease) failures.set(`user:${state.isolated?.[m]?.user}`, 'not_configured');
    }
  }

  // Country blocks (countries.ts): what is in force, and what is refused here.
  const allowedCountries = d.allowedCountries ?? new Set<string>();
  const blockCountries = countriesInForce(state, now(), allowedCountries);
  const refused = countriesRefused(state, now(), allowedCountries);
  if (refused.length) {
    report.errors.push(
      allowedCountries.size
        ? `note: country block not enforced, the organisation works from: ${refused.join(',')}`
        : `note: country block not enforced, KS_ALLOWED_COUNTRIES is not set: ${refused.join(',')}`,
    );
  }
  // Allowed countries only, with travel exceptions (PROTOCOL.md §1.2, travel.ts).
  const allowedOnly: AllowedOnly = d.allowedOnly ?? 'off';
  const travellers = travellersInForce(state, now(), allowedCountries, breakGlass);
  for (const k of travellers.badIds) report.errors.push(`travel: not an object id: ${k}`);
  if (travellers.protected.length) report.errors.push(`note: travel for break-glass accounts ignored: ${travellers.protected.join(',')}`);
  const travelChange = allowedOnly !== 'off' || Boolean(state.travel?.on);
  if (allowedOnly === 'off' && travellers.byUser.size) report.errors.push('note: travel exceptions not enforced, KS_ALLOWED_ONLY is off');
  const countryChange = blockCountries.length > 0 || Boolean(state.countries?.on);
  const wouldChange =
    countryChange ||
    travelChange ||
    (userPlan && (userPlan.add.length || userPlan.add2.length || userPlan.revoke.length || userPlan.remove.length || userPlan.remove2.length)) ||
    (tenantPlan && (tenantPlan.enable.length || tenantPlan.restore.length)) ||
    (consent && consent.action !== 'forget') ||
    toIsolate.length ||
    (toRelease.length && d.defender);
  if (d.mode === 'report-only') {
    if (wouldChange) {
      const detail = [
        `add=${userPlan?.add.join(',') ?? ''}`,
        `add2=${userPlan?.add2.join(',') ?? ''}`,
        `revoke=${userPlan?.revoke.join(',') ?? ''}`,
        `remove=${userPlan?.remove.join(',') ?? ''}`,
        `remove2=${userPlan?.remove2.join(',') ?? ''}`,
        `enable=${tenantPlan?.enable.map((p) => p.id).join(',') ?? ''}`,
        `restore=${tenantPlan?.restore.map((p) => p.id).join(',') ?? ''}`,
        `consent=${consent && consent.action !== 'forget' ? consent.action : ''}`,
        `isolate=${toIsolate.map((x) => x.machine).join(',')}`,
        `release=${d.defender ? toRelease.join(',') : ''}`,
        `countries=${blockCountries.join(',')}${!blockCountries.length && state.countries?.on ? 'off' : ''}`,
        `allowed-only=${allowedOnly}`,
        `travel=${[...travellers.byUser].map(([u, c]) => `${u}:${c.join('+')}`).join(',')}`,
      ].join(' ');
      const memo = d.reportOnlyMemo;
      const t = now();
      if (!memo || memo.last !== detail || t - (memo.at ?? 0) >= REPORT_ONLY_REPEAT_MS) {
        log(`report-only: ${detail}`);
        await audit({ kind: 'enforce', detail: `report-only: ${detail}` });
        if (memo) {
          memo.last = detail;
          memo.at = t;
        }
      }
    } else if (d.reportOnlyMemo) {
      d.reportOnlyMemo.last = undefined;
    }
    await tell();
    return finish(report);
  }

  // Remember what the connector is about to switch on, add or isolate BEFORE doing it, so a crash in
  // between can never leave something the connector would not recognise as its own (and so never undo).
  const applied = { ...state.applied };
  const policies = { ...state.policies };
  const isolated = { ...(state.isolated ?? {}) };
  let consentRecord = state.consent;
  let recordChanged = false;
  for (const u of userPlan?.add ?? []) {
    if (!applied[u]) {
      applied[u] = { level: 0, at: iso() };
      recordChanged = true;
    }
  }
  for (const u of userPlan?.add2 ?? []) {
    if (!applied[u]?.l2) {
      applied[u] = { ...(applied[u] ?? { level: 0, at: iso() }), l2: true };
      recordChanged = true;
    }
  }
  for (const p of tenantPlan?.enable ?? []) {
    policies[p.id] = { previous: p.previous, at: iso() };
    recordChanged = true;
  }
  if (consent?.action === 'off' && !consentRecord) {
    consentRecord = { previous: consent.previous, at: iso() };
    recordChanged = true;
  }
  for (const x of toIsolate) {
    isolated[x.machine] = { user: x.user, at: iso() };
    recordChanged = true;
  }
  if (recordChanged) {
    try {
      const next = { ...state, applied, policies, isolated, ...(consentRecord ? { consent: consentRecord } : {}) };
      etag = await d.store.save(next, etag);
      state = { ...next, applied: { ...applied }, policies: { ...policies }, isolated: { ...isolated } };
    } catch (e) {
      report.errors.push(`save: ${errText(e)}`);
      await tell(); // the commands to carry out stay untold: the next cycle does them
      return finish(report, true);
    }
  }

  // Tighten first: switch on, add, revoke and isolate before anything is undone.
  for (const p of tenantPlan?.enable ?? []) {
    try {
      await d.m365.setPolicyState(p.id, 'enabled');
      report.done.enabled.push(p.id);
    } catch (e) {
      const hint = e instanceof GraphError && e.status === 400 ? ` (security defaults still on? ${SECURITY_DEFAULTS_HINT})` : '';
      fail('tenant', `enable ${p.id}: ${errText(e)}${hint}`);
    }
  }
  if (consent?.action === 'off') {
    try {
      await d.m365.setUserConsent([]);
      report.done.consent = 'off';
    } catch (e) {
      fail('tenant', `consent off: ${errText(e)}`);
    }
  }
  for (const u of userPlan?.add ?? []) {
    try {
      await d.m365.addGroupMember(layout.level1Group as string, u);
      report.done.added.push(u);
    } catch (e) {
      fail(`user:${u}`, `add ${u}: ${errText(e)}`);
    }
  }
  for (const u of userPlan?.add2 ?? []) {
    try {
      await d.m365.addGroupMember(layout.level2Group as string, u);
      report.done.added2.push(u);
    } catch (e) {
      fail(`user:${u}`, `add2 ${u}: ${errText(e)}`);
    }
  }
  const hasLevel2 = Boolean(layout.level2Group);
  for (const u of userPlan?.revoke ?? []) {
    try {
      await d.m365.revokeSessions(u);
      report.done.revoked.push(u);
      applied[u] = { ...applied[u], level: enforceableLevel(userPlan?.desired.get(u) ?? 0, hasLevel2), at: iso() };
    } catch (e) {
      fail(`user:${u}`, `revoke ${u}: ${errText(e)}`);
    }
  }
  for (const x of toIsolate) {
    try {
      await d.defender?.isolate(x.machine, 'Kill-Switch: user at level 2');
      report.done.isolated.push(x.machine);
    } catch (e) {
      fail(`user:${x.user}`, `isolate ${x.machine}: ${errText(e)}`);
    }
  }

  // Country blocks: tightening and undoing in one place (countries.ts).
  let errorsBefore = report.errors.length;
  const countriesNow = await enforceCountries(blockCountries);
  failedSince('country', errorsBefore);

  // Allowed countries only and travel exceptions (travel.ts).
  errorsBefore = report.errors.length;
  const travelDone: string[] = [];
  const travelNow = travelChange
    ? await enforceTravel(
        {
          m365: d.m365,
          mode: allowedOnly,
          allowed: allowedCountries,
          breakGlass,
          travellers,
          create: d.setup === 'create',
          persist: async (rec) => {
            etag = await d.store.save({ ...state, travel: rec }, etag);
            state = { ...state, travel: structuredClone(rec) };
          },
          iso,
          errors: report.errors,
          done: travelDone,
        },
        state.travel,
      )
    : state.travel;
  if (travelDone.length) report.done.travel = travelDone;
  failedSince('travel', errorsBefore);

  // Then undo what is no longer in force.
  for (const u of userPlan?.remove2 ?? []) {
    try {
      await d.m365.removeGroupMember(layout.level2Group as string, u);
      report.done.removed2.push(u);
      if (applied[u]) {
        const { l2: _l2, ...rest } = applied[u];
        applied[u] = { ...rest, level: Math.min(rest.level, 1) as 0 | 1 };
      }
    } catch (e) {
      fail(`user:${u}`, `remove2 ${u}: ${errText(e)}`);
    }
  }
  for (const u of userPlan?.remove ?? []) {
    try {
      await d.m365.removeGroupMember(layout.level1Group as string, u);
      report.done.removed.push(u);
      if (!applied[u]?.l2) delete applied[u];
    } catch (e) {
      fail(`user:${u}`, `remove ${u}: ${errText(e)}`);
    }
  }
  for (const p of tenantPlan?.restore ?? []) {
    try {
      await d.m365.setPolicyState(p.id, p.to);
      report.done.restored.push(p.id);
      delete policies[p.id];
    } catch (e) {
      fail('tenant', `restore ${p.id}: ${errText(e)}`);
    }
  }
  if (consent?.action === 'restore') {
    try {
      await d.m365.setUserConsent(consent.to);
      report.done.consent = 'restored';
      consentRecord = undefined;
    } catch (e) {
      fail('tenant', `consent restore: ${errText(e)}`);
    }
  } else if (consent?.action === 'forget') {
    consentRecord = undefined; // someone gave consent back already
  }
  if (d.defender) {
    for (const m of toRelease) {
      try {
        await d.defender.release(m, 'Kill-Switch: level opened');
        report.done.released.push(m);
        delete isolated[m];
      } catch (e) {
        fail(`user:${isolated[m]?.user}`, `release ${m}: ${errText(e)}`);
      }
    }
  }
  for (const u of userPlan?.forget ?? []) delete applied[u];
  for (const id of tenantPlan?.forget ?? []) delete policies[id];

  const done = report.done;
  const changed = Object.entries(done).filter(([, v]) => (Array.isArray(v) ? v.length : Boolean(v)));
  if (changed.length) {
    await audit({ kind: 'enforce', detail: changed.map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(',') : v}`).join(' ') });
  }

  // 5. What became of the commands. Kept as told only when the control plane has got it.
  const facts: Facts = {
    failures,
    unsupported: userPlan?.unsupported ?? [],
    badIds: [...(userPlan?.badIds ?? []), ...travellers.badIds],
    protectedUsers: userPlan?.protected ?? [],
    refusedCountries: refused,
    hasLevel2,
    // `missing` may be a policy of the organisation's own that the connector has not been told of (KS_SETUP=off).
    policiesOff: new Set(notEnforced.filter((p) => p.state !== 'missing').map((p) => p.level)),
  };
  const settled = settle(state, facts, now());
  results.push(...settled.results);
  for (const x of settled.results) {
    if (x.result !== 'applied') await audit({ kind: x.result.startsWith('failed:') ? 'error' : 'enforce', seq: x.seq, detail: `outcome ${x.result}` });
  }
  const outcomes = (await tell()) ? settled.outcomes : state.outcomes;
  const before = JSON.stringify([state.outcomes ?? {}, state.applied, state.policies, state.isolated ?? {}, state.consent ?? null, state.countries ?? null, state.travel ?? null]);
  const after = JSON.stringify([outcomes ?? {}, applied, policies, isolated, consentRecord ?? null, countriesNow ?? null, travelNow ?? null]);
  if (before !== after) {
    try {
      const { consent: _c, countries: _k, travel: _t, outcomes: _o, ...rest } = state;
      await d.store.save(
        {
          ...rest,
          applied,
          policies,
          isolated,
          ...(consentRecord ? { consent: consentRecord } : {}),
          ...(countriesNow ? { countries: countriesNow } : {}),
          ...(travelNow ? { travel: travelNow } : {}),
          ...(outcomes && Object.keys(outcomes).length ? { outcomes } : {}),
        },
        etag,
      );
    } catch (e) {
      // Microsoft 365 already changed. The next cycle repairs the records: everything switched on
      // or added is already recorded as ours, so at worst sessions are revoked once more.
      report.errors.push(`save applied: ${errText(e)}`);
    }
  }
  return finish(report);

  /** Errors added by a part that reports its own (notes are not failures). */
  function failedSince(target: string, from: number): void {
    const e = report.errors.slice(from).find((x) => !x.startsWith('note:'));
    if (e) failures.set(target, failureCode(e));
  }

  /**
   * Country blocks in enforce mode. Returns the country record to keep. A failure is reported and
   * the next cycle tries again; the "on" record is saved before the policy is switched on.
   */
  async function enforceCountries(want: string[]): Promise<ConnectorState['countries']> {
    const rec = { ...(state.countries ?? {}) };
    try {
      if (!want.length) {
        if (!rec.on || !rec.policy) return state.countries;
        const p = await d.m365.getPolicy(rec.policy);
        if (p.state === 'enabled') {
          await d.m365.setPolicyState(rec.policy, rec.on.previous);
          report.done.countries = 'off';
        }
        delete rec.on;
        return rec;
      }
      if (!breakGlass.size) {
        report.errors.push('country block: no break-glass accounts configured (KS_BREAK_GLASS_USER_IDS), not switched on');
        return state.countries;
      }
      const create = d.setup === 'create';
      if (!rec.location) {
        const found = await d.m365.findNamedLocations(COUNTRY_LOCATION_NAME);
        if (found.length > 1) throw new Error(`more than one named location "${COUNTRY_LOCATION_NAME}"`);
        if (found[0]) rec.location = found[0].id;
        else if (create) {
          rec.location = await d.m365.createNamedLocation(countryLocationTemplate(want));
          report.done.countries = want.join(',');
        } else throw new Error(`no named location "${COUNTRY_LOCATION_NAME}" (KS_SETUP=off)`);
      }
      if (report.done.countries === undefined) {
        const cur = await d.m365.getLocationCountries(rec.location);
        if (cur.join(',') !== want.join(',')) {
          await d.m365.setLocationCountries(rec.location, want);
          report.done.countries = want.join(',');
        }
      }
      let fresh = false;
      if (!rec.policy) {
        const found = await d.m365.findPolicies(COUNTRY_POLICY_NAME);
        if (found.length > 1) throw new Error(`more than one policy "${COUNTRY_POLICY_NAME}"`);
        if (found[0]) rec.policy = found[0].id;
        else if (create) {
          rec.policy = await d.m365.createPolicy(countryPolicyTemplate(rec.location, [...breakGlass]));
          fresh = true;
        } else throw new Error(`no policy "${COUNTRY_POLICY_NAME}" (KS_SETUP=off)`);
      }
      // A policy just created is off and excludes the break-glass accounts (the template). Any other
      // is read first: never switched on unless it excludes all of them.
      const p = fresh ? { state: 'disabled' as const, excludeUsers: [...breakGlass] } : await d.m365.getPolicy(rec.policy);
      const missing = [...breakGlass].filter((b) => !p.excludeUsers.includes(b));
      if (missing.length) {
        report.errors.push(`country policy ${rec.policy}: break-glass not excluded (${missing.join(',')}), not switched on`);
        return rec;
      }
      if (p.state !== 'enabled') {
        rec.on = rec.on ?? { previous: p.state, at: iso() };
        etag = await d.store.save({ ...state, countries: rec }, etag);
        state = { ...state, countries: { ...rec } };
        await d.m365.setPolicyState(rec.policy, 'enabled');
        report.done.countries = report.done.countries ?? want.join(',');
      }
      return rec;
    } catch (e) {
      report.errors.push(`country block: ${errText(e)}`);
      return Object.keys(rec).length ? rec : state.countries;
    }
  }
}

/** Not-yet-enforced scopes are reported but do not make the cycle fail. */
function finish(report: CycleReport, failed = false): CycleReport {
  report.ok = !failed && !report.errors.some((e) => !e.startsWith('not enforced yet') && !e.startsWith('note:'));
  return report;
}
