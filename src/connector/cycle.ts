/**
 * One connector cycle:
 *
 * 1. Load the state. Unreadable: stop, change nothing.
 * 2. Fetch commands and decide each with the protocol (src/protocol). Every decision is audited.
 * 3. Save the new protocol state BEFORE enforcing it, so a crash can never leave Microsoft 365
 *    tighter than the state remembers (and later open it by mistake), only the other way round,
 *    which the next cycle repairs.
 * 4. Enforce the state in force (including levels that expired) and save what was enforced.
 *
 * In report-only mode (the default, and the first week after setup) step 4 only reads Microsoft 365
 * and reports what it would have changed.
 */
import { createHash } from 'node:crypto';
import { decide, levelsInForce, parseEnvelope, parseSignedCommand, scopeKey, type EnforcerConfig, type ResultReport } from '../protocol/index.ts';
import { GraphError, type M365, type PolicyInfo } from './graph.ts';
import { enforceableLevel, planTenant, planUsers, type TenantPlan, type UserPlan } from './plan.ts';
import type { CommandSource } from './source.ts';
import { ConflictError, type AuditEntry, type ConnectorState, type StateStore } from './state.ts';

export type Mode = 'report-only' | 'enforce';

const MAX_REJECTION_MEMO = 1000;

/** A report-only "would do" (or a rejection) that stays the same is audited again after this long. */
export const REPORT_ONLY_REPEAT_MS = 24 * 60 * 60_000;

export interface CycleDeps {
  config: EnforcerConfig;
  mode: Mode;
  /** The organisation's Kill-Switch level-1 group (Entra object id). */
  level1GroupId: string;
  /** Conditional Access policies switched on for organisation-wide level 1. */
  tenantLevel1PolicyIds?: readonly string[];
  /** Break-glass accounts (Entra object ids): never targeted, must be excluded from every policy. */
  breakGlassUserIds?: readonly string[];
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
  log?: (line: string) => void;
}

export interface CycleReport {
  ok: boolean;
  mode: Mode;
  /** Why the cycle stopped early, if it did. */
  stopped?: 'state_unreadable' | 'state_conflict';
  decisions: { id?: string; seq?: number; decision: string; code?: string }[];
  plan?: Omit<UserPlan, 'desired'> & { desired: Record<string, number> };
  tenant?: TenantPlan;
  done: { added: string[]; revoked: string[]; removed: string[]; enabled: string[]; restored: string[] };
  errors: string[];
}

function seqOf(cmd: unknown): number {
  const s = parseSignedCommand(cmd);
  const e = s && (s.envelope as { seq?: unknown });
  return e && Number.isSafeInteger(e.seq) ? (e.seq as number) : Number.MAX_SAFE_INTEGER;
}

function errText(e: unknown): string {
  if (e instanceof GraphError) return `${e.code} (${e.status})`;
  return e instanceof Error ? e.message : String(e);
}

export async function runCycle(d: CycleDeps): Promise<CycleReport> {
  const now = d.now ?? Date.now;
  const log = d.log ?? (() => {});
  const iso = () => new Date(now()).toISOString();
  const report: CycleReport = { ok: true, mode: d.mode, decisions: [], done: { added: [], revoked: [], removed: [], enabled: [], restored: [] }, errors: [] };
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

  // Results go back to the control plane (PROTOCOL.md §6): at once, once the new state is saved,
  // so people see the outcome within seconds instead of at the next cycle. A failure here changes
  // nothing; the results stay queued for the next status.
  const results: ResultReport[] = report.decisions
    .filter((x): x is typeof x & { seq: number } => typeof x.seq === 'number')
    .map((x) => ({ seq: x.seq, result: x.decision === 'rejected' ? `rejected:${x.code}` : x.decision }));
  if (results.length && d.source.report) {
    d.source.report(results);
    if (d.source.flush) {
      try {
        await d.source.flush(state.lastSeq, levelsInForce(state, now()));
      } catch (e) {
        log(`status not sent, results kept for the next cycle: ${errText(e)}`);
      }
    }
  }

  // 4. Enforce. Read first; a part that cannot be read is skipped (and reported), never guessed.
  const breakGlass = new Set((d.breakGlassUserIds ?? []).map((x) => x.toLowerCase()));
  let userPlan: UserPlan | null = null;
  try {
    const members = await d.m365.listGroupUserIds(d.level1GroupId);
    userPlan = planUsers(state, members, now(), breakGlass);
    report.plan = { ...userPlan, desired: Object.fromEntries(userPlan.desired) };
    for (const k of userPlan.unsupported) report.errors.push(`not enforced yet: ${k}`);
    for (const k of userPlan.badIds) report.errors.push(`not an Entra object id: ${k}`);
    for (const u of userPlan.protected) report.errors.push(`break-glass account, not enforced: user:${u}`);
  } catch (e) {
    report.errors.push(`read group: ${errText(e)}`);
  }
  let tenantPlan: TenantPlan | null = null;
  try {
    const policies: PolicyInfo[] = [];
    for (const id of d.tenantLevel1PolicyIds ?? []) policies.push(await d.m365.getPolicy(id));
    tenantPlan = planTenant(state, policies, breakGlass, now());
    report.tenant = tenantPlan;
    if (tenantPlan.notConfigured) report.errors.push('tenant: level in force, but no level-1 policies or break-glass accounts configured');
    for (const b of tenantPlan.blocked) report.errors.push(`policy ${b.id}: break-glass not excluded (${b.missing.join(',') || 'none configured'}), not switched on`);
  } catch (e) {
    report.errors.push(`read policies: ${errText(e)}`);
  }

  const wouldChange =
    (userPlan && (userPlan.add.length || userPlan.revoke.length || userPlan.remove.length)) ||
    (tenantPlan && (tenantPlan.enable.length || tenantPlan.restore.length));
  if (d.mode === 'report-only') {
    if (wouldChange) {
      const detail = [
        `add=${userPlan?.add.join(',') ?? ''}`,
        `revoke=${userPlan?.revoke.join(',') ?? ''}`,
        `remove=${userPlan?.remove.join(',') ?? ''}`,
        `enable=${tenantPlan?.enable.map((p) => p.id).join(',') ?? ''}`,
        `restore=${tenantPlan?.restore.map((p) => p.id).join(',') ?? ''}`,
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
    return finish(report);
  }

  // Remember what the connector is about to switch on or add BEFORE doing it, so a crash in between
  // can never leave something the connector would not recognise as its own (and so never undo).
  const applied = { ...state.applied };
  const policies = { ...state.policies };
  const newUsers = (userPlan?.add ?? []).filter((u) => !applied[u]);
  for (const u of newUsers) applied[u] = { level: 0, at: iso() };
  for (const p of tenantPlan?.enable ?? []) policies[p.id] = { previous: p.previous, at: iso() };
  if (newUsers.length || tenantPlan?.enable.length) {
    try {
      etag = await d.store.save({ ...state, applied, policies }, etag);
      state = { ...state, applied: { ...applied }, policies: { ...policies } };
    } catch (e) {
      report.errors.push(`save: ${errText(e)}`);
      return finish(report, true);
    }
  }

  // Tighten first: switch on, add and revoke before anything is undone.
  for (const p of tenantPlan?.enable ?? []) {
    try {
      await d.m365.setPolicyState(p.id, 'enabled');
      report.done.enabled.push(p.id);
    } catch (e) {
      report.errors.push(`enable ${p.id}: ${errText(e)}`);
    }
  }
  for (const u of userPlan?.add ?? []) {
    try {
      await d.m365.addGroupMember(d.level1GroupId, u);
      report.done.added.push(u);
    } catch (e) {
      report.errors.push(`add ${u}: ${errText(e)}`);
    }
  }
  for (const u of userPlan?.revoke ?? []) {
    try {
      await d.m365.revokeSessions(u);
      report.done.revoked.push(u);
      applied[u] = { level: enforceableLevel(userPlan?.desired.get(u) ?? 0), at: iso() };
    } catch (e) {
      report.errors.push(`revoke ${u}: ${errText(e)}`);
    }
  }
  for (const u of userPlan?.remove ?? []) {
    try {
      await d.m365.removeGroupMember(d.level1GroupId, u);
      report.done.removed.push(u);
      delete applied[u];
    } catch (e) {
      report.errors.push(`remove ${u}: ${errText(e)}`);
    }
  }
  for (const p of tenantPlan?.restore ?? []) {
    try {
      await d.m365.setPolicyState(p.id, p.to);
      report.done.restored.push(p.id);
      delete policies[p.id];
    } catch (e) {
      report.errors.push(`restore ${p.id}: ${errText(e)}`);
    }
  }
  for (const u of userPlan?.forget ?? []) delete applied[u];
  for (const id of tenantPlan?.forget ?? []) delete policies[id];

  const { added, revoked, removed, enabled, restored } = report.done;
  if (added.length || revoked.length || removed.length || enabled.length || restored.length) {
    await audit({
      kind: 'enforce',
      detail: `added=${added.join(',')} revoked=${revoked.join(',')} removed=${removed.join(',')} enabled=${enabled.join(',')} restored=${restored.join(',')}`,
    });
  }
  if (JSON.stringify(applied) !== JSON.stringify(state.applied) || JSON.stringify(policies) !== JSON.stringify(state.policies)) {
    try {
      await d.store.save({ ...state, applied, policies }, etag);
    } catch (e) {
      // Microsoft 365 already changed. The next cycle repairs the records: everything switched on
      // or added is already recorded as ours, so at worst sessions are revoked once more.
      report.errors.push(`save applied: ${errText(e)}`);
    }
  }
  return finish(report);
}

/** Not-yet-enforced scopes are reported but do not make the cycle fail. */
function finish(report: CycleReport, failed = false): CycleReport {
  report.ok = !failed && !report.errors.some((e) => !e.startsWith('not enforced yet'));
  return report;
}
