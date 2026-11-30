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
import { decide, parseEnvelope, parseSignedCommand, scopeKey, type EnforcerConfig } from '../protocol/index.ts';
import { GraphError, type M365 } from './graph.ts';
import { enforceableLevel, planUsers, type UserPlan } from './plan.ts';
import type { CommandSource } from './source.ts';
import { ConflictError, type AuditEntry, type ConnectorState, type StateStore } from './state.ts';

export type Mode = 'report-only' | 'enforce';

export interface CycleDeps {
  config: EnforcerConfig;
  mode: Mode;
  /** The organisation's Kill-Switch level-1 group (Entra object id). */
  level1GroupId: string;
  store: StateStore;
  source: CommandSource;
  m365: M365;
  now?: () => number;
  log?: (line: string) => void;
}

export interface CycleReport {
  ok: boolean;
  mode: Mode;
  /** Why the cycle stopped early, if it did. */
  stopped?: 'state_unreadable' | 'state_conflict';
  decisions: { id?: string; seq?: number; decision: string; code?: string }[];
  plan?: Omit<UserPlan, 'desired'> & { desired: Record<string, number> };
  done: { added: string[]; revoked: string[]; removed: string[] };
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
  const report: CycleReport = { ok: true, mode: d.mode, decisions: [], done: { added: [], revoked: [], removed: [] }, errors: [] };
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
    commands = await d.source.fetch(state.lastSeq);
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

  // 4. Enforce.
  let members: Set<string>;
  try {
    members = await d.m365.listGroupUserIds(d.level1GroupId);
  } catch (e) {
    report.errors.push(`read group: ${errText(e)}`);
    report.ok = false;
    return report;
  }
  const plan = planUsers(state, members, now());
  report.plan = { ...plan, desired: Object.fromEntries(plan.desired) };
  for (const k of plan.unsupported) report.errors.push(`not enforced yet: ${k}`);
  for (const k of plan.badIds) report.errors.push(`not an Entra object id: ${k}`);

  if (d.mode === 'report-only') {
    if (plan.add.length || plan.revoke.length || plan.remove.length) {
      log(`report-only: would add ${plan.add.length}, revoke ${plan.revoke.length}, remove ${plan.remove.length}`);
      await audit({ kind: 'enforce', detail: `report-only: add=${plan.add.join(',')} revoke=${plan.revoke.join(',')} remove=${plan.remove.join(',')}` });
    }
    return report;
  }

  const applied = { ...state.applied };
  // Mark users as ours BEFORE adding them, so a crash between the add and the save can never leave a
  // member the connector would not recognise (and so never remove) when the level ends.
  const newlyOurs = plan.add.filter((u) => !applied[u]);
  if (newlyOurs.length) {
    for (const u of newlyOurs) applied[u] = { level: 0, at: iso() };
    try {
      etag = await d.store.save({ ...state, applied }, etag);
      state = { ...state, applied: { ...applied } };
    } catch (e) {
      report.errors.push(`save: ${errText(e)}`);
      report.ok = false;
      return report;
    }
  }
  // Tighten first: add and revoke before any removal.
  for (const u of plan.add) {
    try {
      await d.m365.addGroupMember(d.level1GroupId, u);
      report.done.added.push(u);
    } catch (e) {
      report.errors.push(`add ${u}: ${errText(e)}`);
    }
  }
  for (const u of plan.revoke) {
    try {
      await d.m365.revokeSessions(u);
      report.done.revoked.push(u);
      applied[u] = { level: enforceableLevel(plan.desired.get(u) ?? 0), at: iso() };
    } catch (e) {
      report.errors.push(`revoke ${u}: ${errText(e)}`);
    }
  }
  for (const u of plan.remove) {
    try {
      await d.m365.removeGroupMember(d.level1GroupId, u);
      report.done.removed.push(u);
      delete applied[u];
    } catch (e) {
      report.errors.push(`remove ${u}: ${errText(e)}`);
    }
  }
  for (const u of plan.forget) delete applied[u];

  const changed = JSON.stringify(applied) !== JSON.stringify(state.applied);
  if (report.done.added.length || report.done.revoked.length || report.done.removed.length) {
    await audit({
      kind: 'enforce',
      detail: `added=${report.done.added.join(',')} revoked=${report.done.revoked.join(',')} removed=${report.done.removed.join(',')}`,
    });
  }
  if (changed) {
    try {
      await d.store.save({ ...state, applied }, etag);
    } catch (e) {
      // Microsoft 365 already changed. The next cycle repairs `applied`: users are already marked as
      // ours, so at worst sessions are revoked once more.
      report.errors.push(`save applied: ${errText(e)}`);
    }
  }
  if (report.errors.some((e) => !e.startsWith('not enforced yet'))) report.ok = false;
  return report;
}
