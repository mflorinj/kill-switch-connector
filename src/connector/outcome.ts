/**
 * What became of each command in Microsoft 365 (PROTOCOL.md §5 rule 6, §6 `results`).
 *
 * Accepting a command is not the same as carrying it out: Microsoft may refuse, a policy may be off,
 * or this version may not support the scope. The connector therefore reports `applied` only once the
 * enforcement has gone through, and `failed:<code>` when it has not. It keeps trying every cycle.
 *
 * One record per scope, for its latest command, is kept in the state until the level has ended and
 * everything the connector did for it is undone.
 */
import { levelInForce } from '../protocol/index.ts';
import type { ResultReport } from '../protocol/index.ts';
import type { ConnectorState } from './state.ts';

export interface Outcome {
  seq: number;
  /** Reported: it went through (`ok`), or the code last reported as failed. Absent: not told yet. */
  told?: string;
  /** Cycles in a row something has been wrong since it was reported as gone through. */
  bad?: number;
}

/** Something that worked must be wrong this many cycles in a row (2 minutes) before it is reported. */
export const SETTLED_PATIENCE = 4;
/** The state is one table entity with a size limit; the oldest records of what went well go first. */
export const MAX_OUTCOMES = 50;
const OK = 'ok';
const CLEANUP = 'cleanup_';
const TRANSIENT: ReadonlySet<string> = new Set(['microsoft', 'throttled', 'not_ready']);

/** Failures of this cycle: `users` (none of them could be read), `user:<id>`, `tenant`, `country`, `travel`. */
export type Failures = Map<string, string>;

/** An error text (cycle.ts) as a short code. Never an id, a name or Microsoft's own text. */
export function failureCode(text: string): string {
  if (/break-glass/.test(text)) return 'break_glass_not_excluded';
  if (/not visible yet/.test(text)) return 'not_ready';
  if (/HTTP 40[13]\b/.test(text)) return 'not_permitted';
  if (/HTTP 429\b/.test(text)) return 'throttled';
  if (/KS_SETUP=off|setup has not found|not configured|no organisation-wide policies/.test(text)) return 'not_configured';
  return 'microsoft';
}

export interface Facts {
  failures: Failures;
  /** Scope keys the version does not enforce, and user scopes that are not object ids. */
  unsupported: readonly string[];
  badIds: readonly string[];
  /** Break-glass accounts (lower case) named in a user scope. */
  protectedUsers: readonly string[];
  /** Countries with a block in force that is refused here. */
  refusedCountries: readonly string[];
  hasLevel2: boolean;
  /** User levels whose policy is known not to be on. */
  policiesOff: ReadonlySet<1 | 2>;
}

/** Why the scope is not as its command asked, or null when it is. */
export function problemOf(key: string, state: ConnectorState, f: Facts, nowMs: number): string | null {
  const level = levelInForce(state.levels[key], nowMs);
  if (key === 'tenant') return f.failures.get('tenant') ?? null;
  if (key.startsWith('country:')) return level > 0 && f.refusedCountries.includes(key.slice('country:'.length)) ? 'country_refused' : f.failures.get('country') ?? null;
  if (key.startsWith('travel:')) return level > 0 && f.badIds.includes(key) ? 'bad_id' : f.failures.get('travel') ?? null;
  if (level > 0) {
    if (f.unsupported.includes(key)) return 'scope_not_supported';
    if (f.badIds.includes(key)) return 'bad_id';
    if (f.protectedUsers.includes(key.slice('user:'.length).toLowerCase())) return 'break_glass';
  } else if (!key.startsWith('user:')) return null;
  const failed = f.failures.get(key.toLowerCase()) ?? f.failures.get('users');
  if (failed) return failed;
  if (level === 0) return null;
  if (level >= 2 && !f.hasLevel2) return 'level_2_missing';
  return f.policiesOff.has(level >= 2 ? 2 : 1) ? 'policy_not_on' : null;
}

/**
 * Compares every record with what this cycle achieved. Returns the records to keep and what to tell:
 * `applied` when a command has gone through (also after a failure), `failed:<code>` when it has not,
 * `failed:cleanup_<code>` when a level ended by itself but could not be undone, and `noop` when a
 * failure no longer matters (the level ended, or the clean-up went through at last).
 */
export function settle(state: ConnectorState, f: Facts, nowMs: number): { outcomes: Record<string, Outcome>; results: ResultReport[] } {
  const outcomes: Record<string, Outcome> = {};
  const results: ResultReport[] = [];
  for (const [key, o] of Object.entries(state.outcomes ?? {})) {
    const s = state.levels[key];
    const level = levelInForce(s, nowMs);
    // Ended without a command of its own: its time ran out.
    const ended = level === 0 && Boolean(s && s.level > 0);
    const why = problemOf(key, state, f, nowMs);
    const { seq, told } = o;
    if (why === null) {
      // Over before it was carried out: nothing was changed.
      if (told === undefined) results.push({ seq, result: ended ? 'noop' : 'applied' });
      else if (told !== OK && !ended) results.push({ seq, result: 'applied' });
      else if (told !== OK) results.push({ seq, result: 'noop' });
      if (level > 0) outcomes[key] = { seq, told: OK };
      continue; // at level 0 with nothing left to undo: forgotten
    }
    const code = ended ? `${CLEANUP}${why}` : why;
    // The same trouble, or only Microsoft answering differently from one cycle to the next: told already.
    const known = told !== undefined && told !== OK && told.startsWith(CLEANUP) === ended;
    if (told === code || (known && TRANSIENT.has(why))) {
      outcomes[key] = { seq, told: told as string };
      continue;
    }
    const bad = (o.bad ?? 0) + 1;
    const settled = told === OK || (ended && told !== undefined && !told.startsWith(CLEANUP));
    if (settled && bad < SETTLED_PATIENCE) {
      outcomes[key] = { seq, told, bad };
      continue;
    }
    results.push({ seq, result: `failed:${code}` });
    outcomes[key] = { seq, told: code };
  }
  return { outcomes: bounded(outcomes), results };
}

/** Failures and commands not told yet are kept before what went well; then the newest. */
export function bounded(outcomes: Record<string, Outcome>): Record<string, Outcome> {
  const all = Object.entries(outcomes);
  if (all.length <= MAX_OUTCOMES) return outcomes;
  const weight = ([, o]: [string, Outcome]) => (o.told === OK ? 0 : 1);
  return Object.fromEntries(all.sort((a, b) => weight(b) - weight(a) || b[1].seq - a[1].seq).slice(0, MAX_OUTCOMES));
}
