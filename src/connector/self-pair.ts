/**
 * Pairing without a terminal (PROTOCOL.md §9.4): the administrator puts the one-time pairing code
 * from the control plane into the deployment (KS_PAIRING_CODE), and the connector pairs itself on
 * its first cycle, signing with its own key in the organisation's Key Vault. The ids it gets back
 * are kept in its own state table, so the code is used once and never needed again.
 *
 * Nothing about the trust changes: the control plane shows the key's fingerprint, and the
 * administrator must confirm exactly that fingerprint there before the connector gets any command.
 * The connector also checks that the control plane computed its own key's fingerprint, and pairs
 * with nothing else.
 *
 * Settings KS_TENANT and KS_ENFORCER, when set, still win (pairing by hand, scripts/pair.ts).
 */
import { fingerprintOf } from '../protocol/index.ts';
import type { EnforcerKey } from './enforcer-key.ts';
import { pairWithControlPlane } from './source.ts';

export interface Pairing { tenant: string; enforcer: string; fingerprint: string; at: string }

export interface PairingStore {
  load(): Promise<Pairing | null>;
  /** Stores it once; false when another instance stored one first (then load that). */
  save(p: Pairing): Promise<boolean>;
}

export class MemoryPairingStore implements PairingStore {
  value: Pairing | null = null;
  async load(): Promise<Pairing | null> {
    return this.value;
  }
  async save(p: Pairing): Promise<boolean> {
    if (this.value) return false;
    this.value = p;
    return true;
  }
}

export const PAIRING_CODE = /^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$/;
const ID = /^[A-Za-z0-9_-]{1,80}$/;

export type Ids = { tenant: string; enforcer: string };
export type PairFn = typeof pairWithControlPlane;

/**
 * The connector's ids at the control plane: from the settings, from its own earlier pairing, or by
 * pairing now with the code. Null while it cannot (no code, or the pairing failed: tried again
 * next cycle). Never throws for a failed pairing; `log` says why.
 */
export async function resolveIds(o: {
  env: Record<string, string | undefined>;
  store: PairingStore;
  openKey: () => Promise<EnforcerKey>;
  pair?: PairFn;
  now?: () => Date;
  log: (line: string) => void;
}): Promise<Ids | null> {
  const tenant = o.env.KS_TENANT?.trim();
  const enforcer = o.env.KS_ENFORCER?.trim();
  if (tenant && enforcer) return { tenant, enforcer };

  const stored = await o.store.load();
  if (stored) return { tenant: stored.tenant, enforcer: stored.enforcer };

  const code = o.env.KS_PAIRING_CODE?.trim().toUpperCase();
  const base = o.env.KS_CONTROL_PLANE_URL?.trim();
  if (!code || !base) {
    o.log('not paired: set KS_PAIRING_CODE (from the control plane) and KS_CONTROL_PLANE_URL');
    return null;
  }
  if (!PAIRING_CODE.test(code)) {
    o.log('not paired: KS_PAIRING_CODE is not a pairing code (XXXX-XXXX-XXXX-XXXX)');
    return null;
  }
  try {
    const key = await o.openKey();
    const mine = fingerprintOf(key.publicKey);
    const out = await (o.pair ?? pairWithControlPlane)(base, code, key);
    if (out.fingerprint !== mine) {
      o.log(`not paired: the control plane computed fingerprint ${out.fingerprint}, but this key is ${mine}`);
      return null;
    }
    if (!ID.test(out.tenant) || !ID.test(out.enforcer)) {
      o.log('not paired: the control plane sent bad ids');
      return null;
    }
    const p: Pairing = { tenant: out.tenant, enforcer: out.enforcer, fingerprint: mine, at: (o.now ?? (() => new Date()))().toISOString() };
    if (!(await o.store.save(p))) {
      const first = await o.store.load();
      return first ? { tenant: first.tenant, enforcer: first.enforcer } : null;
    }
    o.log(`paired as ${p.enforcer}. Confirm fingerprint ${mine} at the control plane; until then no command is fetched.`);
    return { tenant: p.tenant, enforcer: p.enforcer };
  } catch (e) {
    o.log(`not paired: ${e instanceof Error ? e.message : String(e)}`);
    return null;
  }
}
