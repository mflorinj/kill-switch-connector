import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { FileEnforcerKey, MemoryPairingStore, resolveIds, TablePairingStore, type EnforcerKey } from '../src/connector/index.ts';
import { fingerprintOf } from '../src/protocol/index.ts';

const CODE = 'ABCD-EFGH-IJKL-MNOP';
const key = (): EnforcerKey => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return FileEnforcerKey.fromKey(privateKey);
};

test('pairs itself once with the code, keeps the ids, and never pairs again', async () => {
  const k = key();
  const store = new MemoryPairingStore();
  const lines: string[] = [];
  let pairs = 0;
  const pair = async (base: string, code: string) => {
    pairs++;
    assert.equal(base, 'https://cp.example/api');
    assert.equal(code, CODE);
    return { tenant: 'org_1', enforcer: 'enf_1', fingerprint: fingerprintOf(k.publicKey) };
  };
  const env = { KS_PAIRING_CODE: 'abcd-efgh-ijkl-mnop', KS_CONTROL_PLANE_URL: 'https://cp.example/api' };
  const o = { env, store, openKey: async () => k, pair, log: (l: string) => lines.push(l) };
  assert.deepEqual(await resolveIds(o), { tenant: 'org_1', enforcer: 'enf_1' });
  assert.equal(store.value?.fingerprint, fingerprintOf(k.publicKey));
  assert.match(lines[0]!, /Confirm fingerprint/);
  assert.deepEqual(await resolveIds(o), { tenant: 'org_1', enforcer: 'enf_1' });
  assert.equal(pairs, 1, 'the code is used once');
});

test('settings win; without a code it waits; a wrong fingerprint or a failure pairs nothing', async () => {
  const k = key();
  const log: string[] = [];
  const base = { store: new MemoryPairingStore(), openKey: async () => k, log: (l: string) => log.push(l) };
  assert.deepEqual(await resolveIds({ ...base, env: { KS_TENANT: 'org_x', KS_ENFORCER: 'enf_x', KS_PAIRING_CODE: CODE } }), { tenant: 'org_x', enforcer: 'enf_x' });
  assert.equal(await resolveIds({ ...base, env: {} }), null);
  assert.equal(await resolveIds({ ...base, env: { KS_PAIRING_CODE: 'not a code', KS_CONTROL_PLANE_URL: 'https://cp.example/api' } }), null);

  const env = { KS_PAIRING_CODE: CODE, KS_CONTROL_PLANE_URL: 'https://cp.example/api' };
  const other = fingerprintOf(key().publicKey);
  assert.equal(await resolveIds({ ...base, env, pair: async () => ({ tenant: 'org_1', enforcer: 'enf_1', fingerprint: other }) }), null);
  assert.match(log.at(-1)!, /computed fingerprint/);
  assert.equal(await resolveIds({ ...base, env, pair: async () => { throw new Error('pairing: HTTP 400 bad_code'); } }), null);
  assert.match(log.at(-1)!, /bad_code/);
  assert.equal(base.store.value, null, 'nothing stored');
});

test('table store: inserted once, a second insert is refused, created table on 404', async () => {
  const calls: { method: string; url: string; body?: string }[] = [];
  let stored: string | null = null;
  let tableMade = false;
  const fetchFn = async (url: string, init: RequestInit) => {
    calls.push({ method: String(init.method), url, body: init.body as string | undefined });
    if (url.endsWith('/Tables')) { tableMade = true; return new Response(null, { status: 204 }); }
    if (init.method === 'GET') return stored ? new Response(stored, { status: 200 }) : new Response(null, { status: 404 });
    if (!tableMade) return new Response(null, { status: 404 });
    if (stored) return new Response(null, { status: 409 });
    stored = String(init.body);
    return new Response(null, { status: 204 });
  };
  const s = new TablePairingStore('https://acct.table.core.windows.net', { token: async () => 't' }, 'killswitch', fetchFn);
  assert.equal(await s.load(), null);
  const p = { tenant: 'org_1', enforcer: 'enf_1', fingerprint: 'AAAA-BBBB-CCCC-DDDD', at: '2026-12-08T10:00:00.000Z' };
  assert.equal(await s.save(p), true);
  assert.deepEqual(await s.load(), p);
  assert.equal(await s.save({ ...p, enforcer: 'enf_2' }), false);
  assert.ok(calls.some((c) => c.url === "https://acct.table.core.windows.net/killswitchstate(PartitionKey='pairing',RowKey='current')"));
});
