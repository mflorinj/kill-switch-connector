import assert from 'node:assert/strict';
import { createPrivateKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  canonicalJson,
  fingerprintOf,
  decide,
  kidOf,
  publicKeyFrom,
  signBytes,
  signingBytes,
  verifyBytes,
  type EnforcerConfig,
  type EnforcerState,
  type Json,
  type Level,
} from '../src/protocol/index.ts';

const vectors = JSON.parse(readFileSync(new URL('../test-vectors/v1.json', import.meta.url), 'utf8'));

function configFrom(v: typeof vectors): EnforcerConfig {
  const key = (name: string) => publicKeyFrom(v.keys[name].publicKeySpki);
  const map = (names: string[]) => new Map(names.map((n) => [v.keys[n].kid as string, key(n)]));
  return {
    tenant: v.config.tenant,
    enforcer: v.config.enforcer,
    platformKeys: map(v.config.platformKeys),
    controllerKeys: map(v.config.controllerKeys),
    platformMaxLevel: v.config.platformMaxLevel as Level,
    requireTwoForTenantLockdown: v.config.requireTwoForTenantLockdown,
  };
}

test('canonical JSON matches the vectors', () => {
  for (const c of vectors.canonical) assert.equal(canonicalJson(c.input), c.output);
  assert.throws(() => canonicalJson(1.5 as Json), /safe integers/);
});

test('kid is the first 22 base64url chars of SHA-256(SPKI DER)', () => {
  for (const [name, k] of Object.entries<{ kid: string; publicKeySpki: string }>(vectors.keys)) {
    assert.equal(kidOf(publicKeyFrom(k.publicKeySpki)), k.kid, name);
  }
});

test('only P-256 keys are accepted', () => {
  assert.throws(() => publicKeyFrom('AAAA'));
});

test('a signature made now verifies, and fails on other bytes', () => {
  const k = vectors.keys.controllerA;
  const priv = createPrivateKey({ key: Buffer.from(k.privateKeyPkcs8, 'base64url'), format: 'der', type: 'pkcs8' });
  const bytes = signingBytes({ a: 1 });
  const sig = signBytes(priv, bytes);
  assert.ok(verifyBytes(publicKeyFrom(k.publicKeySpki), bytes, sig));
  assert.ok(!verifyBytes(publicKeyFrom(k.publicKeySpki), signingBytes({ a: 2 }), sig));
  assert.ok(!verifyBytes(publicKeyFrom(k.publicKeySpki), bytes, 'not-a-signature'));
});

const config = configFrom(vectors);
for (const c of vectors.cases) {
  test(`vector: ${c.name}`, () => {
    const state = structuredClone(c.state) as EnforcerState;
    const before = structuredClone(state);
    const d = decide(config, state, structuredClone(c.command), Date.parse(c.now));
    assert.equal(d.decision, c.expect.decision, `${c.name}: ${c.description}`);
    if (c.expect.code) assert.equal(d.decision === 'rejected' ? d.code : undefined, c.expect.code, c.name);
    if (c.expect.state) assert.deepEqual(d.state, c.expect.state, c.name);
    if (d.decision === 'rejected') assert.deepEqual(d.state, before, 'a rejected command never changes the state');
    assert.deepEqual(state, before, 'decide() never mutates its input state');
  });
}

test('the vectors cover every reject code', () => {
  const codes = new Set(vectors.cases.filter((c: { expect: { code?: string } }) => c.expect.code).map((c: { expect: { code: string } }) => c.expect.code));
  for (const code of ['bad_command', 'bad_envelope', 'wrong_target', 'bad_validity', 'not_yet_valid', 'expired', 'replay', 'unknown_key', 'role_mismatch', 'bad_signature', 'not_authorized']) {
    assert.ok(codes.has(code), `missing a vector for ${code}`);
  }
});

test('platformMaxLevel is the enforcer’s own setting, not the command’s', () => {
  const strict = { ...config, platformMaxLevel: 0 as Level };
  const c = vectors.cases.find((x: { name: string }) => x.name === 'platform-raise-user-1');
  const d = decide(strict, structuredClone(c.state), structuredClone(c.command), Date.parse(c.now));
  assert.equal(d.decision, 'rejected');
  assert.equal(d.decision === 'rejected' && d.code, 'not_authorized');
});

test('fingerprint (PROTOCOL.md §9.3) of the platform test key', () => {
  assert.equal(fingerprintOf(publicKeyFrom(vectors.keys.platform.publicKeySpki)), 'NZNK-M5IL-ACUE');
});

// §1.2 Travel exceptions: who may open one, for how long, and how it ends.
{
  const { generateKeyPairSync, randomBytes } = await import('node:crypto');
  const kp = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const [ctl1, ctl2, req, plat] = [kp(), kp(), kp(), kp()];
  const kid = (k: ReturnType<typeof kp>) => kidOf(k.publicKey);
  const OID = '11111111-2222-3333-4444-555555555555';
  const NOW = Date.parse('2026-12-11T12:00:00.000Z');
  const iso = (ms: number) => new Date(ms).toISOString();
  const DAY = 24 * 3600_000;
  const cfg: EnforcerConfig = {
    tenant: 'org_1',
    enforcer: 'enf_1',
    platformKeys: new Map([[kid(plat), plat.publicKey]]),
    controllerKeys: new Map([[kid(ctl1), ctl1.publicKey], [kid(ctl2), ctl2.publicKey]]),
    platformMaxLevel: 1 as Level,
    requireTwoForTenantLockdown: true,
    allowedCountries: new Set(['DK']),
    requesterKeys: new Map([[kid(req), req.publicKey]]),
    travelCountries: new Set(['SE']),
  };
  let seq = 0;
  const cmd = (o: { action?: string; country?: string; level?: number; days?: number | null; scope?: unknown; startsAt?: string }, signers: Array<[ReturnType<typeof kp>, string]>) => {
    const envelope = {
      v: 1, id: `cmd_${++seq}`, tenant: 'org_1', enforcer: 'enf_1', seq, action: o.action ?? 'grant',
      scope: o.scope ?? { type: 'travel', id: OID, country: o.country ?? 'ES' },
      level: o.level ?? ((o.action ?? 'grant') === 'grant' ? 1 : 0),
      expiresAt: o.days === null ? null : iso(NOW + (o.days ?? 7) * DAY),
      ...(o.startsAt ? { startsAt: o.startsAt } : {}),
      reason: 'travel', issuedAt: iso(NOW), notAfter: iso(NOW + 60_000), nonce: randomBytes(16).toString('base64url'),
    };
    const bytes = signingBytes(envelope as unknown as Json);
    return { envelope, signatures: signers.map(([k, role]) => ({ kid: kid(k), role, sig: signBytes(k.privateKey, bytes) })) };
  };
  const empty: EnforcerState = { lastSeq: 0, levels: {} };
  const run = (c: unknown, st: EnforcerState = empty) => decide(cfg, st, c, NOW);
  const KEY = `travel:${OID}:ES`;

  test('travel: the person (requester) and a controller open one country for one person', () => {
    const d = run(cmd({}, [[req, 'requester'], [ctl1, 'controller']]));
    assert.equal(d.decision, 'applied');
    assert.deepEqual(d.state.levels[KEY], { level: 1, expiresAt: iso(NOW + 7 * DAY) });
  });

  test('travel: a pre-approved country needs only the requester', () => {
    assert.equal(run(cmd({ country: 'SE' }, [[req, 'requester']])).decision, 'applied');
    const d = run(cmd({ country: 'ES' }, [[req, 'requester']]));
    assert.equal(d.decision === 'rejected' && d.code, 'not_authorized', 'any other country also needs a controller');
  });

  test('travel: the control plane never opens one, alone or with the requester; one controller alone neither', () => {
    for (const signers of [[[plat, 'platform']], [[plat, 'platform'], [req, 'requester']], [[ctl1, 'controller']]] as Array<Array<[ReturnType<typeof kp>, string]>>) {
      const d = run(cmd({}, signers));
      assert.equal(d.decision === 'rejected' && d.code, 'not_authorized');
    }
    assert.equal(run(cmd({}, [[ctl1, 'controller'], [ctl2, 'controller']])).decision, 'applied', 'two controllers may open, as always');
  });

  test('travel: at most 30 days, always with an end, and only grant/revoke on a travel scope', () => {
    assert.equal(run(cmd({ days: 31 }, [[req, 'requester'], [ctl1, 'controller']])).decision === 'rejected', true);
    assert.equal(run(cmd({ days: 30 }, [[req, 'requester'], [ctl1, 'controller']])).decision, 'applied');
    const noEnd = run(cmd({ days: null }, [[req, 'requester'], [ctl1, 'controller']]));
    assert.equal(noEnd.decision === 'rejected' && noEnd.code, 'bad_envelope');
    const raise = run(cmd({ action: 'raise', level: 1 }, [[ctl1, 'controller']]));
    assert.equal(raise.decision === 'rejected' && raise.code, 'bad_envelope', 'raise is not for travel');
    const grantUser = run(cmd({ scope: { type: 'user', id: OID } }, [[req, 'requester'], [ctl1, 'controller']]));
    assert.equal(grantUser.decision === 'rejected' && grantUser.code, 'bad_envelope', 'grant is only for travel');
  });

  test('travel: a requester key cannot pose as a controller, and an unknown requester is refused', () => {
    const d = run(cmd({}, [[req, 'controller'], [ctl1, 'controller']]));
    assert.equal(d.decision === 'rejected' && d.code, 'role_mismatch');
    const none = decide({ ...cfg, requesterKeys: undefined }, empty, cmd({}, [[req, 'requester'], [ctl1, 'controller']]), NOW);
    assert.equal(none.decision === 'rejected' && none.code, 'unknown_key');
  });

  test('travel: ending early takes any one known signer, and a shorter grant changes nothing', () => {
    const open = run(cmd({ days: 7 }, [[req, 'requester'], [ctl1, 'controller']]));
    for (const signer of [[plat, 'platform'], [req, 'requester'], [ctl1, 'controller']] as Array<[ReturnType<typeof kp>, string]>) {
      const d = run(cmd({ action: 'revoke', days: null }, [signer]), open.state);
      assert.equal(d.decision, 'applied');
      assert.equal(d.state.levels[KEY], undefined);
    }
    const shorter = run(cmd({ days: 3 }, [[req, 'requester'], [ctl1, 'controller']]), open.state);
    assert.equal(shorter.decision, 'noop');
    const longer = run(cmd({ days: 10 }, [[req, 'requester'], [ctl1, 'controller']]), open.state);
    assert.equal(longer.decision, 'applied');
  });

  test('travel: a planned trip (§1.2.1) — start after issue, at most 30 days ahead, at most 30 days long, grant only', async () => {
    const { levelsInForce, started } = await import('../src/protocol/index.ts');
    const both: Array<[ReturnType<typeof kp>, string]> = [[req, 'requester'], [ctl1, 'controller']];
    const planned = run(cmd({ startsAt: iso(NOW + 4 * DAY), days: 7 }, both));
    assert.equal(planned.decision, 'applied');
    assert.deepEqual(planned.state.levels[KEY], { level: 1, expiresAt: iso(NOW + 7 * DAY), startsAt: iso(NOW + 4 * DAY) });
    assert.equal(started(planned.state.levels[KEY], NOW), false, 'held, not started');
    assert.equal(started(planned.state.levels[KEY], NOW + 4 * DAY), true);
    assert.deepEqual(levelsInForce(planned.state, NOW)[0]?.startsAt, iso(NOW + 4 * DAY), 'the report says from when');
    // 30 days long counts from the start; the start at most 30 days ahead.
    assert.equal(run(cmd({ startsAt: iso(NOW + 10 * DAY), days: 40 }, both)).decision, 'applied');
    assert.equal(run(cmd({ startsAt: iso(NOW + 10 * DAY), days: 41 }, both)).decision === 'rejected', true, 'longer than 30 days from the start');
    assert.equal(run(cmd({ startsAt: iso(NOW + 31 * DAY), days: 40 }, both)).decision === 'rejected', true, 'starts more than 30 days ahead');
    assert.equal(run(cmd({ startsAt: iso(NOW), days: 7 }, both)).decision === 'rejected', true, 'a start must be after issue');
    assert.equal(run(cmd({ startsAt: iso(NOW + 8 * DAY), days: 7 }, both)).decision === 'rejected', true, 'ends before it starts');
    const rev = run(cmd({ action: 'revoke', days: null, startsAt: iso(NOW + DAY) }, both));
    assert.equal(rev.decision === 'rejected' && rev.code, 'bad_envelope', 'startsAt only on a grant');
    // Ending a planned trip before it starts.
    const cancelled = run(cmd({ action: 'revoke', days: null }, [[req, 'requester']]), planned.state);
    assert.equal(cancelled.state.levels[KEY], undefined);
  });

  test('travel: the status report carries the travel scope back', async () => {
    const { levelsInForce, scopeKey } = await import('../src/protocol/index.ts');
    const open = run(cmd({}, [[req, 'requester'], [ctl1, 'controller']]));
    const rep = levelsInForce(open.state, NOW);
    assert.deepEqual(rep, [{ scope: { type: 'travel', id: OID, country: 'ES' }, level: 1, expiresAt: iso(NOW + 7 * DAY) }]);
    assert.equal(scopeKey(rep[0]!.scope), KEY);
  });
}
