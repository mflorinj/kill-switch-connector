/**
 * Development and pilot tool, before the Kill-Switch app exists. NOT for production: a real
 * controller key lives in an iPhone's Secure Enclave and never in a file.
 *
 *   ks-dev keygen <private.pem>
 *       Creates a P-256 controller key (file mode 0600) and prints its public key, kid and fingerprint.
 *       Keep the file outside the repository.
 *
 *   ks-dev sign --tenant T --enforcer E --key a.pem [--key b.pem] (--user <object id> | --tenant-scope)
 *               --action raise|release --level N [--expires-min M] [--reason code] [--seq N]
 *       Prints a signed command (PROTOCOL.md §4). --seq defaults to the current Unix time in seconds,
 *       which keeps increasing between runs.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { canonicalJson, fingerprintOf, kidOf, signBytes, signingBytes, spkiDer, type Json } from '../src/protocol/index.ts';

const [cmd, ...rest] = process.argv.slice(2);

if (cmd === 'keygen') {
  const out = rest[0];
  if (!out) throw new Error('usage: ks-dev keygen <private.pem>');
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  writeFileSync(out, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600, flag: 'wx' });
  console.log(JSON.stringify({ publicKeySpki: spkiDer(publicKey).toString('base64url'), kid: kidOf(publicKey), fingerprint: fingerprintOf(publicKey) }, null, 2));
} else if (cmd === 'sign') {
  const { values: v } = parseArgs({
    args: rest,
    options: {
      tenant: { type: 'string' },
      enforcer: { type: 'string' },
      key: { type: 'string', multiple: true },
      user: { type: 'string' },
      'tenant-scope': { type: 'boolean' },
      action: { type: 'string' },
      level: { type: 'string' },
      'expires-min': { type: 'string' },
      reason: { type: 'string', default: 'manual' },
      seq: { type: 'string' },
    },
  });
  if (!v.tenant || !v.enforcer || !v.key?.length || !v.action || v.level === undefined) throw new Error('missing arguments, see the comment at the top');
  if (Boolean(v.user) === Boolean(v['tenant-scope'])) throw new Error('give exactly one of --user and --tenant-scope');
  const now = Date.now();
  const envelope = {
    v: 1,
    id: `cmd_${randomUUID().replaceAll('-', '')}`,
    tenant: v.tenant,
    enforcer: v.enforcer,
    seq: v.seq ? Number(v.seq) : Math.floor(now / 1000),
    action: v.action,
    scope: v.user ? { type: 'user', id: v.user } : { type: 'tenant' },
    level: Number(v.level),
    expiresAt: v['expires-min'] ? new Date(now + Number(v['expires-min']) * 60_000).toISOString() : null,
    reason: v.reason,
    issuedAt: new Date(now).toISOString(),
    notAfter: new Date(now + 5 * 60_000).toISOString(),
    nonce: randomBytes(16).toString('base64url'),
  };
  const bytes = signingBytes(envelope as Json);
  const signatures = v.key.map((path) => {
    const priv = createPrivateKey(readFileSync(path, 'utf8'));
    return { kid: kidOf(createPublicKey(priv)), role: 'controller', sig: signBytes(priv, bytes) };
  });
  console.log(canonicalJson({ envelope, signatures } as Json));
} else {
  console.error('usage: ks-dev keygen <private.pem> | ks-dev sign …');
  process.exit(2);
}
