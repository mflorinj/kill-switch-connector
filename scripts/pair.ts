/**
 * Pairs this connector with the control plane (PROTOCOL.md §9.4), until the setup page does it.
 * Run by the organisation's administrator in Azure Cloud Shell, signed in with `az login` and with
 * the role Key Vault Crypto User on the enforcer key (the deployment gives it to `uploaderObjectId`):
 *
 *   node dist/scripts/pair.js --control-plane https://…/api --code ABCD-EFGH-IJKL-MNOP \
 *     --key https://<vault>.vault.azure.net/keys/enforcer-signing/<version>
 *
 * Prints the ids to set as KS_TENANT and KS_ENFORCER, and the key's fingerprint. Compare the
 * fingerprint with the one the control plane shows before confirming it there.
 */
import { parseArgs } from 'node:util';
import { AzureCliTokens, KeyVaultEnforcerKey, pairWithControlPlane } from '../src/connector/index.ts';
import { fingerprintOf } from '../src/protocol/index.ts';

const { values } = parseArgs({ options: { 'control-plane': { type: 'string' }, code: { type: 'string' }, key: { type: 'string' } } });
const base = values['control-plane'];
if (!base || !values.code || !values.key) throw new Error('usage: pair --control-plane <url> --code <code> --key <key vault key url>');

const key = await KeyVaultEnforcerKey.open(values.key, new AzureCliTokens());
const mine = fingerprintOf(key.publicKey);
const out = await pairWithControlPlane(base, values.code, key);
if (out.fingerprint !== mine) {
  throw new Error(`the control plane computed fingerprint ${out.fingerprint}, but this key is ${mine}: do not confirm it`);
}
console.log(JSON.stringify({ KS_TENANT: out.tenant, KS_ENFORCER: out.enforcer, fingerprint: mine }, null, 2));
console.error(`\nFingerprint ${mine}. Confirm exactly this fingerprint at the control plane.`);
