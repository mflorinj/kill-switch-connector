// The relay's own key in Key Vault, used with the Function's managed identity. The private key
// never leaves Key Vault: the relay reads the public half once and asks Key Vault for each signature.
import { createHash, createPublicKey } from 'node:crypto';
import { b64url, p1363ToDer } from './protocol.js';

const VAULT_RESOURCE = 'https://vault.azure.net';
const VAULT_API = '7.4';
const REFRESH_MARGIN_MS = 5 * 60_000;

export const KEY_ID = /^https:\/\/[a-z0-9-]{3,24}\.vault\.azure\.net\/keys\/[A-Za-z0-9-]{1,127}\/[0-9a-f]{32}$/;

/** App Service / Functions managed identity (IDENTITY_ENDPOINT + IDENTITY_HEADER). No SDK. */
export function managedIdentityTokens(env = process.env, fetchFn = fetch) {
  let cached = null;
  return async function token() {
    if (cached && cached.expiresAtMs - REFRESH_MARGIN_MS > Date.now()) return cached.token;
    if (!env.IDENTITY_ENDPOINT || !env.IDENTITY_HEADER) throw new Error('managed identity is not available');
    const url = new URL(env.IDENTITY_ENDPOINT);
    url.searchParams.set('resource', VAULT_RESOURCE);
    url.searchParams.set('api-version', '2019-08-01');
    const res = await fetchFn(url, { headers: { 'X-IDENTITY-HEADER': env.IDENTITY_HEADER } });
    if (!res.ok) throw new Error(`managed identity token: HTTP ${res.status}`);
    const body = await res.json();
    if (!body.access_token) throw new Error('managed identity token: no access_token');
    cached = { token: body.access_token, expiresAtMs: Number(body.expires_on) * 1000 };
    return cached.token;
  };
}

/** → { publicKey, sign(bytes) → base64url DER }. Throws if the key is not EC P-256. */
export async function keyVaultSigner(keyId, token, fetchFn = fetch) {
  if (!KEY_ID.test(keyId)) throw new Error('the key id must be a fixed key version in Key Vault');
  const res = await fetchFn(`${keyId}?api-version=${VAULT_API}`, { headers: { Authorization: `Bearer ${await token()}` } });
  if (!res.ok) throw new Error(`the key could not be read (${res.status})`);
  const jwk = (await res.json())?.key;
  if (!jwk || !['EC', 'EC-HSM'].includes(jwk.kty || '') || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) {
    throw new Error('the key must be EC P-256');
  }
  const publicKey = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' });
  return {
    publicKey,
    async sign(bytes) {
      const r = await fetchFn(`${keyId}/sign?api-version=${VAULT_API}`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${await token()}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ alg: 'ES256', value: b64url(createHash('sha256').update(bytes).digest()) }),
      });
      if (!r.ok) throw new Error(`Key Vault did not sign (${r.status})`);
      return b64url(p1363ToDer(Buffer.from(String((await r.json())?.value || ''), 'base64url')));
    },
  };
}
