/**
 * The enforcer's own key (PROTOCOL.md §9.4): it signs pairing and status requests to the control
 * plane. In Azure it is a non-exportable EC-HSM key in the organisation's own Key Vault, used by
 * the Function's managed identity; the private key never leaves the vault. Locally it is a PEM file.
 */
import { createHash, createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { b64url, signBytes, spkiDer, verifyBytes } from '../protocol/index.ts';
import type { TokenProvider } from './tokens.ts';

export const VAULT_RESOURCE = 'https://vault.azure.net';
const VAULT_API = '7.4';

export interface EnforcerKey {
  readonly publicKey: KeyObject;
  /** base64url SubjectPublicKeyInfo DER. */
  readonly spki: string;
  /** base64url DER ECDSA P-256 / SHA-256 signature. */
  sign(bytes: Buffer): Promise<string>;
}

/** Key Vault returns ES256 signatures as r‖s (64 bytes); the protocol uses DER. */
export function p1363ToDer(rs: Buffer): Buffer {
  if (rs.length !== 64) throw new Error('ES256 signature must be 64 bytes');
  const integer = (half: Buffer): Buffer => {
    let start = 0;
    while (start < half.length - 1 && half[start] === 0) start++;
    const body = (half[start] as number) >= 0x80 ? Buffer.concat([Buffer.of(0), half.subarray(start)]) : half.subarray(start);
    return Buffer.concat([Buffer.of(0x02, body.length), body]);
  };
  const seq = Buffer.concat([integer(rs.subarray(0, 32)), integer(rs.subarray(32, 64))]);
  return Buffer.concat([Buffer.of(0x30, seq.length), seq]);
}

export class KeyVaultEnforcerKey implements EnforcerKey {
  readonly publicKey: KeyObject;
  readonly spki: string;
  private readonly url: string;
  private readonly tokens: TokenProvider;
  private readonly fetchFn: typeof fetch;

  private constructor(url: string, publicKey: KeyObject, tokens: TokenProvider, fetchFn: typeof fetch) {
    this.url = url;
    this.publicKey = publicKey;
    this.spki = b64url(spkiDer(publicKey));
    this.tokens = tokens;
    this.fetchFn = fetchFn;
  }

  /** `keyUrl`: https://<vault>.vault.azure.net/keys/<name>/<version> (a pinned version). */
  static async open(keyUrl: string, tokens: TokenProvider, fetchFn: typeof fetch = fetch): Promise<KeyVaultEnforcerKey> {
    const u = new URL(keyUrl);
    if (u.protocol !== 'https:' || !u.hostname.endsWith('.vault.azure.net') || !/^\/keys\/[A-Za-z0-9-]{1,127}\/[0-9a-f]{32}$/.test(u.pathname)) {
      throw new Error('KS_ENFORCER_KEY must be https://<vault>.vault.azure.net/keys/<name>/<version>');
    }
    const url = `${u.origin}${u.pathname}`;
    const res = await fetchFn(`${url}?api-version=${VAULT_API}`, { headers: { Authorization: `Bearer ${await tokens.token(VAULT_RESOURCE)}` } });
    if (!res.ok) throw new Error(`enforcer key: HTTP ${res.status}`);
    const jwk = ((await res.json()) as { key?: Record<string, string> }).key;
    if (!jwk || !['EC', 'EC-HSM'].includes(jwk.kty ?? '') || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) {
      throw new Error('enforcer key must be an EC P-256 key');
    }
    const publicKey = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' });
    return new KeyVaultEnforcerKey(url, publicKey, tokens, fetchFn);
  }

  async sign(bytes: Buffer): Promise<string> {
    const res = await this.fetchFn(`${this.url}/sign?api-version=${VAULT_API}`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${await this.tokens.token(VAULT_RESOURCE)}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ alg: 'ES256', value: b64url(createHash('sha256').update(bytes).digest()) }),
    });
    if (!res.ok) throw new Error(`enforcer key sign: HTTP ${res.status}`);
    const value = ((await res.json()) as { value?: string }).value ?? '';
    const sig = b64url(p1363ToDer(Buffer.from(value, 'base64url')));
    if (!verifyBytes(this.publicKey, bytes, sig)) throw new Error('enforcer key: Key Vault signature does not verify');
    return sig;
  }
}

/** A PKCS#8 PEM file. For local runs only. */
export class FileEnforcerKey implements EnforcerKey {
  readonly publicKey: KeyObject;
  readonly spki: string;
  private readonly privateKey: KeyObject;
  private constructor(privateKey: KeyObject) {
    this.privateKey = privateKey;
    this.publicKey = createPublicKey(privateKey);
    this.spki = b64url(spkiDer(this.publicKey));
  }
  static async open(path: string): Promise<FileEnforcerKey> {
    const k = createPrivateKey(await readFile(path, 'utf8'));
    if (k.asymmetricKeyType !== 'ec' || k.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error('enforcer key must be P-256');
    return new FileEnforcerKey(k);
  }
  static fromKey(privateKey: KeyObject): FileEnforcerKey {
    return new FileEnforcerKey(privateKey);
  }
  async sign(bytes: Buffer): Promise<string> {
    return signBytes(this.privateKey, bytes);
  }
}
