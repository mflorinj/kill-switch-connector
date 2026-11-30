/**
 * Keys (PROTOCOL.md §2): ECDSA P-256 with SHA-256, signatures DER-encoded, base64url without
 * padding. A key's id (kid) is base64url(SHA-256(SubjectPublicKeyInfo DER)), first 22 characters.
 */
import { createHash, createPublicKey, sign, verify, type KeyObject } from 'node:crypto';

export function b64url(buf: Buffer): string {
  return buf.toString('base64url');
}

export function fromB64url(s: string): Buffer | null {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]+$/.test(s)) return null;
  return Buffer.from(s, 'base64url');
}

/** A P-256 public key from PEM or base64url SPKI DER. Throws on anything else. */
export function publicKeyFrom(input: string): KeyObject {
  const key = input.includes('-----BEGIN')
    ? createPublicKey(input)
    : createPublicKey({ key: fromB64url(input) ?? Buffer.alloc(0), format: 'der', type: 'spki' });
  const details = key.asymmetricKeyDetails;
  if (key.asymmetricKeyType !== 'ec' || details?.namedCurve !== 'prime256v1') {
    throw new Error('only ECDSA P-256 keys are allowed');
  }
  return key;
}

export function spkiDer(key: KeyObject): Buffer {
  return key.export({ format: 'der', type: 'spki' });
}

export function kidOf(key: KeyObject): string {
  return b64url(createHash('sha256').update(spkiDer(key)).digest()).slice(0, 22);
}

export function signBytes(privateKey: KeyObject, bytes: Buffer): string {
  return b64url(sign('sha256', bytes, { key: privateKey, dsaEncoding: 'der' }));
}

export function verifyBytes(publicKey: KeyObject, bytes: Buffer, sig: string): boolean {
  const der = fromB64url(sig);
  if (!der || der.length < 8 || der.length > 72) return false;
  try {
    return verify('sha256', bytes, { key: publicKey, dsaEncoding: 'der' }, der);
  } catch {
    return false;
  }
}

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * A key's fingerprint for people to compare (PROTOCOL.md §9.3): the first 60 bits of
 * SHA-256(SPKI DER) as 12 base32 characters in groups of four, e.g. `K7QF-2MXA-9RTD`.
 */
export function fingerprintOf(key: KeyObject): string {
  const h = createHash('sha256').update(spkiDer(key)).digest();
  let bits = 0n;
  for (let i = 0; i < 8; i++) bits = (bits << 8n) | BigInt(h[i] as number);
  bits >>= 4n; // keep the first 60 bits
  let out = '';
  for (let i = 11; i >= 0; i--) out += BASE32[Number((bits >> BigInt(i * 5)) & 31n)];
  return `${out.slice(0, 4)}-${out.slice(4, 8)}-${out.slice(8, 12)}`;
}
