// The part of the Kill-Switch protocol a signal source needs (PROTOCOL.md §3, §6.1, §9.3, §9.4).
// Plain JavaScript so the relay needs no build step. The same rules as src/protocol/*.ts; the tests
// check this file against test-vectors/v1.json, so the two cannot drift apart unnoticed.
import { createHash, verify } from 'node:crypto';

/** Canonical JSON (§3): keys sorted at every level, no whitespace, only safe integers. */
export function canonicalJson(v) {
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return JSON.stringify(v);
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error('canonicalJson: only safe integers are allowed');
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  if (typeof v === 'object') {
    return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(',')}}`;
  }
  throw new Error(`canonicalJson: unsupported type ${typeof v}`);
}

export const REQUEST_PREFIX = 'KS-REQ-v1\n';

/** The bytes a source signs (§9.4): "KS-REQ-v1\n" + canonical(request). */
export const requestBytes = (request) => Buffer.from(REQUEST_PREFIX + canonicalJson(request), 'utf8');

export const b64url = (buf) => Buffer.from(buf).toString('base64url');
export const spkiDer = (key) => key.export({ format: 'der', type: 'spki' });

/** A DER ES256 signature over `bytes`, checked against `publicKey`. Never throws. */
export function verifyBytes(publicKey, bytes, sig) {
  if (typeof sig !== 'string' || !/^[A-Za-z0-9_-]+$/.test(sig)) return false;
  const der = Buffer.from(sig, 'base64url');
  if (der.length < 8 || der.length > 72) return false;
  try {
    return verify('sha256', bytes, { key: publicKey, dsaEncoding: 'der' }, der);
  } catch {
    return false;
  }
}

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** The fingerprint a person compares (§9.3): the first 60 bits of SHA-256(SPKI DER), base32. */
export function fingerprintOf(key) {
  const h = createHash('sha256').update(spkiDer(key)).digest();
  let bits = 0n;
  for (let i = 0; i < 8; i++) bits = (bits << 8n) | BigInt(h[i]);
  bits >>= 4n;
  let out = '';
  for (let i = 11; i >= 0; i--) out += BASE32[Number((bits >> BigInt(i * 5)) & 31n)];
  return `${out.slice(0, 4)}-${out.slice(4, 8)}-${out.slice(8, 12)}`;
}

/** Key Vault returns ES256 as r‖s (64 bytes); the protocol uses DER. */
export function p1363ToDer(rs) {
  if (rs.length !== 64) throw new Error('an ES256 signature must be 64 bytes');
  const int = (half) => {
    let s = 0;
    while (s < half.length - 1 && half[s] === 0) s++;
    const body = half[s] >= 0x80 ? Buffer.concat([Buffer.of(0), half.subarray(s)]) : half.subarray(s);
    return Buffer.concat([Buffer.of(0x02, body.length), body]);
  };
  const seq = Buffer.concat([int(rs.subarray(0, 32)), int(rs.subarray(32, 64))]);
  return Buffer.concat([Buffer.of(0x30, seq.length), seq]);
}
