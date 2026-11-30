/**
 * Canonical JSON (PROTOCOL.md §3): keys sorted lexicographically (by UTF-16 code unit, as
 * Array.prototype.sort) at every level, no insignificant whitespace, `null` kept. Only the JSON
 * types the protocol uses are accepted; anything else is a programming error.
 */
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export function canonicalJson(value: Json): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('canonicalJson: only safe integers are allowed');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k] as Json)}`).join(',')}}`;
  }
  throw new Error(`canonicalJson: unsupported type ${typeof value}`);
}

/** The bytes every signature covers: "KS-CMD-v1\n" + canonical(envelope). */
export const SIGNING_PREFIX = 'KS-CMD-v1\n';

export function signingBytes(envelope: Json): Buffer {
  return Buffer.from(SIGNING_PREFIX + canonicalJson(envelope), 'utf8');
}
