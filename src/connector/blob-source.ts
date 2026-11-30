/**
 * Commands from a blob in the organisation's own storage account, read with the managed identity.
 * For the pilot before the control plane exists: an administrator uploads a JSON array of signed
 * commands. As with any source, authenticity comes from the signatures, not from the blob.
 */
import { MAX_COMMANDS_PER_FETCH, type CommandSource } from './source.ts';
import { STORAGE_RESOURCE, type TokenProvider } from './tokens.ts';

const MAX_BYTES = 1_000_000;

export class BlobCommandSource implements CommandSource {
  private readonly url: string;
  private readonly tokens: TokenProvider;
  private readonly fetchFn: (url: string, init: RequestInit) => Promise<Response>;
  constructor(url: string, tokens: TokenProvider, fetchFn: (url: string, init: RequestInit) => Promise<Response> = (u, i) => fetch(u, i)) {
    const u = new URL(url);
    if (u.protocol !== 'https:' || !u.hostname.endsWith('.blob.core.windows.net') || u.search) {
      throw new Error('commands blob must be https://<account>.blob.core.windows.net/<container>/<name>, without a SAS');
    }
    this.url = u.toString();
    this.tokens = tokens;
    this.fetchFn = fetchFn;
  }

  async fetch(): Promise<unknown[]> {
    const res = await this.fetchFn(this.url, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${await this.tokens.token(STORAGE_RESOURCE)}`,
        'x-ms-version': '2020-12-06',
        'x-ms-date': new Date().toUTCString(),
      },
    });
    if (res.status === 404) return [];
    if (!res.ok) throw new Error(`commands blob: HTTP ${res.status}`);
    const text = await res.text();
    if (text.length > MAX_BYTES) throw new Error('commands blob too large');
    const v: unknown = JSON.parse(text);
    if (!Array.isArray(v)) throw new Error('commands blob must hold a JSON array');
    return v.slice(0, MAX_COMMANDS_PER_FETCH);
  }
}
