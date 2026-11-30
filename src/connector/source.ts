/**
 * Where commands come from. The connector always fetches (outbound only, PROTOCOL.md §7); a command's
 * authenticity comes from its signatures, never from the transport.
 */
import { readFile } from 'node:fs/promises';

export const MAX_COMMANDS_PER_FETCH = 100;
const MAX_RESPONSE_BYTES = 1_000_000;

export interface CommandSource {
  /** Signed commands, possibly newer than `afterSeq`. Unparsed: the protocol checks them. */
  fetch(afterSeq: number): Promise<unknown[]>;
}

/** The control plane: GET {base}/v1/enforcers/{enforcer}/commands?after={seq} → { commands: [...] }. */
export class HttpCommandSource implements CommandSource {
  private readonly base: URL;
  private readonly enforcer: string;
  private readonly fetchFn: (url: string) => Promise<Response>;
  constructor(
    base: string,
    enforcer: string,
    fetchFn: (url: string) => Promise<Response> = (u) => fetch(u, { redirect: 'error' }),
  ) {
    this.enforcer = enforcer;
    this.fetchFn = fetchFn;
    this.base = new URL(base.endsWith('/') ? base : `${base}/`);
    const local = this.base.hostname === 'localhost' || this.base.hostname === '127.0.0.1';
    if (this.base.protocol !== 'https:' && !(local && this.base.protocol === 'http:')) {
      throw new Error('the control plane must be reached over HTTPS');
    }
  }

  async fetch(afterSeq: number): Promise<unknown[]> {
    const url = new URL(`v1/enforcers/${encodeURIComponent(this.enforcer)}/commands`, this.base);
    url.searchParams.set('after', String(afterSeq));
    const res = await this.fetchFn(url.toString());
    if (!res.ok) throw new Error(`control plane: HTTP ${res.status}`);
    const text = await res.text();
    if (text.length > MAX_RESPONSE_BYTES) throw new Error('control plane: response too large');
    const body = JSON.parse(text) as { commands?: unknown };
    if (!Array.isArray(body.commands)) throw new Error('control plane: no commands array');
    return body.commands.slice(0, MAX_COMMANDS_PER_FETCH);
  }
}

/** A JSON file with an array of signed commands. For local runs and the pilot before the control plane. */
export class FileCommandSource implements CommandSource {
  private readonly path: string;
  constructor(path: string) {
    this.path = path;
  }
  async fetch(): Promise<unknown[]> {
    const text = await readFile(this.path, 'utf8').catch((e: NodeJS.ErrnoException) => {
      if (e.code === 'ENOENT') return '[]';
      throw e;
    });
    const v: unknown = JSON.parse(text);
    if (!Array.isArray(v)) throw new Error('commands file must hold a JSON array');
    return v.slice(0, MAX_COMMANDS_PER_FETCH);
  }
}
