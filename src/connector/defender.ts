/**
 * Microsoft Defender for Endpoint (or Defender for Business): isolate a user's devices at user
 * level 2, and release only the devices the connector isolated. Optional (KS_DEFENDER_ISOLATE).
 *
 * Application permissions on "WindowsDefenderATP", granted only when isolation is switched on:
 * - Machine.Read.All — find a device by its Entra device id.
 * - Machine.Isolate — isolate and release it.
 */
import { GraphError, isGuid, type Fetch } from './graph.ts';
import type { TokenProvider } from './tokens.ts';

export const DEFENDER_RESOURCE = 'https://api.securitycenter.microsoft.com';
const BASE = 'https://api.securitycenter.microsoft.com/api';
const MACHINE = /^[0-9a-f]{40}$/i;

export interface Defender {
  /** Defender machine ids for an Entra device id. */
  machinesForDevice(aadDeviceId: string): Promise<string[]>;
  isolate(machineId: string, comment: string): Promise<void>;
  release(machineId: string, comment: string): Promise<void>;
}

export class DefenderClient implements Defender {
  private readonly tokens: TokenProvider;
  private readonly fetchFn: Fetch;
  constructor(tokens: TokenProvider, fetchFn: Fetch = (u, i) => fetch(u, i)) {
    this.tokens = tokens;
    this.fetchFn = fetchFn;
  }

  private async call(method: string, url: string, body?: unknown): Promise<Response> {
    if (!url.startsWith(`${BASE}/`)) throw new GraphError(0, 'bad_url', 'refusing a non-Defender URL');
    const token = await this.tokens.token(DEFENDER_RESOURCE);
    return this.fetchFn(url, {
      method,
      headers: { Authorization: `Bearer ${token}`, ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  }

  async machinesForDevice(aadDeviceId: string): Promise<string[]> {
    if (!isGuid(aadDeviceId)) throw new GraphError(0, 'bad_id', 'device id is not an object id');
    const filter = encodeURIComponent(`aadDeviceId eq '${aadDeviceId.toLowerCase()}'`);
    const res = await this.call('GET', `${BASE}/machines?$filter=${filter}&$select=id`);
    if (!res.ok) throw new GraphError(res.status, 'defender_error', `find machine: HTTP ${res.status}`);
    const b = (await res.json()) as { value?: { id?: unknown }[] };
    return (b.value ?? []).map((m) => m.id).filter((id): id is string => typeof id === 'string' && MACHINE.test(id)).map((id) => id.toLowerCase());
  }

  private async action(machineId: string, what: 'isolate' | 'unisolate', body: Record<string, unknown>): Promise<void> {
    if (!MACHINE.test(machineId)) throw new GraphError(0, 'bad_id', 'not a Defender machine id');
    const res = await this.call('POST', `${BASE}/machines/${machineId.toLowerCase()}/${what}`, body);
    if (res.ok) return;
    // A request for the same action already pending, or the device is already in that state.
    if (res.status === 400 || res.status === 409) {
      const text = await res.text();
      if (/already|ActiveRequestAlreadyExists/i.test(text)) return;
    }
    throw new GraphError(res.status, 'defender_error', `${what}: HTTP ${res.status}`);
  }

  isolate(machineId: string, comment: string): Promise<void> {
    return this.action(machineId, 'isolate', { Comment: comment.slice(0, 200), IsolationType: 'Full' });
  }

  release(machineId: string, comment: string): Promise<void> {
    return this.action(machineId, 'unisolate', { Comment: comment.slice(0, 200) });
  }
}
