/**
 * Access tokens without stored secrets: the Function's managed identity in Azure, or the Azure CLI
 * when running locally. No SDK, so the connector's dependencies stay few and readable.
 */
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

export const GRAPH_RESOURCE = 'https://graph.microsoft.com';
export const STORAGE_RESOURCE = 'https://storage.azure.com';

export interface TokenProvider {
  token(resource: string): Promise<string>;
}

interface Cached {
  token: string;
  expiresAtMs: number;
}

const REFRESH_MARGIN_MS = 5 * 60_000;

abstract class CachingTokens implements TokenProvider {
  private cache = new Map<string, Cached>();
  protected abstract fetchToken(resource: string): Promise<Cached>;
  async token(resource: string): Promise<string> {
    const c = this.cache.get(resource);
    if (c && c.expiresAtMs - REFRESH_MARGIN_MS > Date.now()) return c.token;
    const fresh = await this.fetchToken(resource);
    this.cache.set(resource, fresh);
    return fresh.token;
  }
}

/** App Service / Functions managed identity (IDENTITY_ENDPOINT + IDENTITY_HEADER). */
export class ManagedIdentityTokens extends CachingTokens {
  private readonly env: NodeJS.ProcessEnv;
  private readonly clientId?: string;
  constructor(env: NodeJS.ProcessEnv = process.env, clientId?: string) {
    super();
    this.env = env;
    this.clientId = clientId;
  }

  protected async fetchToken(resource: string): Promise<Cached> {
    const endpoint = this.env.IDENTITY_ENDPOINT;
    const header = this.env.IDENTITY_HEADER;
    if (!endpoint || !header) throw new Error('managed identity is not available (IDENTITY_ENDPOINT)');
    const url = new URL(endpoint);
    url.searchParams.set('resource', resource);
    url.searchParams.set('api-version', '2019-08-01');
    if (this.clientId) url.searchParams.set('client_id', this.clientId);
    const res = await fetch(url, { headers: { 'X-IDENTITY-HEADER': header } });
    if (!res.ok) throw new Error(`managed identity token: HTTP ${res.status}`);
    const body = (await res.json()) as { access_token?: string; expires_on?: string | number };
    if (!body.access_token) throw new Error('managed identity token: no access_token');
    return { token: body.access_token, expiresAtMs: Number(body.expires_on) * 1000 };
  }
}

/** The signed-in Azure CLI user (`az login`). For local runs only. */
export class AzureCliTokens extends CachingTokens {
  protected async fetchToken(resource: string): Promise<Cached> {
    const { stdout } = await promisify(execFile)('az', [
      'account', 'get-access-token', '--resource', resource, '--query', '{t:accessToken,e:expires_on}', '-o', 'json',
    ]);
    const body = JSON.parse(stdout) as { t: string; e: number };
    return { token: body.t, expiresAtMs: Number(body.e) * 1000 };
  }
}
