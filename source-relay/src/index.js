// Azure Functions entry point: one HTTP function, POST /api/signal. See relay.js.
import { app } from '@azure/functions';
import { createRelay } from './relay.js';
import { keyVaultSigner, managedIdentityTokens } from './vault.js';

const token = managedIdentityTokens();
const relay = createRelay({ signer: () => keyVaultSigner(String(process.env.KS_SOURCE_KEY_ID || '').trim(), token) });

app.http('signal', {
  methods: ['POST'],
  // The application authenticates with its HMAC (relay.js); no function key in a URL.
  authLevel: 'anonymous',
  route: 'signal',
  handler: async (req) => {
    const body = await req.text();
    const out = await relay.handle(req.headers.get('x-ks-relay-signature'), body);
    return { status: out.status, jsonBody: out.body, headers: { 'Cache-Control': 'no-store' } };
  },
});
