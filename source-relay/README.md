# Kill-Switch source relay

For an application that should report security events to Kill-Switch but **has no identity of its
own** to keep a signing key in Key Vault — for example an Azure Static Web App with managed
functions. Applications with a managed identity sign their signals themselves (one key per
application) and do not need this.

```
application ──HMAC──▶ relay (Function App) ──ES256, own key in Key Vault──▶ Kill-Switch
```

- **One relay per application.** Each relay has its own key, its own pairing and its own source
  name, so one compromised application cannot pose as another.
- **The key never leaves Key Vault** (EC-HSM P-256, not exportable). The relay reads its public half
  once and asks Key Vault for each signature, then checks the signature itself before sending.
- **The application holds only a shared secret** (HMAC-SHA256). With it, someone can send the kinds on
  this relay's list, at level 0, within the rate limit — information only. They cannot sign anything,
  raise a level, send another kind or pose as another source. Run the setup with `--rotate-secret` to
  replace it.
- **Only codes and numbers.** The body has exactly `kind`, `count` and `windowMin`; any other field is
  refused, so nothing personal can pass.
- **Rate limits:** at most 4 signals per kind and 20 in total per hour (per instance).
- Level 0 and organisation scope always: a source never suggests a level (PROTOCOL.md §6.1, and the
  control plane refuses it anyway).

## The application's side

```
POST https://<relay>/api/signal
Content-Type: application/json
X-KS-Relay-Signature: t=<unix seconds>,n=<16–64 chars of [A-Za-z0-9_-]>,v1=<hex HMAC-SHA256(secret, "t.n.body")>

{"kind":"app_sms_cap","count":40,"windowMin":1440}
```

`202` sent · `400` refused field, kind or number · `401` HMAC, time (±5 min) or a nonce seen before ·
`429` rate limit · `502` Key Vault or the control plane · `503` not configured.

The application should never wait long (a few seconds at most) and never fail because the relay does
not answer.

## Setting it up

In the dashboard: Connectors → **Add a signal source** → *Your own app without its own identity*.
Then, signed in with `az login`:

```
bash source-relay/scripts/setup.sh --resource-group <the app's resource group> --prefix <name> \
  --source <source name> --kinds <kind1,kind2> --test-kind <kind_test> --env-out <file>
```

The script deploys `infra/main.bicep`, makes the key and the shared secret, deploys the code, pairs
the relay (you type the code from the guide and confirm the fingerprint there), sends a test signal
through the relay and, with `--env-out`, writes `KS_RELAY_URL` and `KS_RELAY_SECRET` to a file only
you can read, for the application's own setup script. `--show` reads only; `--test` sends a test
signal again.

Keep the resource group in the EU/EEA.
