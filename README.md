# Kill-Switch Connector

**Status: early design. Not ready for use.**

The Kill-Switch Connector is the open-source enforcer for [Kill-Switch](https://kill-switch.com): an
emergency brake for an organisation's whole Microsoft 365, controlled from a phone.

It runs **in your own Azure subscription**. It is the only part of Kill-Switch with permissions in
your Microsoft 365, and it only acts on commands that it can verify itself:

- The Kill-Switch control plane alone can only **tighten**, and only up to a limit you set in the
  connector (default: level 1, Restricted).
- Anything above that limit needs a signature from one of **your** controllers, made on their
  iPhone (key in the Secure Enclave, never leaves the device).
- **Opening again always takes two of your controllers.** The control plane cannot open anything.
- Controller keys are enrolled in the connector and approved by your own administrator.

So even if Kill-Switch itself were compromised, an attacker could not open your systems, could not
act as one of your controllers, and could tighten no further than the limit you chose.

## What it does in Microsoft 365

| Level | One user / group | Whole organisation |
|---|---|---|
| 1 Restricted | Revoke sessions, require a new sign-in with MFA | Conditional Access: managed devices only, shorter sessions |
| 2 Quarantine | Block sign-in, revoke sessions and tokens, isolate the user's devices (Defender) | Block third-party apps, stop forwarding outside the organisation |
| 3 Lockdown | — | Conditional Access: block all sign-ins except break-glass accounts and controllers |

The Conditional Access policies are created **disabled** at install, so you can review exactly what
Kill-Switch would switch on. Break-glass accounts are always excluded.

## Design

- [PROTOCOL.md](PROTOCOL.md): commands, signatures and the rules the connector enforces.
- Azure Function (TypeScript) with a managed identity: no secrets stored.
- Commands are fetched outbound only: the connector polls the control plane. Its only inbound
  surface is a setup page behind sign-in with your own Entra ID ([PROTOCOL.md §9](PROTOCOL.md)),
  which you can switch off.

## Development

```bash
npm ci
npm run check      # typecheck + tests (Node 22.6 or later)
npm run vectors    # regenerate test-vectors/v1.json (keeps the test keys)
```

## License

[Apache License 2.0](LICENSE).
