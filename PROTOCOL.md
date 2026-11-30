# Kill-Switch Protocol — v1 (draft)

*Status: draft, 30 Nov 2026. Not yet implemented. Breaking changes are allowed until v1 is tagged.*

The Kill-Switch protocol lets a **control plane** (kill-switch.com) and an organisation's
**controllers** (people with the Kill-Switch app) close an organisation's systems in steps, through an
**enforcer** that runs in the organisation's own environment. The first enforcer is the
[Kill-Switch Connector](README.md) for Microsoft 365.

The protocol assumes the control plane **can be compromised**. Its guarantees hold anyway:

1. **Tighten-only automation.** A command signed by the control plane alone can only raise a level,
   and only up to a limit the organisation sets locally in the enforcer (`platformMaxLevel`,
   default 1).
2. **Humans above the limit.** Raising beyond `platformMaxLevel` requires at least one controller
   signature (the organisation can require two for organisation-wide level 3).
3. **Opening always takes two people.** Lowering or releasing a level requires signatures from two
   different enrolled controllers. The control plane cannot open anything.
4. **The enforcer decides.** It verifies every signature itself, keeps its own state, and never
   trusts a level, a key or a limit it receives from the control plane.
5. **Keys stay where they belong.** Controller private keys never leave the controller's device
   (iPhone Secure Enclave). Controller public keys are enrolled **in the enforcer**, approved by the
   organisation's own administrator, never pushed by the control plane alone.

## 1. Levels and scopes

| Level | Name | Meaning |
|---|---|---|
| 0 | Normal | Nothing closed |
| 1 | Restricted | Bulk data paths closed; sessions shortened (enforcer-specific) |
| 2 | Quarantine | The scope is shut out; sessions and tokens revoked |
| 3 | Lockdown | Everything closed except break-glass access |

A **scope** is `{ "type": "tenant" }`, `{ "type": "group", "id": "<id>" }` or
`{ "type": "user", "id": "<id>" }`. The effective level of a user is the highest level in force for
the user, any group the user is in, and the tenant.

A level may carry an `expiresAt`. An expired level counts as 0. Only tightening may set or extend an
expiry; shortening an expiry is a lowering.

## 2. Keys

| Key | Algorithm | Lives in | Enforcer learns it |
|---|---|---|---|
| Control plane | ECDSA P-256, SHA-256 | Control plane's HSM | At install, pinned in the enforcer's configuration |
| Controller | ECDSA P-256, SHA-256 | Controller's iPhone Secure Enclave | Enrolled in the enforcer, approved by the organisation's administrator |

P-256 is used everywhere because the Secure Enclave supports only P-256. Signatures are DER-encoded
and transported as base64url.

A key is identified by `kid` = base64url(SHA-256(SubjectPublicKeyInfo DER)), first 22 characters.

## 3. Command envelope

```json
{
  "v": 1,
  "id": "cmd_01J…",
  "tenant": "<organisation id at the control plane>",
  "enforcer": "<enforcer id>",
  "seq": 42,
  "action": "raise",
  "scope": { "type": "user", "id": "<entra object id>" },
  "level": 2,
  "expiresAt": null,
  "reason": "risky_user",
  "issuedAt": "2026-11-30T12:00:00.000Z",
  "notAfter": "2026-11-30T12:05:00.000Z",
  "nonce": "<128 random bits, base64url>"
}
```

- `action`: `raise` or `release`. A `release` names the scope and the level it lowers **to**.
- `seq`: strictly increasing per enforcer, assigned by the control plane. The enforcer rejects a
  `seq` it has seen or one lower than the highest it has executed (replay protection), and reports
  gaps.
- `notAfter`: at most 5 minutes after `issuedAt`. The enforcer rejects expired commands and those
  issued more than 2 minutes in the future (clock skew).
- `reason`: a short machine code, never personal data or free text from a detector.

**Canonical form:** the envelope serialised as JSON with keys sorted lexicographically at every level,
no insignificant whitespace, UTF-8, `null` kept. Signatures are over the bytes
`"KS-CMD-v1\n" + canonical(envelope)`.

## 4. Signed command

```json
{
  "envelope": { … },
  "signatures": [
    { "kid": "<control plane kid>", "role": "platform",   "sig": "<base64url DER>" },
    { "kid": "<controller kid>",    "role": "controller", "sig": "<base64url DER>" }
  ]
}
```

A controller signs on the device after biometric unlock, over exactly the same bytes. The app shows
the envelope's scope, level and reason in plain language before signing.

## 5. Enforcer rules

For each command the enforcer:

1. Checks `v`, `tenant`, `enforcer`, `notAfter`, `issuedAt` and `seq` (section 3). Any failure:
   reject, nothing changes.
2. Verifies every signature against **its own** pinned and enrolled keys. Unknown `kid` or a bad
   signature: reject the whole command.
3. Counts valid signatures: `P` = control plane (0 or 1), `C` = distinct enrolled controllers.
4. Applies the rule:

| Command | Allowed when |
|---|---|
| `raise` to level ≤ `platformMaxLevel` | `P = 1` or `C ≥ 1` |
| `raise` above `platformMaxLevel` | `C ≥ 1` (or `C ≥ 2` for tenant-wide level 3, if the organisation requires it) |
| `release` (any lowering, including a shorter expiry) | `C ≥ 2` |

5. A `raise` that would not tighten (same or lower level, shorter or equal expiry) is accepted as a
   no-op and reported as such.
6. Executes the enforcement for the new effective state, then reports the result (section 6).

The enforcer's state (levels per scope, highest `seq`, enrolled keys, `platformMaxLevel`) is stored
in the organisation's own environment. A lost or unreadable state is treated as "keep what is
enforced now": the enforcer never opens because it lost its memory.

## 6. Status and heartbeat

The enforcer reports, signed with its own key (P-256, enrolled at install):

```json
{ "v": 1, "enforcer": "…", "seq": 42, "levels": [ … ], "result": "applied", "at": "…" }
```

`result`: `applied`, `noop`, `rejected:<code>` or `failed:<code>`. A heartbeat is the same message
without a command, at least every 60 seconds. The control plane shows a missing heartbeat as an
alarm; the enforcer does **not** change anything when it loses the control plane (fail-open for
availability, the levels already in force stay in force).

## 7. Transport

Enforcer-initiated, outbound only: the enforcer polls the control plane over HTTPS (TLS 1.3) for
commands newer than its `seq`. No inbound ports in the organisation's environment. Command
authenticity never depends on the transport; it comes from the signatures.

## 8. Test vectors

To be added with the reference implementation: keys, envelopes, canonical bytes, signatures, and the
expected accept/reject decision for each rule in section 5.

## Open points before v1

- Enrollment flow for controller keys in the enforcer (administrator approval UX).
- Rotation and revocation of the control-plane key and of controller keys.
- Whether `release` should carry the `seq` of the `raise` it reverses.
