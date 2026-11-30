# Kill-Switch Protocol — v1 (draft)

*Status: draft, 30 Nov 2026. Reference implementation: [src/protocol](src/protocol); test vectors:
[test-vectors/v1.json](test-vectors/v1.json). Breaking changes are allowed until v1 is tagged.*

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

- `action`: `raise` (to level 1–3) or `release` (to level 0–2). A `release` names the scope and the
  level it lowers **to**, and never carries an `expiresAt`: an opened level does not close again by
  itself.
- `seq`: strictly increasing per enforcer, assigned by the control plane. The enforcer rejects a
  `seq` not higher than its `lastSeq` (replay protection). `lastSeq` moves only when a command is
  authorised (applied or no-op), so a forged or unauthorised command can never block later ones.
  Gaps are allowed and reported.
- `notAfter`: after `issuedAt`, and at most 5 minutes after it. The enforcer rejects a command past
  `notAfter`, and one whose `issuedAt` is more than 2 minutes in the future (clock skew).
- `expiresAt` (raise only): `null` or a time after `issuedAt`.
- `reason`: a short machine code, never personal data or free text from a detector.

**Strict format.** Exactly these fields, no others, at every level (`scope` too). `id`, `tenant` and
`enforcer`: `[A-Za-z0-9_-]{1,80}`. Scope `id`: `[A-Za-z0-9._@-]{1,128}`. `seq`: a positive safe
integer. `reason`: `[a-z0-9_]{1,40}`. `nonce`: 16 random bytes as base64url (22 characters).
Timestamps: exactly the form `YYYY-MM-DDTHH:MM:SS.sssZ` (JavaScript `toISOString()`), a real date.
Anything else rejects the whole command, so two implementations can never disagree about what was
signed.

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

One to six signatures. `kid`: 22 base64url characters. The enforcer decides a key's role from **its
own** key lists, not from `role`: a `role` that does not match rejects the command.

## 5. Enforcer rules

For each command the enforcer:

1. Checks `v`, `tenant`, `enforcer`, `notAfter`, `issuedAt` and `seq` (section 3). Any failure:
   reject, nothing changes.
2. Verifies every signature against **its own** pinned and enrolled keys. One unknown `kid`, one
   mismatching `role` or one bad signature rejects the whole command, even next to valid ones.
3. Counts valid signatures: `P` = control plane (0 or 1, any of the pinned keys during a rotation),
   `C` = distinct enrolled controllers (the same controller twice counts once).
4. Applies the rule:

| Command | Allowed when |
|---|---|
| `raise` to level ≤ `platformMaxLevel` | `P = 1` or `C ≥ 1` |
| `raise` above `platformMaxLevel` | `C ≥ 1` (or `C ≥ 2` for tenant-wide level 3, if the organisation requires it) |
| `release` (any lowering, including a shorter expiry) | `C ≥ 2` |

5. A `raise` tightens when its level is higher than the level in force, or the same level with a
   later expiry or no expiry over an expiring one. An expired level counts as 0. A `raise` that does
   not tighten is a no-op. A `release` to a level not lower than the one in force is a no-op.
6. Executes the enforcement for the new effective state, then reports the result (section 6).

A rejected command never changes the state. Reject codes, in the order they are checked:

| Code | Meaning |
|---|---|
| `bad_command` | The signed command's shape (fields, 1–6 signatures, formats) |
| `bad_envelope` | The envelope breaks section 3 |
| `wrong_target` | `tenant` or `enforcer` is not this enforcer's |
| `bad_validity` | `notAfter` not after `issuedAt`, or more than 5 minutes after |
| `not_yet_valid` | `issuedAt` more than 2 minutes in the future |
| `expired` | Past `notAfter` |
| `replay` | `seq` not higher than `lastSeq` |
| `unknown_key` | A `kid` the enforcer does not know |
| `role_mismatch` | `role` does not match the enforcer's own list for that key |
| `bad_signature` | A signature does not verify over the canonical bytes |
| `not_authorized` | Valid signatures, but not enough of them for this command |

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

[test-vectors/v1.json](test-vectors/v1.json) holds test keys (P-256, **test only**, private keys
included), an enforcer configuration, canonical-JSON examples, and self-contained cases: each has a
starting state, a time, a signed command, and the expected decision (and reject code or next state).
Every reject code has at least one case. The expected decisions are written by hand in
[scripts/gen-vectors.ts](scripts/gen-vectors.ts), not computed by the implementation.

ECDSA signatures are randomised, so another implementation checks **verification and decisions**
against the vectors; for signing it checks that its own signatures verify with the published keys.

Run the reference tests with `npm run check` (Node 22.6 or later).

## Open points before v1

- Enrollment flow for controller keys in the enforcer (administrator approval UX).
- Rotation and revocation of the control-plane key and of controller keys.
- Per-controller limits (some controllers only for some groups or up to some level).
- Settled for v1: a `release` does not reference the `raise` it reverses; it names a scope and a
  lower level, so opening never depends on finding an old command.
