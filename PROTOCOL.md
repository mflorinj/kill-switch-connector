# Kill-Switch Protocol — v1 (draft)

*Status: draft, 30 Nov 2026; §6, §7 and §9.4 updated 1 Dec 2026; §6 `userPolicies` added 23 Dec 2026, repeated results 27 Dec 2026. Reference implementation: [src/protocol](src/protocol); test vectors:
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

A **scope** is `{ "type": "tenant" }`, `{ "type": "group", "id": "<id>" }`,
`{ "type": "user", "id": "<id>" }`, `{ "type": "country", "id": "<ISO code>" }` (§1.1) or
`{ "type": "travel", "id": "<user id>", "country": "<ISO code>" }` (§1.2). The effective level of a user is the highest level in force for
the user, any group the user is in, and the tenant.

A level may carry an `expiresAt`. An expired level counts as 0. Only tightening may set or extend an
expiry; shortening an expiry is a lowering.

### 1.1 Country scopes

`{ "type": "country", "id": "CN" }` (an ISO 3166-1 alpha-2 code in capitals) blocks sign-in from that
country for the whole organisation, for example during a password spray from abroad. It is not a
user, a group or the tenant, and does not change anyone's effective level.

- A `raise` of a country scope is to level 2 only, and must carry an `expiresAt` at most 7 days
  after `issuedAt`: a country block always ends by itself. It may be extended by a new `raise` with a
  later expiry.
- A `release` of a country scope is to level 0 only, and needs two controllers like every release.
- The enforcer keeps its own list of the countries the organisation works from (the connector:
  `KS_ALLOWED_COUNTRIES`). A `raise` of one of them, or of any country while the list is empty, is
  rejected with `protected_scope`, whoever signed it.
- The connector enforces the country scopes in force with one Conditional Access named location and
  one policy that blocks sign-in from it for everyone except the break-glass accounts.

### 1.2 Travel exceptions

*Draft, 11 Dec 2026.* An organisation can allow sign-in only from the countries it works from. A
**travel exception** opens one more country for one person, for a limited time:
`{ "type": "travel", "id": "<user object id>", "country": "ES" }`.

A travel exception **opens**, so it does not use `raise`/`release`. It has its own actions:

- `grant` opens it: `level` 1, and an `expiresAt` at most 30 days after `issuedAt`. A travel exception
  always ends by itself. A later `grant` with a later expiry extends it; one with an earlier expiry
  is a no-op (ending sooner is a `revoke`).
- `revoke` ends it early: `level` 0, `expiresAt` null.
- `grant` and `revoke` are only for travel scopes, and travel scopes only take `grant` and `revoke`.

Who may open, following rule 3 (opening takes two):

| Command | Allowed when |
|---|---|
| `grant` | `R = 1` and (`C ≥ 1` or the country is on the enforcer's own list of pre-approved travel countries), or `C ≥ 2` |
| `revoke` | `P = 1`, `R = 1` or `C ≥ 1` (ending early only tightens) |

`R` is a valid signature by a **requester** key (§2): the system a person asks for a travel exception
from (for example the organisation's workplace app). The requester signs only after the person
confirmed the trip on their own device, so `R` stands for the person. The control plane never counts for a `grant`: a
compromised control plane cannot open a country for anyone.

What each party can do alone, if compromised:

- **Control plane:** nothing. It cannot forge the requester's or a controller's signature.
- **Requester:** only a country on the organisation's pre-approved list (empty by default), for one
  person, for at most 30 days. Every grant is reported in the enforcer's status and the audit trail.
- **One controller:** nothing; a controller and the person, or two controllers.

The enforcer keeps its own list of pre-approved travel countries (the connector:
`KS_TRAVEL_COUNTRIES`) and its own requester keys (`KS_REQUESTER_KEYS`), set by the organisation's
administrator, never by the control plane.

The connector (with `KS_ALLOWED_ONLY` report-only or on) keeps one policy that blocks sign-in from
outside the allowed countries for everyone except the break-glass accounts and a travellers group.
People travelling to the same countries share a travel group and a policy that blocks sign-in
outside the allowed countries plus theirs. A person joins the travellers group only once they are
seen in their travel group, and leaves the travel group only once they are seen out of the
travellers group, so they are never outside both policies. A country block (§1.1) still applies to a
traveller.

#### 1.2.1 Planned travel

A `grant` may carry `startsAt` (the only optional envelope field): the exception is approved and
held from the moment it is applied, but opens sign-in only from `startsAt`. This lets a trip be
approved days before departure, so nobody has to approve it on the day, and keeps sign-in closed
until then.

- `startsAt` is after `issuedAt`, at most 30 days after it, and before `expiresAt`.
- `expiresAt` is at most 30 days after `startsAt` (after `issuedAt` when there is no `startsAt`).
- Only a `grant` may carry it. A `revoke` ends a planned exception before or after it starts.
- A new `grant` for the same person and country replaces the one held, start included. Two grants are
  never joined into one wider window.
- The status report (§7) carries `startsAt` for a planned exception that has not ended.

An enforcer that does not implement §1.2.1 rejects an envelope with `startsAt` as malformed
(`bad_envelope`): it never opens a planned trip early. A requester should therefore offer a later
departure only to organisations whose enforcer does.

## 2. Keys

| Key | Algorithm | Lives in | Enforcer learns it |
|---|---|---|---|
| Control plane | ECDSA P-256, SHA-256 | Control plane's HSM | At install, pinned in the enforcer's configuration |
| Controller | ECDSA P-256, SHA-256 | Controller's iPhone Secure Enclave | Enrolled in the enforcer, approved by the organisation's administrator |
| Requester | ECDSA P-256, SHA-256 | The requesting system's HSM (for example a Key Vault) | Enrolled in the enforcer by the organisation's administrator (§1.2) |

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

- `action`: `raise` (to level 1–3) or `release` (to level 0–2); `grant` and `revoke` for travel
  exceptions only (§1.2). A `release` names the scope and the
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

One to six signatures. `kid`: 22 base64url characters. `role`: `platform`, `controller` or
`requester` (§1.2). The enforcer decides a key's role from **its own** key lists, not from `role`: a
`role` that does not match rejects the command.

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
| `grant`, `revoke` (travel exceptions) | §1.2, §1.2.1 |

5. A `raise` tightens when its level is higher than the level in force, or the same level with a
   later expiry or no expiry over an expiring one. An expired level counts as 0. A `raise` that does
   not tighten is a no-op. A `release` to a level not lower than the one in force is a no-op.
6. Executes the enforcement for the new effective state, then reports the result (section 6): `applied`
   only when it has gone through in the system it enforces in, `failed:<code>` when it has not. The
   enforcer keeps trying, and reports `applied` for the same `seq` when it succeeds.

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
| `protected_scope` | A country block of a country the organisation works from, or with no such list (§1.1) |

The enforcer's state (levels per scope, highest `seq`, enrolled keys, `platformMaxLevel`) is stored
in the organisation's own environment. A lost or unreadable state is treated as "keep what is
enforced now": the enforcer never opens because it lost its memory.

## 6. Status and heartbeat

The enforcer sends its status to the control plane at least every 60 seconds (the connector: every
cycle, 30 seconds). The status is both the **heartbeat** and the **request for commands** (§7). It is
a request signed with the enforcer's own key (§9.4):

```json
{
  "request": {
    "v": 1,
    "type": "status",
    "enforcer": "<enforcer id>",
    "lastSeq": 42,
    "levels": [ { "scope": { "type": "user", "id": "…" }, "level": 1, "expiresAt": null } ],
    "results": [ { "seq": 42, "result": "applied" } ],
    "at": "2026-12-01T12:00:00.000Z",
    "nonce": "<128 random bits, base64url>"
  },
  "sig": "<base64url DER>"
}
```

- The signature covers the bytes `"KS-REQ-v1\n" + canonical(request)` (canonical JSON as in §3).
- `lastSeq`: the enforcer's `lastSeq`. `levels`: the levels in force (expired and level-0 scopes left
  out, at most 500). `results`: decisions since the last delivered status (at most 100), each
  `applied`, `noop`, `rejected:<code>` or `failed:<code>`.
- A `seq` can be reported again when its outcome changes (27 Dec 2026): `failed:<code>` when it could
  not be carried out, or stopped holding later; `applied` when it then succeeds; `failed:cleanup_<code>`
  when the level ended by itself but could not be undone; `noop` when an earlier failure no longer
  matters (the level ended, or the clean-up succeeded). Something that worked must be wrong for about
  two minutes before it is reported. The connector's codes: `scope_not_supported` (a group),
  `bad_id`, `break_glass`, `level_2_missing`, `policy_not_on`, `break_glass_not_excluded`,
  `country_refused`, `not_configured`, `not_permitted`, `throttled`, `not_ready`, `microsoft` (any
  other error). A receiver must accept codes it does not know. No ids or names are in a code.
- `levels` entries may carry `startsAt` (a planned travel exception, §1.2.1).
- `features` (optional): what the enforcer implements beyond the base protocol, and how it runs.
  `"planned_travel"` (§1.2.1): the control plane accepts a planned travel exception only for enforcers
  that report it. `"report_only"` (25 Dec 2026): the enforcer checks commands and reports `results`,
  but changes nothing (the test week), so the control plane must not present an `applied` result as a
  level that was closed or opened. A receiver ignores features it does not know. Absent: none; an
  older enforcer does not say that it runs in report-only.
- `allowedCountries` (optional): the countries sign-in is always allowed from (ISO codes, at most 250),
  so a requester can tell a person that no travel exception is needed. Absent: not said.
- `userPolicies` (optional, 23 Dec 2026): the state of the policies that enforce user levels 1 and 2,
  for example `[ { "level": 1, "state": "enabledForReportingButNotEnforced" }, { "level": 2, "state": "enabled" } ]`.
  `state` is `enabled`, `enabledForReportingButNotEnforced` (report-only), `disabled` or `missing`
  (the enforcer has no policy for that level). Anything but `enabled` means a user closed at that
  level is not held as the level promises (for the connector: level 1 forces no new MFA sign-in,
  level 2 blocks no sign-in); the control plane shows it as a warning for the organisation. Policies
  for organisation-wide levels are not listed: they are off until their level is in force. A level the
  enforcer could not read this time is left out. Absent: not said (an older enforcer, or not read yet
  since it started), so the control plane keeps what it was told last.
- `at` must be within 2 minutes of the control plane's clock and later than the enforcer's previous
  request; `nonce` is 16 random bytes. A status that is unsigned, stale or replayed is refused.

Signing the status means nobody else can read the commands waiting for an enforcer (they name
users), and nobody can keep a dead enforcer looking alive. The control plane shows a missing
heartbeat as an alarm; the enforcer does **not** change anything when it loses the control plane
(fail-open for availability, the levels already in force stay in force).

### 6.1 Signals

An enforcer may tell the control plane what it has seen, for example an application's own security
alarm. A signal is **never a command**: at most it suggests a level, which the control plane turns
into a draft that a controller must sign (§4). The control plane does not sign a draft that came from
a signal on its own, also within its limit.

```json
{
  "request": {
    "v": 1,
    "type": "signal",
    "enforcer": "<enforcer id>",
    "signal": {
      "id": "<8–80 of [A-Za-z0-9_-], the same for the same event>",
      "source": "<who saw it, [a-z0-9_-]{1,40}>",
      "kind": "<what it is, [a-z0-9_]{1,40}; also the reason code of the draft>",
      "scope": { "type": "user", "id": "<Entra object id>" },
      "level": 1,
      "occurredAt": "2026-12-03T12:00:00.000Z",
      "count": 60,
      "windowMin": 15,
      "country": null,
      "label": { "name": "Anna Hansen", "upn": "anna@example.com" }
    },
    "at": "2026-12-03T12:00:00.100Z",
    "nonce": "<128 random bits, base64url>"
  },
  "sig": "<base64url DER>"
}
```

- Signed like a status (§6), with the same freshness rules; `at` must be later than the enforcer's
  previous signal.
- `level` 0 is information only; 1–3 is a suggestion. `count`, `windowMin`, `country` (two letters)
  and `label` may be `null`. A signal with a country scope (§1.1) suggests blocking that country. `label` is for people only, like a command's label: never content.
- The same `id` twice is one signal (several instances, retries). The control plane may limit how
  many signals an enforcer sends and refuses the rest (`429`).
- Transport: `POST {control plane}/v1/enforcers/{enforcer}/signals` → `202 { "accepted": true, … }`.

## 7. Transport

Enforcer-initiated, outbound only, over HTTPS:

    POST {control plane}/v1/enforcers/{enforcer}/status   → { "commands": [ signed command, … ], "pending"?: true }

The answer holds the published commands with a `seq` higher than `lastSeq`, oldest first (at most
100). No inbound ports are needed for commands (the setup page in §9.2 is separate and can be
switched off). Command authenticity never depends on the transport; it comes from the signatures.

`pending: true` means the organisation has not yet confirmed the enforcer's fingerprint (§9.4): the
answer then holds no commands. It is information for the enforcer's log only and changes no decision.

## 8. Test vectors

[test-vectors/v1.json](test-vectors/v1.json) holds test keys (P-256, **test only**, private keys
included), an enforcer configuration, canonical-JSON examples, and self-contained cases: each has a
starting state, a time, a signed command, and the expected decision (and reject code or next state).
Every reject code has at least one case. The expected decisions are written by hand in
[scripts/gen-vectors.ts](scripts/gen-vectors.ts), not computed by the implementation.

ECDSA signatures are randomised, so another implementation checks **verification and decisions**
against the vectors; for signing it checks that its own signatures verify with the published keys.

Run the reference tests with `npm run check` (Node 22.6 or later).

## 9. Pairing and enrollment (draft)

Setting up must not give the control plane any power it does not already have under §5. Every trust
decision is made **in the enforcer**, by the organisation's administrator.

### 9.1 Where the control-plane key comes from

The control plane's public keys are **built into the enforcer release** (published and signed in this
repository), not passed as a deployment parameter by the control plane. A compromised control plane
therefore cannot pin a key of its own choosing at install. Adding or rotating a control-plane key
requires a new public release (see §9.6).

### 9.2 Setup page

The enforcer serves one small setup page in the organisation's own environment, behind sign-in with
the organisation's own identity provider (for Microsoft 365: Entra ID, the organisation's tenant
only) and an administrator role (`KillSwitch.Admin`). It is the enforcer's only inbound surface;
commands are still fetched outbound only (§7). The page can be switched off between setups.

### 9.3 Fingerprints

A key is shown to people as a **fingerprint**: the first 60 bits of SHA-256(SubjectPublicKeyInfo DER),
as 12 characters of RFC 4648 base32 in groups of four (for example `K7QF-2MXA-WRTD`). Two screens that
show the same fingerprint show the same key. A fingerprint is for comparison by people only; the
protocol itself identifies keys by `kid` (§2).

### 9.4 Pairing an enforcer with the control plane

1. At install the enforcer creates its own P-256 key (for Microsoft 365: in the organisation's Key
   Vault, non-exportable). It signs status and heartbeats (§6).
2. The control plane shows the administrator a one-time **pairing code** (valid 10 minutes, usable
   once): 16 base32 characters in groups of four, e.g. `ABCD-EFGH-IJKL-MNOP`.
3. The administrator enters the code on the setup page (until it exists: `scripts/pair.ts`). The
   enforcer sends the code and its public key to the control plane, outbound, as a request signed
   with that key (proof of possession):

   ```json
   { "request": { "v": 1, "type": "pair", "code": "ABCD-EFGH-IJKL-MNOP", "spki": "<base64url SPKI DER>",
                  "at": "…", "nonce": "…" },
     "sig": "<base64url DER over \"KS-REQ-v1\\n\" + canonical(request)>" }
   ```

   `POST {control plane}/v1/pair` answers `{ "tenant", "enforcer", "fingerprint" }`: the ids for the
   enforcer's configuration and the fingerprint the control plane computed.
4. Both the control plane and the setup page show the enforcer key's fingerprint. The administrator
   confirms they match. Until then the control plane delivers no commands to the enforcer.

Pairing only tells the control plane where to deliver commands and whose heartbeats to expect. It
grants nothing: the enforcer still accepts only what §5 allows.

### 9.5 Enrolling a controller

1. On the setup page the administrator chooses **Add controller** and the person (a user in the
   organisation's directory). The page shows a QR code with the enforcer id and a one-time
   enrollment nonce (valid 10 minutes).
2. The controller scans it in the Kill-Switch app. The app creates a P-256 key in the Secure Enclave
   and signs an enrollment request:

   ```json
   { "v": 1, "type": "enroll", "enforcer": "…", "nonce": "…", "subject": "<directory user id>",
     "spki": "<base64url SubjectPublicKeyInfo DER>", "issuedAt": "…" }
   ```

   signed over the bytes `"KS-ENROLL-v1\n" + canonical(request)` with the new key (proof of
   possession). The request may travel through the control plane, which only relays it.
3. The enforcer verifies the signature and the nonce (unused, unexpired, issued for this subject),
   and the setup page shows the key's fingerprint. The app shows the same fingerprint.
4. The administrator compares them and **approves** on the setup page. Only then is the key added
   to the enforcer's own list, with its role `controller`.

The nonce stops replays; the fingerprint comparison stops a relaying control plane from swapping in
a key of its own; the approval keeps the decision with the organisation.

### 9.6 Removal and rotation

- **Remove a controller** (lost phone, person leaves): the administrator removes the key on the
  setup page. It takes effect at once and needs no other signature.
- **Rotate a controller key**: enroll the new key (§9.5), then remove the old one.
- **Rotate a control-plane key**: a new enforcer release adds the new key next to the old; a later
  release removes the old one. An enforcer with automatic updates takes only releases that have been
  public for at least 7 days, so a new key can never arrive faster than people can review it.

## Open points before v1

- Pairing and enrollment (§9): draft; test vectors for enrollment and status requests to be added.
- Settled: enrollment uses the setup page (§9.2); test mode before enforcing defaults to one week.
- Per-controller limits (some controllers only for some groups or up to some level).
- Settled for v1: a `release` does not reference the `raise` it reverses; it names a scope and a
  lower level, so opening never depends on finding an old command.
