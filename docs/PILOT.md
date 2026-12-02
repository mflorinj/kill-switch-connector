# Trying the connector on your own tenant (pilot, level 1)

The connector enforces **level 1 (Restricted)** for a single user and for the whole organisation in
Microsoft 365, with the protocol's rules (tighten-only, two controllers to open) and report-only
mode. The Azure deployment ("Deploy to Azure") is in [DEPLOY.md](DEPLOY.md); the setup page and the Kill-Switch app come later;
until then you run one cycle at a time from Azure Cloud Shell, with your own sign-in.

Use a **test user**, never a real colleague, and keep at least one break-glass account excluded from
every policy below.

## What level 1 does for a user

1. Adds the user to the **Kill-Switch Level 1** group.
2. Revokes the user's sessions (`revokeSignInSessions`), once, when the level is first enforced.
3. A Conditional Access policy you create (below) targets the group: new sign-in with MFA, every
   time.

When the level ends (two controllers release it, or it expires), the connector removes the user from
the group. It only ever removes users it added itself.

## 1. Group and Conditional Access policy (once, by hand)

1. Entra admin centre → Groups → New group: security, assigned membership, name
   `Kill-Switch Level 1`. Note its **object id**.
2. Entra admin centre → Conditional Access → New policy `Kill-Switch Level 1 (users)`:
   - Users: include the group; **exclude your break-glass accounts**.
   - Target resources: all resources.
   - Grant: require multifactor authentication.
   - Session: sign-in frequency **every time**.
   - Enable policy: **Report-only** first. Switch it **On** when you are ready.

## 2. Build in Cloud Shell

```bash
git clone https://github.com/mflorinj/kill-switch-connector && cd kill-switch-connector
npm ci && npm run build
```

## 3. Controller keys (pilot only)

In production a controller's key lives in the iPhone's Secure Enclave. For the pilot, two people each
create a key file **outside the repository** and keep it to themselves:

```bash
node dist/scripts/ks-dev.js keygen ~/ks-controller.pem
```

It prints `publicKeySpki`, `kid` and `fingerprint`. Collect the two `publicKeySpki` values.

## 4. Run a cycle

Cloud Shell is already signed in as you; the connector uses that sign-in (an account that may manage
the group and revoke the test user's sessions). If Graph answers 403, that sign-in lacks a
permission.

```bash

export KS_TENANT=pilot KS_ENFORCER=pilot-m365
export KS_LEVEL1_GROUP_ID=<group object id>
export KS_CONTROLLER_KEYS=<publicKeySpki 1>,<publicKeySpki 2>
# KS_MODE defaults to report-only.
```

Raise the test user to level 1 (one controller is enough to tighten) and run a cycle:

```bash
node dist/scripts/ks-dev.js sign --tenant pilot --enforcer pilot-m365 --key ~/ks-controller.pem \
  --user <test user object id> --action raise --level 1 --expires-min 60 > cmd.json
echo "[$(cat cmd.json)]" > commands.json
node dist/scripts/run-once.js --state ks-state.json --commands commands.json
```

A command is valid for 5 minutes after it is signed. In report-only the report shows what the
connector **would** do (`plan.add`, `plan.revoke`) and changes nothing. Run it again with
`KS_MODE=enforce` to do it (sign a new command if the first one has expired; the state remembers
the level either way).

Open again: both controllers sign a release.

```bash
node dist/scripts/ks-dev.js sign --tenant pilot --enforcer pilot-m365 \
  --key ~/ks-controller.pem --key <second controller's key> \
  --user <test user object id> --action release --level 0 > cmd.json
echo "[$(cat cmd.json)]" > commands.json
KS_MODE=enforce node dist/scripts/run-once.js --state ks-state.json --commands commands.json
```

The state is in `ks-state.json` and the audit trail in `ks-state.json.audit.jsonl`.

## 5. Level 1 for the whole organisation

Organisation-wide level 1 switches on Conditional Access policies you have prepared. The connector
never creates or edits a policy; it only changes its state, and only for the policies you list.

1. Create a policy `Kill-Switch Level 1 (organisation)`, for example: all users; **exclude your
   break-glass accounts**; grant: require a compliant or hybrid-joined device; session: sign-in
   frequency 1 hour. Leave it in **Report-only** or **Off**.
2. Settings:

   ```bash
   export KS_TENANT_LEVEL1_POLICY_IDS=<policy object id>
   export KS_BREAK_GLASS_USER_IDS=<break-glass object id>[,<another>]
   ```

3. Sign with `--tenant-scope` instead of `--user …`.

What the connector does:

- Switches the policy **on** only if it excludes **every** break-glass account listed. Otherwise it
  refuses and reports which account is missing.
- Remembers the state the policy had (Report-only or Off) and puts it back when the level ends.
- A policy that was already on before Kill-Switch is left on.
- Never puts a break-glass account in the level-1 group, even if a command names one.

**Pilot warning.** During the pilot you run every cycle yourself, signed in as you. A policy that
blocks your own sign-in (for example, an unmanaged device) also blocks you from running the release.
For the pilot, also exclude your own account from the organisation-wide policy, or use a milder
policy (MFA and short sessions), and use `--expires-min`. In production the connector runs as a
managed identity, which user Conditional Access policies do not apply to.
