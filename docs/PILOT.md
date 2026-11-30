# Trying the connector on your own tenant (pilot, level 1 for one user)

This is the first milestone of the connector: **level 1 (Restricted) for a single user**, enforced in
Microsoft 365, with the protocol's rules (tighten-only, two controllers to open) and report-only
mode. The Azure deployment ("Deploy to Azure"), the setup page and the Kill-Switch app come later;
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
