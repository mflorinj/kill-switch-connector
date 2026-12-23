# Deploying the connector to Azure

The connector runs as an Azure Function in a resource group in **your own** subscription. Everything
is in [infra/main.bicep](../infra/main.bicep):

| Resource | Why |
|---|---|
| Function App (Flex Consumption, Linux, Node 24) with a system-assigned managed identity | Runs a cycle every 30 seconds. No secrets. |
| Storage account (shared-key access **off**) | Functions host, connector state and audit (tables), the package, and the pilot's commands blob |
| Key Vault Premium with the connector's own key (EC-HSM P-256, not exportable) | Signs pairing and status requests to the control plane. The Function may only use the key. |
| Application Insights (Entra authentication only) and Log Analytics | Logs |

Microsoft Graph permissions are **not** granted by the template. Your administrator grants them with
[infra/grant-graph-permissions.sh](../infra/grant-graph-permissions.sh), which lists each one and
why.

The connector is installed from a **public release**. Every release holds `azuredeploy.json` (the
template), `connector.zip` (the package), `install.sh` and `SHA256SUMS`, and GitHub attests (Sigstore)
that each file was built by this repository's release workflow from that tag. `install.sh` checks the
SHA-256 and the attestation before it installs anything, so you can see for yourself that the code
running in your subscription is the published code.

All commands below run in **Azure Cloud Shell** (Bash).

## 1. Prepare Entra

You need **at least one break-glass account** (better two): a cloud-only account with a long password
and a FIDO2 key, kept offline. Every Kill-Switch policy excludes them, and the connector never
switches on a policy that does not. Note their **object ids**.

That is all. The connector creates the rest itself on its first run (`setup`, on by default), from
the templates in [src/connector/templates.ts](../src/connector/templates.ts), which you can read
before you install:

| Created | What it does | State |
|---|---|---|
| Group `Kill-Switch Level 1` | Users at level 1 | empty |
| Group `Kill-Switch Level 2` | Users at level 2 and 3 | empty |
| Policy `Kill-Switch Level 1 (users)` | Members of the level-1 group: a new sign-in with MFA every time | **On** (the group is empty) |
| Policy `Kill-Switch Level 2 (users)` | Members of the level-2 group: sign-in blocked | **On** (the group is empty) |
| Policy `Kill-Switch Level 1 (organisation)` | Everyone: MFA, a new sign-in every hour, no persistent browser sessions | Off |
| Policy `Kill-Switch Level 2 (organisation)` | Everyone: only phishing-resistant MFA (passkey or FIDO2 key), a new sign-in every hour. No device management needed | Off |
| Policy `Kill-Switch Level 3 (organisation)` | Lockdown: every sign-in blocked | Off |

Every policy excludes the break-glass accounts; lockdown also excludes the accounts in
`lockdownExcludeUserIds`, if any. The connector switches the organisation-wide policies on at their
level (level 2 also switches on level 1's, and so on) and back to Off when the level ends. It
records what it changes before it changes it, and only ever undoes its own changes.

- **Already have some of them?** Groups and policies with exactly these names are used, not
  created again. A group policy created for a group that already existed starts in Report-only; switch
  it On yourself (step 1b). Ids in the settings (`level1GroupId`, `tenantLevel1PolicyIds`, …) always win.
- **Change them** in the Entra admin centre as you like (for example a stricter level 2 that only
  allows managed devices, if you manage them with Intune). Keep the names and the break-glass
  exclusions.
- **Before level 2 for the whole organisation:** people without a passkey (for example in Microsoft
  Authenticator) or a FIDO2 key cannot sign in while it is in force. Let the people who must keep
  working register one first.
- Organisation-wide **level 2 also switches off users' consent to apps** (`blockConsentAtLevel2`),
  and gives it back as it was when the level ends.
- Optional: user **level 2 also isolates the user's devices** in Microsoft Defender
  (`defenderIsolate=true`; needs Defender for Endpoint or Defender for Business, and
  `grant-graph-permissions.sh --defender`). Only the devices the connector isolated are released.
- Requires Entra ID P1 (Conditional Access) for the users Kill-Switch should protect, and
  **Conditional Access instead of security defaults**: while security defaults are on, Microsoft
  refuses to switch any policy On. Replace them first with your own policies (at least MFA for
  everyone and legacy sign-in blocked, both excluding the break-glass accounts), then switch
  security defaults off. Security defaults also cannot register a security key for a break-glass
  account. With security defaults still on, setup creates the group policies in report-only and
  says so; switch them On once security defaults are off (step 1b).
- Setup runs in report-only mode too: it is the only change the connector makes in report-only.

## 1b. Check that the user policies are On

Kill-Switch closes a user by putting them in a Kill-Switch group and signing them out. The group only
does something while its policy is **On**:

| Policy | While it is Report-only or Off |
|---|---|
| `Kill-Switch Level 1 (users)` | Level 1 forces **no** new MFA sign-in |
| `Kill-Switch Level 2 (users)` | Level 2 blocks **no** sign-in |

Setup creates them On, except in two cases: the group already existed before setup, or security
defaults were still on. Then they start in **Report-only**, and you must switch them On yourself.
The organisation-wide policies (`… (organisation)`) stay **Off**: the connector switches them on at
their level.

**Switch them On:** Entra admin centre → Conditional Access → Policies → open each of the
two policies above → *Enable policy*: **On** → Save. (With security defaults still on, Microsoft refuses;
replace them first, see step 1.)

**Check it**, any time after the first cycles:

- The two policies show State **On** in the policy list.
- The control plane shows no warning that the policies for closing a user are not On.
- The connector log has no line starting `WARNING: user level policies not enforced`. The connector
  reads the two policies every cycle, logs the warning when it appears or changes and every hour while
  it lasts, and reports their state in every status (PROTOCOL.md §6, `userPolicies`). In Application
  Insights:

  ```kusto
  traces | where message startswith "WARNING: user level policies not enforced" | top 1 by timestamp desc
  ```

  Or from Cloud Shell, as an administrator:

  ```bash
  az rest --method get --url "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?\$select=displayName,state" \
    --query "value[?starts_with(displayName,'Kill-Switch Level') && ends_with(displayName,'(users)')].{name:displayName,state:state}" -o table
  ```

  Both must say `enabled`.

## 2. Deploy (one button, no terminal)

Ask Kill-Switch for a **pairing code for the install button** (valid 24 hours, works once), then:

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fmflorinj%2Fkill-switch-connector%2Fdeploy%2Fazuredeploy.json)

Sign in as a **Global Administrator** (or Privileged Role Administrator with Owner on the
subscription), create a new resource group, and fill in:

| Field | |
|---|---|
| Break Glass User Ids | the break-glass accounts' object ids (step 1) |
| Pairing Code | the code from Kill-Switch |
| Control Plane Url | `https://panel.kill-switch.com/api` |
| Mode | `report-only` for the first week |

The rest has safe defaults. The deployment then, in one go:

1. creates the resources above;
2. **grants the Graph permissions** listed in [grant-graph-permissions.sh](../infra/grant-graph-permissions.sh)
   (`grantGraphPermissions`, on by default), as you;
3. **installs this release's package**: a short-lived deployment script downloads `connector.zip`,
   installs it only if its SHA-256 is the one in this release's attested template
   (`installVersion`, `installSha256`), and is deleted with its temporary storage afterwards.

Within a minute of the deployment, the connector pairs itself with the code and its log says
`paired as <id>. Confirm fingerprint XXXX-XXXX-XXXX-XXXX at the control plane`. Kill-Switch shows the
same fingerprint in the dashboard: compare and confirm it there. Until then the connector gets no
command; in the meantime it creates the Kill-Switch groups and policies (step 1).

Check before you deploy, if you like: the button reads `azuredeploy.json` from the branch `deploy`,
the same file as in the release (compare it with `SHA256SUMS` there), attested like the package
(`gh attestation verify azuredeploy.json --repo mflorinj/kill-switch-connector`). A specific version
is at `deploy/<version>/azuredeploy.json`.

### Or by hand (Cloud Shell)

Set `grantGraphPermissions=false`, leave `installVersion` empty and `pairingCode` empty, note the
outputs `principalId`, `functionAppName` and `storageAccountName`, and continue with steps 3, 4 and 5b.
`mode` defaults to `report-only`. The Function App is created without code; it does nothing until
step 4.

## 3. Grant the Graph permissions (by hand only)

As a Privileged Role Administrator or Global Administrator:

```bash
curl -fsSLO https://raw.githubusercontent.com/mflorinj/kill-switch-connector/$VERSION/infra/grant-graph-permissions.sh
bash grant-graph-permissions.sh <principalId>            # add --defender for device isolation
```

The first two cycles after step 4 create the groups and policies (step 1; a group's policy comes a cycle
after the group, once Microsoft shows the new group everywhere); the audit trail shows
`setup created: …`.

### Updating a connector from before setup

Grant the permissions again (the script only adds what is missing: `Group.Create` and
`Policy.ReadWrite.Authorization`), then install the new version. Your existing group and policy ids
stay in use; the connector finds or creates the rest (the level-2 group and policies, and the
organisation-wide policies you did not have).

## 4. Install the package (by hand, and updates)

```bash
gh auth login        # once: GitHub.com → HTTPS → Login with a web browser (any GitHub account)
curl -fsSLO https://github.com/mflorinj/kill-switch-connector/releases/download/$VERSION/install.sh
bash install.sh rg-kill-switch $VERSION
```

`install.sh` downloads `connector.zip`, checks its SHA-256 against `SHA256SUMS` and GitHub's build
attestation (built by `.github/workflows/release.yml` from `refs/tags/$VERSION`), and only then
installs it. You can check by hand too:

```bash
gh attestation verify connector.zip --repo mflorinj/kill-switch-connector \
  --signer-workflow mflorinj/kill-switch-connector/.github/workflows/release.yml --source-ref refs/tags/$VERSION
```

**Update:** deploy the button again into the same resource group with the same values (it installs
the newest release), or run `install.sh` again with the new version. Settings, state and the connector's key
stay as they are.

## 5. Send commands (pilot, before the control plane)

Sign commands as in [PILOT.md](PILOT.md) and upload them as a JSON array:

```bash
echo "[$(cat cmd.json)]" > commands.json
az storage blob upload --auth-mode login --account-name <storageAccountName> \
  -c commands -n commands.json -f commands.json --overwrite
```

The next cycle (within 30 seconds) decides and, in enforce mode, enforces it. Commands the
connector has already seen are ignored. A command is valid for 5 minutes after it is signed.

## 5b. Connect to the control plane

**The simple way (no terminal):** ask Kill-Switch for a pairing code *for the install button*
(valid 24 hours, works once) and put it in the deployment's `pairingCode` field, with
`controlPlaneUrl` set to the control plane URL. On its first run the connector pairs itself with
its own key and keeps the ids in its state table. Its log says
`paired as <id>. Confirm fingerprint XXXX-XXXX-XXXX-XXXX at the control plane`: confirm exactly that
fingerprint there. Until then the connector gets no command.

**By hand**, with a code valid 10 minutes:

Instead of the commands blob, the connector can fetch commands from the Kill-Switch control plane.
Every status it sends is signed with its own key in your Key Vault (PROTOCOL.md §6–7), and the
control plane's public key is built into the release (`src/release/platform-keys.ts`).

1. Kill-Switch gives you a one-time **pairing code** (valid 10 minutes) and the control plane URL.
2. Pair, as the administrator from the deployment (`uploaderObjectId`, which has Key Vault Crypto
   User on the connector key):

   ```bash
   KEY=$(az deployment group show -g rg-kill-switch -n azuredeploy --query properties.outputs.enforcerKeyId.value -o tsv)
   curl -fsSLO https://github.com/mflorinj/kill-switch-connector/releases/download/$VERSION/connector.zip
   unzip -q -o connector.zip -d ks-connector
   node ks-connector/dist/scripts/pair.js --control-plane <control plane URL> --code <pairing code> --key $KEY
   ```

   It prints `KS_TENANT`, `KS_ENFORCER` and the key's **fingerprint**, and stops if the control
   plane computed another fingerprint than the key's own.
3. Compare the fingerprint with the one the control plane shows, and confirm it there.
4. Point the connector at the control plane:

   ```bash
   az functionapp config appsettings set -g rg-kill-switch -n <functionAppName> --settings \
     KS_TENANT=<KS_TENANT> KS_ENFORCER=<KS_ENFORCER> KS_CONTROL_PLANE_URL=<control plane URL>
   az functionapp restart -g rg-kill-switch -n <functionAppName>
   ```

   A new enforcer id starts with a fresh state. Release every level first if the connector was
   enforcing anything under its old id. Use the same values for `ksTenant`, `ksEnforcer` and
   `controlPlaneUrl` if you deploy the template again.

The connector now sends a signed status every cycle and the control plane shows it online. In
report-only mode nothing in Microsoft 365 changes, whatever the control plane sends.

## 6. Watch

- Audit trail: `az storage entity query --auth-mode login --account-name <storageAccountName> -t killswitchaudit`
- Logs: Application Insights → Logs → `traces`.
- Deployment: `az functionapp deployment list -g rg-kill-switch -n <functionAppName> -o table`.

## 7. Enforce

After the test period (a week by default), and once step 1b shows both user policies On:

```bash
az functionapp config appsettings set -g rg-kill-switch -n <functionAppName> --settings KS_MODE=enforce
```

(With the setup page this becomes "Slå skarpt til", signed by two controllers.)

## Uninstall

1. Release every level (two controllers), so the connector switches its policies back and removes
   its group members, and check the audit trail.
2. `az group delete -n rg-kill-switch`. The managed identity, and with it the Graph permissions, go
   with the Function App.
3. Delete the Kill-Switch group and policies in Entra if you no longer want them.
