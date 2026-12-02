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

As in [PILOT.md](PILOT.md) §1 and §5: the `Kill-Switch Level 1` group, its Conditional Access policy,
the organisation-wide level-1 policy (Report-only or Off), and the object ids of your break-glass
accounts. Every policy must exclude the break-glass accounts.

## 2. Deploy

**Either** the button (latest release):

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fgithub.com%2Fmflorinj%2Fkill-switch-connector%2Freleases%2Flatest%2Fdownload%2Fazuredeploy.json)

Create a new resource group, fill in the parameters below, and set `uploaderObjectId` to your own
object id (`az ad signed-in-user show --query id -o tsv`).

**Or** Cloud Shell, with a specific version:

```bash
VERSION=v0.1.0
az group create -n rg-kill-switch -l westeurope
curl -fsSLO https://github.com/mflorinj/kill-switch-connector/releases/download/$VERSION/azuredeploy.json
az deployment group create -g rg-kill-switch -f azuredeploy.json \
  -p ksTenant=pilot ksEnforcer=pilot-m365 \
     level1GroupId=<group object id> \
     tenantLevel1PolicyIds=<policy object id> \
     breakGlassUserIds=<break-glass object id> \
     controllerKeys=<publicKeySpki 1>,<publicKeySpki 2> \
     uploaderObjectId=$(az ad signed-in-user show --query id -o tsv) \
  --query properties.outputs
```

Note the outputs `principalId`, `functionAppName` and `storageAccountName`. `mode` defaults to
`report-only`. The Function App is created without code; it does nothing until step 4.

## 3. Grant the Graph permissions

As a Privileged Role Administrator or Global Administrator:

```bash
bash infra/grant-graph-permissions.sh <principalId>
```

## 4. Install the package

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

**Update:** run `install.sh` again with the new version. Settings, state and the connector's key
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

After the test period (a week by default):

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
