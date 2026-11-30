# Deploying the connector to Azure

The connector runs as an Azure Function in a resource group in **your own** subscription. Everything
is in [infra/main.bicep](../infra/main.bicep):

| Resource | Why |
|---|---|
| Function App (Windows, Consumption) with a system-assigned managed identity | Runs a cycle every 30 seconds. No secrets. |
| Storage account (shared-key access **off**) | Functions host, connector state and audit (tables), the package, and the pilot's commands blob |
| Application Insights (Entra authentication only) and Log Analytics | Logs |

Microsoft Graph permissions are **not** granted by the template. Your administrator grants them with
[infra/grant-graph-permissions.sh](../infra/grant-graph-permissions.sh), which lists each one and
why.

Until the repository is public and has releases, the package is built in Cloud Shell and uploaded to
the storage account; the Function reads it with its managed identity. Later, "Deploy to Azure" uses
`azuredeploy.json` and `connector.zip` from a signed public release.

All commands below run in **Azure Cloud Shell** (Bash).

## 1. Prepare Entra

As in [PILOT.md](PILOT.md) §1 and §5: the `Kill-Switch Level 1` group, its Conditional Access policy,
the organisation-wide level-1 policy (Report-only or Off), and the object ids of your break-glass
accounts. Every policy must exclude the break-glass accounts.

## 2. Deploy

```bash
git clone https://github.com/mflorinj/kill-switch-connector && cd kill-switch-connector
az group create -n rg-kill-switch -l westeurope

az deployment group create -g rg-kill-switch -f infra/main.bicep \
  -p ksTenant=pilot ksEnforcer=pilot-m365 \
     level1GroupId=<group object id> \
     tenantLevel1PolicyIds=<policy object id> \
     breakGlassUserIds=<break-glass object id> \
     controllerKeys=<publicKeySpki 1>,<publicKeySpki 2> \
     uploaderObjectId=$(az ad signed-in-user show --query id -o tsv) \
  --query properties.outputs
```

Note the outputs `principalId`, `functionAppName` and `storageAccountName`. `mode` defaults to
`report-only`.

## 3. Grant the Graph permissions

As a Privileged Role Administrator or Global Administrator:

```bash
bash infra/grant-graph-permissions.sh <principalId>
```

## 4. Upload the package and start

```bash
bash scripts/package.sh connector.zip
az storage blob upload --auth-mode login --account-name <storageAccountName> \
  -c releases -n connector.zip -f connector.zip --overwrite
az functionapp restart -g rg-kill-switch -n <functionAppName>
```

A new role assignment can take a few minutes to apply. If the upload answers 403, wait and retry.

## 5. Send commands (pilot, before the control plane)

Sign commands as in [PILOT.md](PILOT.md) and upload them as a JSON array:

```bash
echo "[$(cat cmd.json)]" > commands.json
az storage blob upload --auth-mode login --account-name <storageAccountName> \
  -c commands -n commands.json -f commands.json --overwrite
```

The next cycle (within 30 seconds) decides and, in enforce mode, enforces it. Commands the
connector has already seen are ignored. A command is valid for 5 minutes after it is signed.

## 6. Watch

- Audit trail: `az storage entity query --auth-mode login --account-name <storageAccountName> -t killswitchaudit`
- Logs: Application Insights → Logs → `traces`.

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
