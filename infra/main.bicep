// Kill-Switch Connector: everything in one resource group in the organisation's own subscription.
//
// - Function App on Flex Consumption (Linux, Node 24) with a system-assigned managed identity. No
//   secrets: the identity reads Microsoft Graph and the storage account; shared-key access is off.
// - Storage account: the Functions host, the connector's state and audit (tables), the package
//   (container "releases", installed with scripts/install.sh after its attestation is verified)
//   and, for the pilot, the commands blob.
// - Key Vault Premium with the connector's own key (EC-HSM P-256, not exportable): it signs pairing
//   and status requests to the control plane (PROTOCOL.md §6, §9.4). The Function may only use it.
// - Application Insights (Entra authentication only) for logs.
//
// - With grantGraphPermissions (default), the deployment grants the managed identity exactly the
//   Microsoft Graph permissions listed below (graphPermissions), as the administrator who deploys
//   (Privileged Role Administrator or Global Administrator). Off: grant them with
//   infra/grant-graph-permissions.sh instead.
// - With installVersion (set in every release's azuredeploy.json), a deployment script downloads
//   that release's connector.zip, checks its SHA-256 against installSha256 (also set by the release,
//   in this attested template) and installs it. Empty: install with scripts/install.sh instead.

targetScope = 'resourceGroup'

extension microsoftGraphV1

@description('Azure region.')
param location string = resourceGroup().location

@description('Short name used in resource names (lower-case letters and digits).')
@minLength(3)
@maxLength(12)
param namePrefix string = 'killswitch'

@description('One-time pairing code from the control plane (XXXX-XXXX-XXXX-XXXX). The connector pairs itself on its first run; then confirm its fingerprint at the control plane. Leave empty when you set ksTenant and ksEnforcer yourself.')
param pairingCode string = ''

@description('Organisation id at the Kill-Switch control plane (KS_TENANT). Empty with a pairing code.')
param ksTenant string = ''

@description('This connector\'s id at the control plane (KS_ENFORCER). Empty with a pairing code.')
param ksEnforcer string = ''

@description('Lowest TLS version the Function App accepts (incoming). The connector has only a timer trigger: nothing calls its site, so 1.3 is safe. 1.2 rolls back.')
@allowed([
  '1.2'
  '1.3'
])
param minTlsVersion string = '1.3'

@description('Start in report-only (recommended for the first week) or enforce.')
@allowed([
  'report-only'
  'enforce'
])
param mode string = 'report-only'

@description('Highest level the control plane may reach alone (0-3).')
@minValue(0)
@maxValue(3)
param platformMaxLevel int = 1

@description('Organisation-wide level 3 needs two controllers.')
param requireTwoForLockdown bool = true

@description('create: the connector finds its groups and policies by name and creates what is missing (src/connector/templates.ts). off: only the ids below.')
@allowed([
  'create'
  'off'
])
param setup string = 'create'

@description('Object id of the Kill-Switch Level 1 group. Empty: setup finds or creates it.')
param level1GroupId string = ''

@description('Object id of the Kill-Switch Level 2 group. Empty: setup finds or creates it.')
param level2GroupId string = ''

@description('Conditional Access policy ids for organisation-wide level 1, comma-separated. Empty: setup.')
param tenantLevel1PolicyIds string = ''

@description('Conditional Access policy ids for organisation-wide level 2, comma-separated. Empty: setup.')
param tenantLevel2PolicyIds string = ''

@description('Conditional Access policy ids for organisation-wide level 3 (lockdown), comma-separated. Empty: setup.')
param tenantLevel3PolicyIds string = ''

@description('Organisation-wide level 2 also switches off users\' consent to apps.')
param blockConsentAtLevel2 bool = true

@description('User level 2 also isolates the user\'s devices in Microsoft Defender (needs Defender for Endpoint or Business, and grant-graph-permissions.sh --defender).')
param defenderIsolate bool = false

@description('Accounts excluded from the lockdown policy setup creates, besides the break-glass accounts, comma-separated (optional).')
param lockdownExcludeUserIds string = ''

@description('Break-glass accounts\' object ids, comma-separated. Required: every Kill-Switch policy excludes them.')
@minLength(36)
param breakGlassUserIds string

@description('Countries the organisation works from (ISO codes, comma-separated, e.g. DK,SE). Never blocked by a country block; empty: no country can be blocked (PROTOCOL.md §1.1).')
param allowedCountries string = 'DK'

@description('Sign-in only from the allowed countries (PROTOCOL.md §1.2): report-only (default for new installations: the first week shows who would be blocked), on, or off.')
@allowed([ 'off', 'report-only', 'on' ])
param allowedOnly string = 'report-only'

@description('Travel countries approved in advance (ISO codes, comma-separated). A travel exception to one of them needs no controller; empty by default (PROTOCOL.md §1.2).')
param travelCountries string = ''

@description('Public keys (base64url SPKI, comma-separated) of the system people ask for a travel exception from, e.g. a workplace app. Empty: no travel exception without two controllers (PROTOCOL.md §1.2).')
param requesterKeys string = ''

@description('Controller public keys (base64url SPKI), comma-separated. Until the setup page enrolls them.')
param controllerKeys string = ''

@description('Control plane URL, e.g. https://panel.kill-switch.com/api. Empty: commands come from the commands blob (pilot without the control plane).')
param controlPlaneUrl string = ''

@description('Node.js on Flex Consumption.')
@allowed([
  '22'
  '24'
])
param nodeVersion string = '24'

@description('Grant the Microsoft Graph permissions in this deployment (needs Privileged Role Administrator or Global Administrator). Off: run infra/grant-graph-permissions.sh afterwards.')
param grantGraphPermissions bool = true

@description('Release to install (set by the release, e.g. v0.4.0). Empty: install with scripts/install.sh.')
param installVersion string = ''

@description('SHA-256 of that release\'s connector.zip (set by the release). The package is installed only if it matches.')
param installSha256 string = ''

@description('Object id of the administrator who sets up the connector: may upload the pilot commands blob (Storage Blob Data Contributor) and pair it with the control plane (Key Vault Crypto User on the connector key). Optional.')
param uploaderObjectId string = ''

var suffix = uniqueString(resourceGroup().id, namePrefix)
var storageName = take('${namePrefix}${suffix}', 24)
var vaultName = take('${namePrefix}kv${suffix}', 24)
var appName = '${namePrefix}-${suffix}'

// Built-in role definition ids.
var roleBlobDataOwner = 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b'
var roleBlobDataContributor = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
var roleTableDataContributor = '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3'
var roleMonitoringMetricsPublisher = '3913510d-42f4-4e42-8a64-420c390055eb'
var roleKeyVaultCryptoUser = '12338af0-0e69-4776-bea7-57ae8d297424'

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageName
  location: location
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    // TLS1_2: Azure Storage cannot require TLS 1.3 as its minimum yet (1.3 is still negotiated).
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: storage
  name: 'default'
}

resource releasesContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: 'releases'
  properties: {
    publicAccess: 'None'
  }
}

resource commandsContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: 'commands'
  properties: {
    publicAccess: 'None'
  }
}

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${namePrefix}-logs-${suffix}'
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 90
  }
}

resource insights 'Microsoft.Insights/components@2020-02-02' = {
  name: '${namePrefix}-ai-${suffix}'
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logs.id
    DisableLocalAuth: true
  }
}

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: vaultName
  location: location
  properties: {
    tenantId: tenant().tenantId
    sku: {
      family: 'A'
      name: 'premium' // HSM-backed keys
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: true
  }
}

// The connector's own key. The control plane knows only its public half (pairing).
resource enforcerKey 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {
  parent: vault
  name: 'enforcer-signing'
  properties: {
    kty: 'EC-HSM'
    curveName: 'P-256'
    keyOps: [
      'sign'
      'verify'
    ]
    attributes: {
      enabled: true
      exportable: false
    }
  }
}

resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: '${namePrefix}-plan-${suffix}'
  location: location
  kind: 'functionapp'
  sku: {
    name: 'FC1'
    tier: 'FlexConsumption'
  }
  properties: {
    reserved: true // Linux
  }
}

var appSettings = [
  { name: 'AzureWebJobsStorage__accountName', value: storage.name }
  { name: 'AzureWebJobsStorage__credential', value: 'managedidentity' }
  // No default Azure Functions page on the root: show no more than needed.
  { name: 'AzureWebJobsDisableHomepage', value: 'true' }
  { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: insights.properties.ConnectionString }
  { name: 'APPLICATIONINSIGHTS_AUTHENTICATION_STRING', value: 'Authorization=AAD' }
  { name: 'KS_TENANT', value: ksTenant }
  { name: 'KS_ENFORCER', value: ksEnforcer }
  { name: 'KS_PAIRING_CODE', value: pairingCode }
  { name: 'KS_MODE', value: mode }
  { name: 'KS_PLATFORM_MAX_LEVEL', value: string(platformMaxLevel) }
  { name: 'KS_REQUIRE_TWO_FOR_LOCKDOWN', value: requireTwoForLockdown ? 'true' : 'false' }
  { name: 'KS_SETUP', value: setup }
  { name: 'KS_LEVEL1_GROUP_ID', value: level1GroupId }
  { name: 'KS_LEVEL2_GROUP_ID', value: level2GroupId }
  { name: 'KS_TENANT_LEVEL1_POLICY_IDS', value: tenantLevel1PolicyIds }
  { name: 'KS_TENANT_LEVEL2_POLICY_IDS', value: tenantLevel2PolicyIds }
  { name: 'KS_TENANT_LEVEL3_POLICY_IDS', value: tenantLevel3PolicyIds }
  { name: 'KS_TENANT_LEVEL2_BLOCK_CONSENT', value: blockConsentAtLevel2 ? 'true' : 'false' }
  { name: 'KS_DEFENDER_ISOLATE', value: defenderIsolate ? 'true' : 'false' }
  { name: 'KS_LOCKDOWN_EXCLUDE_USER_IDS', value: lockdownExcludeUserIds }
  { name: 'KS_BREAK_GLASS_USER_IDS', value: breakGlassUserIds }
  { name: 'KS_ALLOWED_COUNTRIES', value: allowedCountries }
  { name: 'KS_ALLOWED_ONLY', value: allowedOnly }
  { name: 'KS_TRAVEL_COUNTRIES', value: travelCountries }
  { name: 'KS_REQUESTER_KEYS', value: requesterKeys }
  { name: 'KS_CONTROLLER_KEYS', value: controllerKeys }
  { name: 'KS_STATE_ENDPOINT', value: storage.properties.primaryEndpoints.table }
  { name: 'KS_CONTROL_PLANE_URL', value: controlPlaneUrl }
  { name: 'KS_ENFORCER_KEY', value: enforcerKey.properties.keyUriWithVersion }
  { name: 'KS_COMMANDS_BLOB_URL', value: empty(controlPlaneUrl) ? '${storage.properties.primaryEndpoints.blob}commands/commands.json' : '' }
]

resource app 'Microsoft.Web/sites@2024-04-01' = {
  name: appName
  location: location
  kind: 'functionapp,linux'
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    functionAppConfig: {
      // The package lives in this storage account and is read with the managed identity (no SAS).
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.properties.primaryEndpoints.blob}releases'
          authentication: {
            type: 'SystemAssignedIdentity'
          }
        }
      }
      scaleAndConcurrency: {
        maximumInstanceCount: 40
        instanceMemoryMB: 2048
      }
      runtime: {
        name: 'node'
        version: nodeVersion
      }
    }
    siteConfig: {
      ftpsState: 'Disabled'
      minTlsVersion: minTlsVersion
      http20Enabled: true
      appSettings: appSettings
    }
  }
}

// No publishing with user names and passwords.
resource ftpCreds 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2023-12-01' = {
  parent: app
  name: 'ftp'
  properties: {
    allow: false
  }
}

resource scmCreds 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2023-12-01' = {
  parent: app
  name: 'scm'
  properties: {
    allow: false
  }
}

// The Functions host keeps its locks and timer state in blobs; the connector keeps its own state and
// audit in tables.
resource appBlob 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storage
  name: guid(storage.id, app.id, roleBlobDataOwner)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleBlobDataOwner)
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource appTable 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storage
  name: guid(storage.id, app.id, roleTableDataContributor)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleTableDataContributor)
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource appInsights 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: insights
  name: guid(insights.id, app.id, roleMonitoringMetricsPublisher)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleMonitoringMetricsPublisher)
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Only this key, only use (sign, verify, read the public key). Not the vault, never export.
resource appKey 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: enforcerKey
  name: guid(enforcerKey.id, app.id, roleKeyVaultCryptoUser)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleKeyVaultCryptoUser)
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// The administrator pairs the connector with scripts/pair.ts. Remove this role afterwards if you like.
resource uploaderKey 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(uploaderObjectId)) {
  scope: enforcerKey
  name: guid(enforcerKey.id, uploaderObjectId, roleKeyVaultCryptoUser)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleKeyVaultCryptoUser)
    principalId: uploaderObjectId
    principalType: 'User'
  }
}

resource uploader 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(uploaderObjectId)) {
  scope: storage
  name: guid(storage.id, uploaderObjectId, roleBlobDataContributor)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleBlobDataContributor)
    principalId: uploaderObjectId
    principalType: 'User'
  }
}

// ---- Microsoft Graph permissions (same list and reasons as infra/grant-graph-permissions.sh) ----

var graphAppId = '00000003-0000-0000-c000-000000000000'
var defenderAppId = 'fc780465-2017-40d4-a0c5-307022471b92' // WindowsDefenderATP
var graphPermissions = concat([
  'GroupMember.ReadWrite.All' // membership of the Kill-Switch groups
  'User.RevokeSessions.All' // sign a user out everywhere
  'Policy.Read.All' // read the Kill-Switch Conditional Access policies
  'Policy.ReadWrite.ConditionalAccess' // switch those policies on and off; setup creates them once
  'Group.Create' // setup creates the two Kill-Switch groups once
  'Policy.ReadWrite.Authorization' // organisation-wide level 2: users' consent to apps off
], defenderIsolate ? ['Directory.Read.All'] : []) // a user's devices, to find them in Defender
var defenderPermissions = defenderIsolate ? [
  'Machine.Read.All' // find a device in Defender
  'Machine.Isolate' // isolate and release it
] : []

resource graphSp 'Microsoft.Graph/servicePrincipals@v1.0' existing = if (grantGraphPermissions) {
  appId: graphAppId
}

resource graphGrants 'Microsoft.Graph/appRoleAssignedTo@v1.0' = [for p in graphPermissions: if (grantGraphPermissions) {
  appRoleId: filter(graphSp!.appRoles, r => r.value == p)[0].id
  principalId: app.identity.principalId
  resourceId: graphSp!.id
}]

resource defenderSp 'Microsoft.Graph/servicePrincipals@v1.0' existing = if (grantGraphPermissions && defenderIsolate) {
  appId: defenderAppId
}

resource defenderGrants 'Microsoft.Graph/appRoleAssignedTo@v1.0' = [for p in defenderPermissions: if (grantGraphPermissions && defenderIsolate) {
  appRoleId: filter(defenderSp!.appRoles, r => r.value == p)[0].id
  principalId: app.identity.principalId
  resourceId: defenderSp!.id
}]

// ---- Installing the package from the release (no terminal) ----

var roleWebsiteContributor = 'de139f84-1756-47ae-9be6-808fbbe84772'
var install = !empty(installVersion) && !empty(installSha256)

// Only for the deployment script: may deploy a package to this Function App, nothing else.
resource installer 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = if (install) {
  name: '${namePrefix}-install-${suffix}'
  location: location
}

resource installerRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (install) {
  scope: app
  name: guid(app.id, installer.id, roleWebsiteContributor)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleWebsiteContributor)
    principalId: installer!.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// Downloads the release's connector.zip, installs it only if its SHA-256 is the one in this
// (attested) template, and is removed with its temporary storage when done.
resource installScript 'Microsoft.Resources/deploymentScripts@2023-08-01' = if (install) {
  name: 'install-connector'
  location: location
  kind: 'AzureCLI'
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${installer.id}': {}
    }
  }
  properties: {
    azCliVersion: '2.67.0'
    timeout: 'PT30M'
    retentionInterval: 'PT1H'
    cleanupPreference: 'Always'
    environmentVariables: [
      { name: 'VERSION', value: installVersion }
      { name: 'SHA', value: installSha256 }
      { name: 'RG', value: resourceGroup().name }
      { name: 'APP', value: app.name }
    ]
    scriptContent: '''
set -euo pipefail
[[ "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "bad version $VERSION"; exit 1; }
[[ "$SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "bad sha256"; exit 1; }
curl -fsSL -o connector.zip "https://github.com/mflorinj/kill-switch-connector/releases/download/$VERSION/connector.zip"
echo "$SHA  connector.zip" | sha256sum -c -
# A new role assignment can take a few minutes to reach the Function App.
for i in $(seq 1 20); do
  if az functionapp deployment source config-zip -g "$RG" -n "$APP" --src connector.zip -o none; then
    echo "installed $VERSION"
    exit 0
  fi
  echo "not yet ($i), trying again in 30 seconds"
  sleep 30
done
exit 1
'''
  }
  dependsOn: [
    installerRole
    appBlob
    appTable
    appKey
  ]
}

output principalId string = app.identity.principalId
output functionAppName string = app.name
output storageAccountName string = storage.name
output commandsBlobUrl string = '${storage.properties.primaryEndpoints.blob}commands/commands.json'
output enforcerKeyId string = enforcerKey.properties.keyUriWithVersion
