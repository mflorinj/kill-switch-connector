// Kill-Switch Connector: everything in one resource group in the organisation's own subscription.
//
// - Function App (Windows, Consumption) with a system-assigned managed identity. No secrets: the
//   identity reads Microsoft Graph and the storage account; shared-key access to storage is off.
// - Storage account: the Functions host, the connector's state and audit (tables), the package
//   and, for the pilot, the commands blob.
// - Key Vault Premium with the connector's own key (EC-HSM P-256, not exportable): it signs pairing
//   and status requests to the control plane (PROTOCOL.md §6, §9.4). The Function may only use it.
// - Application Insights (Entra authentication only) for logs.
//
// Graph permissions are NOT granted here: the organisation's administrator grants them with
// infra/grant-graph-permissions.sh after reading what they are.

targetScope = 'resourceGroup'

@description('Azure region.')
param location string = resourceGroup().location

@description('Short name used in resource names (lower-case letters and digits).')
@minLength(3)
@maxLength(12)
param namePrefix string = 'killswitch'

@description('Organisation id at the Kill-Switch control plane (KS_TENANT).')
param ksTenant string

@description('This connector\'s id at the control plane (KS_ENFORCER).')
param ksEnforcer string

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

@description('Object id of the Kill-Switch Level 1 security group.')
param level1GroupId string

@description('Conditional Access policy ids for organisation-wide level 1, comma-separated (may be empty).')
param tenantLevel1PolicyIds string = ''

@description('Break-glass accounts\' object ids, comma-separated. Required if policies are given.')
param breakGlassUserIds string

@description('Controller public keys (base64url SPKI), comma-separated. Until the setup page enrolls them.')
param controllerKeys string = ''

@description('Control plane URL. Empty until the control plane exists; commands then come from the commands blob.')
param controlPlaneUrl string = ''

@description('Connector package (zip). Empty: the package is uploaded to this storage account (container "releases", blob "connector.zip").')
param packageUrl string = ''

@description('Node.js on the Windows Consumption plan. Only versions Azure offers there (az functionapp list-runtimes --os windows); an unknown version silently falls back to an ancient Node and the Function never starts.')
@allowed([
  '~22'
])
param nodeVersion string = '~22'

@description('Object id of the administrator who sets up the connector: may upload the package and the pilot commands blob (Storage Blob Data Contributor) and pair it with the control plane (Key Vault Crypto User on the connector key). Optional.')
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

resource plan 'Microsoft.Web/serverfarms@2023-12-01' = {
  name: '${namePrefix}-plan-${suffix}'
  location: location
  sku: {
    name: 'Y1'
    tier: 'Dynamic'
  }
  properties: {}
}

var defaultPackageUrl = '${storage.properties.primaryEndpoints.blob}releases/connector.zip'

var baseSettings = [
  { name: 'FUNCTIONS_EXTENSION_VERSION', value: '~4' }
  { name: 'FUNCTIONS_WORKER_RUNTIME', value: 'node' }
  { name: 'WEBSITE_NODE_DEFAULT_VERSION', value: nodeVersion }
  { name: 'AzureWebJobsStorage__accountName', value: storage.name }
  // No default Azure Functions page on the root: show no more than needed.
  { name: 'AzureWebJobsDisableHomepage', value: 'true' }
  { name: 'WEBSITE_RUN_FROM_PACKAGE', value: empty(packageUrl) ? defaultPackageUrl : packageUrl }
  { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: insights.properties.ConnectionString }
  { name: 'APPLICATIONINSIGHTS_AUTHENTICATION_STRING', value: 'Authorization=AAD' }
  { name: 'KS_TENANT', value: ksTenant }
  { name: 'KS_ENFORCER', value: ksEnforcer }
  { name: 'KS_MODE', value: mode }
  { name: 'KS_PLATFORM_MAX_LEVEL', value: string(platformMaxLevel) }
  { name: 'KS_REQUIRE_TWO_FOR_LOCKDOWN', value: requireTwoForLockdown ? 'true' : 'false' }
  { name: 'KS_LEVEL1_GROUP_ID', value: level1GroupId }
  { name: 'KS_TENANT_LEVEL1_POLICY_IDS', value: tenantLevel1PolicyIds }
  { name: 'KS_BREAK_GLASS_USER_IDS', value: breakGlassUserIds }
  { name: 'KS_CONTROLLER_KEYS', value: controllerKeys }
  { name: 'KS_STATE_ENDPOINT', value: storage.properties.primaryEndpoints.table }
  { name: 'KS_CONTROL_PLANE_URL', value: controlPlaneUrl }
  { name: 'KS_ENFORCER_KEY', value: enforcerKey.properties.keyUriWithVersion }
  { name: 'KS_COMMANDS_BLOB_URL', value: empty(controlPlaneUrl) ? '${storage.properties.primaryEndpoints.blob}commands/commands.json' : '' }
]

// The package in this storage account is read with the managed identity (no SAS).
var packageSettings = empty(packageUrl) ? [
  { name: 'WEBSITE_RUN_FROM_PACKAGE_BLOB_MI_RESOURCE_ID', value: 'SystemAssigned' }
] : []

resource app 'Microsoft.Web/sites@2023-12-01' = {
  name: appName
  location: location
  kind: 'functionapp'
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    siteConfig: {
      ftpsState: 'Disabled'
      minTlsVersion: '1.2'
      http20Enabled: true
      appSettings: concat(baseSettings, packageSettings)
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

@description('Grant the Graph permissions to this identity with infra/grant-graph-permissions.sh.')
output principalId string = app.identity.principalId
output functionAppName string = app.name
output storageAccountName string = storage.name
output commandsBlobUrl string = '${storage.properties.primaryEndpoints.blob}commands/commands.json'
output packageBlobUrl string = defaultPackageUrl
output enforcerKeyId string = enforcerKey.properties.keyUriWithVersion
