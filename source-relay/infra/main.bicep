// Kill-Switch source relay: one small Function App per application, in the application's own
// resource group. See ../README.md.
//
// - Function App on Flex Consumption (Linux, Node) with a system-assigned managed identity.
// - Key Vault Premium for the relay's own key (EC-HSM P-256, not exportable) and the application's
//   shared secret (relay-hmac). Both are made by scripts/setup.sh. The Function may only use the key
//   and read the secret. The control plane only ever sees the key's public half (pairing).
// - Storage account for the Functions host and the package (no shared keys), and Application
//   Insights (Entra authentication only) for logs.

targetScope = 'resourceGroup'

@description('Azure region. Keep it in the EU/EEA.')
param location string = resourceGroup().location

@description('Short name used in resource names (lower-case letters and digits).')
@minLength(3)
@maxLength(12)
param namePrefix string

@description('The source name the signals carry, e.g. fagerholmbiler ([a-z0-9_-]{1,40}).')
param ksSource string

@description('The kinds this application may send, comma-separated.')
param ksKinds string

@description('A kind for test signals (always allowed). Empty: none.')
param ksTestKind string = ''

@description('Control plane URL, ending with /.')
param controlPlaneUrl string

@description('This relay\'s id at the control plane after pairing. Empty before pairing.')
param ksEnforcer string = ''

@description('The relay key (a fixed version), made once by scripts/setup.sh. Not made here: deploying a key again can give it a new version, and the pairing would no longer match.')
param ksKeyId string = ''

@description('Lowest TLS version the Function App accepts (incoming). Only the application (Node) calls the relay. 1.2 rolls back if an application cannot use TLS 1.3.')
@allowed([
  '1.2'
  '1.3'
])
param minTlsVersion string = '1.3'

@description('Node.js on Flex Consumption.')
@allowed([
  '22'
  '24'
])
param nodeVersion string = '22'

var suffix = uniqueString(resourceGroup().id, namePrefix)
var storageName = take('${namePrefix}${suffix}', 24)
var vaultName = take('${namePrefix}kv${suffix}', 24)
var appName = '${namePrefix}-${suffix}'

var roleBlobDataOwner = 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b'
var roleMonitoringMetricsPublisher = '3913510d-42f4-4e42-8a64-420c390055eb'
var roleKeyVaultCryptoUser = '12338af0-0e69-4776-bea7-57ae8d297424'
var roleKeyVaultSecretsUser = '4633458b-17de-408a-b874-0445c86b69e6'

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

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${namePrefix}-logs-${suffix}'
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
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

resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: '${namePrefix}-plan-${suffix}'
  location: location
  kind: 'functionapp'
  sku: {
    name: 'FC1'
    tier: 'FlexConsumption'
  }
  properties: {
    reserved: true
  }
}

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
        instanceMemoryMB: 512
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
      appSettings: [
        { name: 'AzureWebJobsStorage__accountName', value: storage.name }
        { name: 'AzureWebJobsStorage__credential', value: 'managedidentity' }
        { name: 'AzureWebJobsDisableHomepage', value: 'true' }
        { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: insights.properties.ConnectionString }
        { name: 'APPLICATIONINSIGHTS_AUTHENTICATION_STRING', value: 'Authorization=AAD' }
        { name: 'KS_CONTROL_PLANE_URL', value: controlPlaneUrl }
        { name: 'KS_SOURCE_KEY_ID', value: ksKeyId }
        { name: 'KS_SOURCE_ENFORCER', value: ksEnforcer }
        { name: 'KS_SOURCE', value: ksSource }
        { name: 'KS_RELAY_KINDS', value: ksKinds }
        { name: 'KS_RELAY_TEST_KIND', value: ksTestKind }
        // The application's shared secret, read by the platform with the managed identity.
        { name: 'KS_RELAY_SECRET', value: '@Microsoft.KeyVault(VaultName=${vault.name};SecretName=relay-hmac)' }
      ]
    }
  }
}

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

resource appBlob 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storage
  name: guid(storage.id, app.id, roleBlobDataOwner)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleBlobDataOwner)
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

// Use the keys in this vault (sign, verify, read the public key), never export. It holds one key,
// source-signing, which scripts/setup.sh makes.
resource appKey 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: vault
  name: guid(vault.id, app.id, roleKeyVaultCryptoUser)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleKeyVaultCryptoUser)
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Read secrets in this vault. It holds one: relay-hmac.
resource appSecret 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: vault
  name: guid(vault.id, app.id, roleKeyVaultSecretsUser)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleKeyVaultSecretsUser)
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

output functionAppName string = app.name
output hostName string = app.properties.defaultHostName
output vaultName string = vault.name
output vaultId string = vault.id
