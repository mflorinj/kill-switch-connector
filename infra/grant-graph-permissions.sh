#!/usr/bin/env bash
# Grants the connector's managed identity exactly the Microsoft Graph application permissions it
# needs. Run by the organisation's administrator (Privileged Role Administrator or Global
# Administrator), for example in Azure Cloud Shell:
#
#   bash infra/grant-graph-permissions.sh <principalId from the deployment output>
#
# The permissions are visible afterwards in Entra admin centre → Enterprise applications →
# (the Function App's name) → Permissions.
set -euo pipefail

PRINCIPAL_ID="${1:?usage: grant-graph-permissions.sh <managed identity principalId>}"
if ! [[ "$PRINCIPAL_ID" =~ ^[0-9a-fA-F-]{36}$ ]]; then
  echo "not an object id: $PRINCIPAL_ID" >&2
  exit 2
fi

PERMISSIONS=(
  GroupMember.ReadWrite.All            # membership of the Kill-Switch level-1 group
  User.RevokeSessions.All              # sign a user out everywhere
  Policy.Read.All                      # read the Kill-Switch Conditional Access policies
  Policy.ReadWrite.ConditionalAccess    # switch those policies on and off
)

GRAPH_APP_ID=00000003-0000-0000-c000-000000000000
GRAPH_SP=$(az ad sp show --id "$GRAPH_APP_ID" --query id -o tsv)

for p in "${PERMISSIONS[@]}"; do
  role=$(az ad sp show --id "$GRAPH_APP_ID" --query "appRoles[?value=='$p' && contains(allowedMemberTypes, 'Application')].id | [0]" -o tsv)
  if [[ -z "$role" ]]; then
    echo "unknown Graph permission: $p" >&2
    exit 1
  fi
  existing=$(az rest --method GET \
    --url "https://graph.microsoft.com/v1.0/servicePrincipals/$PRINCIPAL_ID/appRoleAssignments" \
    --query "length(value[?appRoleId=='$role'])" -o tsv)
  if [[ "$existing" != "0" ]]; then
    echo "already granted: $p"
    continue
  fi
  az rest --method POST \
    --url "https://graph.microsoft.com/v1.0/servicePrincipals/$PRINCIPAL_ID/appRoleAssignments" \
    --headers 'Content-Type=application/json' \
    --body "{\"principalId\":\"$PRINCIPAL_ID\",\"resourceId\":\"$GRAPH_SP\",\"appRoleId\":\"$role\"}" \
    --output none
  echo "granted: $p"
done
