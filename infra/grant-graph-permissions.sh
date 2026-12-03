#!/usr/bin/env bash
# Grants the connector's managed identity exactly the Microsoft Graph application permissions it
# needs. Run by the organisation's administrator (Privileged Role Administrator or Global
# Administrator), for example in Azure Cloud Shell:
#
#   bash infra/grant-graph-permissions.sh <principalId from the deployment output> [--defender]
#
# --defender also grants what isolating a user's devices in Microsoft Defender needs (only if you
# set defenderIsolate / KS_DEFENDER_ISOLATE=true).
#
# The permissions are visible afterwards in Entra admin centre → Enterprise applications →
# (the Function App's name) → Permissions.
set -euo pipefail

PRINCIPAL_ID="${1:?usage: grant-graph-permissions.sh <managed identity principalId> [--defender]}"
DEFENDER="${2:-}"
if [[ -n "$DEFENDER" && "$DEFENDER" != "--defender" ]]; then
  echo "unknown option: $DEFENDER" >&2
  exit 2
fi
if ! [[ "$PRINCIPAL_ID" =~ ^[0-9a-fA-F-]{36}$ ]]; then
  echo "not an object id: $PRINCIPAL_ID" >&2
  exit 2
fi

PERMISSIONS=(
  GroupMember.ReadWrite.All            # membership of the Kill-Switch groups
  User.RevokeSessions.All              # sign a user out everywhere
  Policy.Read.All                      # read the Kill-Switch Conditional Access policies
  Policy.ReadWrite.ConditionalAccess    # switch those policies on and off; setup creates them once
  Group.Create                         # setup creates the two Kill-Switch groups once
  Policy.ReadWrite.Authorization       # organisation-wide level 2: users' consent to apps off
)
if [[ "$DEFENDER" == "--defender" ]]; then
  PERMISSIONS+=(Directory.Read.All)    # a user's devices, to find them in Defender
fi

grant() { # <resource app id> <permission>
  local app_id="$1" p="$2" sp role existing
  sp=$(az ad sp show --id "$app_id" --query id -o tsv)
  role=$(az ad sp show --id "$app_id" --query "appRoles[?value=='$p' && contains(allowedMemberTypes, 'Application')].id | [0]" -o tsv)
  if [[ -z "$role" ]]; then
    echo "unknown permission: $p" >&2
    exit 1
  fi
  existing=$(az rest --method GET \
    --url "https://graph.microsoft.com/v1.0/servicePrincipals/$PRINCIPAL_ID/appRoleAssignments" \
    --query "length(value[?appRoleId=='$role'])" -o tsv)
  if [[ "$existing" != "0" ]]; then
    echo "already granted: $p"
    return
  fi
  az rest --method POST \
    --url "https://graph.microsoft.com/v1.0/servicePrincipals/$PRINCIPAL_ID/appRoleAssignments" \
    --headers 'Content-Type=application/json' \
    --body "{\"principalId\":\"$PRINCIPAL_ID\",\"resourceId\":\"$sp\",\"appRoleId\":\"$role\"}" \
    --output none
  echo "granted: $p"
}

GRAPH_APP_ID=00000003-0000-0000-c000-000000000000
for p in "${PERMISSIONS[@]}"; do grant "$GRAPH_APP_ID" "$p"; done

if [[ "$DEFENDER" == "--defender" ]]; then
  DEFENDER_APP_ID=fc780465-2017-40d4-a0c5-307022471b92   # WindowsDefenderATP
  grant "$DEFENDER_APP_ID" Machine.Read.All   # find a device in Defender
  grant "$DEFENDER_APP_ID" Machine.Isolate    # isolate and release it
fi
