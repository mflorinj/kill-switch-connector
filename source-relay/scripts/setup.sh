#!/usr/bin/env bash
# Sets up a Kill-Switch source relay for one application (see ../README.md).
#
#   bash source-relay/scripts/setup.sh --resource-group RG --prefix NAME --source SOURCE \
#        --kinds kind1,kind2 [--test-kind KIND] [--env-out FILE] [--control-plane URL] [--rotate-secret]
#        [--min-tls 1.2|1.3]   lowest TLS version the relay accepts (default 1.3; 1.2 rolls back)
#   ... --show    what is set now? Reads only, never shows a value
#   ... --test    send a test signal through the relay with the pairing that is there
#
# What it does:
#   1. deploys infra/main.bicep in the resource group (Function App, Key Vault, storage, logs)
#   2. makes the relay's own P-256 key in Key Vault (EC-HSM, not exportable) if it is not there, and
#      the application's shared secret (relay-hmac) if it is not there (or --rotate-secret)
#   3. deploys the relay code
#   4. pairs the relay with Kill-Switch as a signal source: in the dashboard, Connectors → Add a
#      signal source → "Your own app without its own identity". Kill-Switch only gets the public key.
#   5. shows the fingerprint for you to type in the guide, then sends a test signal through the relay
#   6. with --env-out: writes KS_RELAY_URL and KS_RELAY_SECRET to FILE (mode 600) for the
#      application's own setup script, which puts them in the application's settings and deletes FILE
#
# YOU ONLY GET TEMPORARY ACCESS TO THE VAULT. Key Vault Crypto Officer and Secrets Officer are given
# to you while the script runs and taken away again in a trap, however the script ends.
# Do NOT run it with bash -x.
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"

RG="" PREFIX="" SOURCE="" KINDS="" TEST_KIND="" ENV_OUT="" MODE="setup" ROTATE="" MIN_TLS="1.3"
KS_URL="https://panel.kill-switch.com/api/"
while [ $# -gt 0 ]; do
  case "$1" in
    --resource-group) RG="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --source) SOURCE="$2"; shift 2 ;;
    --kinds) KINDS="$2"; shift 2 ;;
    --test-kind) TEST_KIND="$2"; shift 2 ;;
    --env-out) ENV_OUT="$2"; shift 2 ;;
    --control-plane) KS_URL="$2"; shift 2 ;;
    --rotate-secret) ROTATE=1; shift ;;
    --min-tls) MIN_TLS="$2"; shift 2 ;;
    --show) MODE="show"; shift ;;
    --test) MODE="test"; shift ;;
    *) echo "error: unknown option $1"; exit 1 ;;
  esac
done
[[ "$MIN_TLS" == "1.2" || "$MIN_TLS" == "1.3" ]] || { echo "error: --min-tls must be 1.2 or 1.3."; exit 1; }
[ -n "$RG" ] && [[ "$PREFIX" =~ ^[a-z0-9]{3,12}$ ]] || { echo "error: --resource-group and --prefix (3-12 lower-case letters/digits) are required."; exit 1; }

az account show -o none 2>/dev/null || { echo "error: you are not signed in to Azure. Run 'az login' and try again."; exit 1; }
command -v node >/dev/null || { echo "error: node is missing."; exit 1; }
az group show -n "$RG" -o none 2>/dev/null || { echo "error: resource group $RG not found (az account show: right subscription?)."; exit 1; }

TMP=$(mktemp -d)
chmod 700 "$TMP"
GAVE=()
ME=""
VAULT_ID=""
cleanup() {
  for role in ${GAVE[@]+"${GAVE[@]}"}; do
    az role assignment delete --assignee "$ME" --role "$role" --scope "$VAULT_ID" -o none 2>/dev/null \
      && echo "Your temporary role $role on the vault has been removed." \
      || echo "WARNING: could not remove your role $role on the vault. Remove it in the portal (Key Vault → Access control)."
  done
  rm -rf "$TMP"
}
trap cleanup EXIT

APP=$(az functionapp list -g "$RG" --query "[?starts_with(name,'$PREFIX-')].name | [0]" -o tsv 2>/dev/null)
setting() { [ -n "$APP" ] && az functionapp config appsettings list -g "$RG" -n "$APP" --query "[?name=='$1'].value | [0]" -o tsv 2>/dev/null; }

if [ "$MODE" = "show" ]; then
  [ -n "$APP" ] || { echo "No relay with prefix $PREFIX in $RG yet."; exit 0; }
  echo "Relay $APP in $RG:"
  for n in KS_CONTROL_PLANE_URL KS_SOURCE_KEY_ID KS_SOURCE_ENFORCER KS_SOURCE KS_RELAY_KINDS KS_RELAY_TEST_KIND KS_RELAY_SECRET; do
    c=$(az functionapp config appsettings list -g "$RG" -n "$APP" --query "[?name=='$n' && value!=''] | length(@)" -o tsv 2>/dev/null)
    if [ "$c" = "1" ]; then printf "  %-22s set\n" "$n"; else printf "  %-22s NOT SET\n" "$n"; fi
  done
  echo "  Address: https://$(az functionapp show -g "$RG" -n "$APP" --query defaultHostName -o tsv)/api/signal"
  exit 0
fi

ME=$(az ad signed-in-user show --query id -o tsv 2>/dev/null)
[ -n "$ME" ] || { echo "error: could not find your own user in Entra (az ad signed-in-user show)."; exit 1; }

grant() { # grant ROLE on the vault for the run, unless you already have it
  if ! az role assignment list --assignee "$ME" --role "$1" --scope "$VAULT_ID" --query "[0].id" -o tsv 2>/dev/null | grep -q .; then
    az role assignment create --assignee-object-id "$ME" --assignee-principal-type User --role "$1" --scope "$VAULT_ID" -o none \
      || { echo "error: could not give you $1 on the vault (needs Owner or User Access Administrator)."; exit 1; }
    GAVE+=("$1")
  fi
}
wait_for_vault() {
  for i in $(seq 1 12); do
    az keyvault key list --vault-name "$VAULT" -o none 2>/dev/null && az keyvault secret list --vault-name "$VAULT" -o none 2>/dev/null && return 0
    sleep 15
  done
  echo "error: your access to the vault did not take effect within 3 minutes. Try again in a moment."; exit 1
}

if [ "$MODE" = "test" ]; then
  [ -n "$APP" ] || { echo "error: no relay with prefix $PREFIX in $RG. Run the setup first."; exit 1; }
  [[ "$TEST_KIND" =~ ^[a-z0-9_]{1,40}$ ]] || { echo "error: --test-kind is required."; exit 1; }
  VAULT=$(az keyvault list -g "$RG" --query "[?starts_with(name,'${PREFIX}kv')].name | [0]" -o tsv)
  VAULT_ID=$(az keyvault show -n "$VAULT" --query id -o tsv)
  HOST=$(az functionapp show -g "$RG" -n "$APP" --query defaultHostName -o tsv)
  grant "Key Vault Secrets Officer"; wait_for_vault
  RELAY_URL="https://$HOST/api/signal" VAULT="$VAULT" TEST_KIND="$TEST_KIND" node "$HERE/scripts/relay-admin.mjs" test
  exit $?
fi

[[ "$SOURCE" =~ ^[a-z0-9_-]{1,40}$ ]] && [[ "$KINDS" =~ ^[a-z0-9_]{1,40}(,[a-z0-9_]{1,40})*$ ]] \
  || { echo "error: --source ([a-z0-9_-]) and --kinds (comma-separated [a-z0-9_]) are required."; exit 1; }

# 1. Infrastructure. The key id and the pairing already on the app are passed on, so a new run
#    never wipes them.
ENFORCER=$(setting KS_SOURCE_ENFORCER)
KID=$(setting KS_SOURCE_KEY_ID)
echo "1/5  Deploying the relay's resources in $RG …"
az deployment group create -g "$RG" -n "ks-relay-$PREFIX" -f "$HERE/infra/main.bicep" -o json \
  -p namePrefix="$PREFIX" ksSource="$SOURCE" ksKinds="$KINDS" ksTestKind="$TEST_KIND" controlPlaneUrl="$KS_URL" \
     ksEnforcer="$ENFORCER" ksKeyId="$KID" minTlsVersion="$MIN_TLS" > "$TMP/deploy.json" \
  || { echo "error: the deployment failed (see above)."; exit 1; }
read -r APP HOST VAULT VAULT_ID < <(node -e '
const o = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).properties.outputs;
console.log([o.functionAppName.value, o.hostName.value, o.vaultName.value, o.vaultId.value].join(" "));' "$TMP/deploy.json")
[ -n "$VAULT_ID" ] || { echo "error: could not read the deployment's outputs."; exit 1; }

# 2. Key and shared secret.
echo "2/5  Key and shared secret in $VAULT …"
grant "Key Vault Crypto Officer"; grant "Key Vault Secrets Officer"; wait_for_vault
if ! az keyvault key show --vault-name "$VAULT" -n source-signing -o none 2>/dev/null; then
  az keyvault key create --vault-name "$VAULT" -n source-signing --kty EC-HSM --curve P-256 --ops sign verify -o none \
    || { echo "error: Key Vault did not make the key."; exit 1; }
  echo "     The relay key is made (it cannot be exported)."
fi
NEW_KID=$(az keyvault key show --vault-name "$VAULT" -n source-signing --query key.kid -o tsv)
[[ "$NEW_KID" =~ ^https://.+/keys/source-signing/[0-9a-f]{32}$ ]] || { echo "error: could not read the key version."; exit 1; }
if [ -n "$KID" ] && [ "$KID" != "$NEW_KID" ] && [ -n "$ENFORCER" ]; then
  echo "error: the key in Key Vault is not the one the relay was paired with. Retire the old source in the dashboard,"
  echo "       remove KS_SOURCE_ENFORCER from $APP and run this again to pair the new key."
  exit 1
fi
if [ -n "$ROTATE" ] || ! az keyvault secret show --vault-name "$VAULT" -n relay-hmac -o none 2>/dev/null; then
  (umask 077; openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n' > "$TMP/secret")
  az keyvault secret set --vault-name "$VAULT" -n relay-hmac --file "$TMP/secret" -o none \
    || { echo "error: Key Vault did not take the shared secret."; exit 1; }
  rm -f "$TMP/secret"
  echo "     A new shared secret is in Key Vault. The application must get it (--env-out)."
  ROTATE=1
fi

# 3. Code.
echo "3/5  Deploying the relay code …"
mkdir -p "$TMP/stage"
cp -r "$HERE/src" "$HERE/host.json" "$HERE/package.json" "$HERE/package-lock.json" "$TMP/stage/"
(cd "$TMP/stage" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null && rm package-lock.json && zip -qr "$TMP/relay.zip" .) \
  || { echo "error: could not build the package."; exit 1; }
# Azure often answers 503 right after a new Function App is made: wait and try again.
for i in 1 2 3; do
  az functionapp deployment source config-zip -g "$RG" -n "$APP" --src "$TMP/relay.zip" -o none && break
  [ "$i" = 3 ] && { echo "error: the code was not deployed (three tries). Run the script again in a few minutes; what is made is reused."; exit 1; }
  echo "     Azure did not take the code yet. Trying again in 60 seconds …"; sleep 60
done
SETTINGS=()
[ "$KID" != "$NEW_KID" ] && SETTINGS+=("KS_SOURCE_KEY_ID=$NEW_KID")

# 4. Pairing.
if [ -z "$ENFORCER" ]; then
  echo "4/5  Pairing with Kill-Switch"
  echo "     Open the Kill-Switch dashboard → the organisation → Connectors → Add a signal source."
  echo "     Choose \"Your own app without its own identity\", name it, and press Create pairing code."
  echo "     The code is valid for 10 minutes. Leave the guide open."
  read -r -p "     Pairing code: " CODE
  OUT=$(KS_URL="$KS_URL" KEY_ID="$NEW_KID" KODE="$CODE" node "$HERE/scripts/relay-admin.mjs" pair) || { echo "Pairing failed (see above). Nothing was paired."; exit 1; }
  ENFORCER=$(printf '%s\n' "$OUT" | sed -n 's/^ENFORCER=//p')
  FINGER=$(printf '%s\n' "$OUT" | sed -n 's/^FINGERPRINT=//p')
  SETTINGS+=("KS_SOURCE_ENFORCER=$ENFORCER")
else
  echo "4/5  Already paired ($ENFORCER)."
fi
if [ ${#SETTINGS[@]} -gt 0 ]; then
  az functionapp config appsettings set -g "$RG" -n "$APP" -o none --settings ${SETTINGS[@]+"${SETTINGS[@]}"} \
    || { echo "error: could not set the relay's settings."; exit 1; }
fi
# A Key Vault reference keeps the old value until the app restarts: after a new secret, restart
# (changing settings above restarts it too).
if [ -n "$ROTATE" ] && [ ${#SETTINGS[@]} -eq 0 ]; then
  az functionapp restart -g "$RG" -n "$APP" -o none || echo "WARNING: could not restart $APP; the new secret takes effect at the next restart."
fi

# 5. Fingerprint and test signal.
CONFIRMED=y
if [ -n "${FINGER:-}" ]; then
  echo
  echo "     Fingerprint:  $FINGER"
  echo
  echo "     The guide now shows the fingerprint Kill-Switch received. Type the one above and press Confirm."
  echo "     If they differ, do NOT confirm."
  while :; do
    read -r -p "     Have you confirmed the fingerprint in the guide? (y/n) " CONFIRMED
    case "$CONFIRMED" in y|n) break ;; esac
    echo "     Type y or n."
  done
fi
if [ -n "$ENV_OUT" ]; then
  RELAY_URL="https://$HOST/api/signal" VAULT="$VAULT" ENV_OUT="$ENV_OUT" node "$HERE/scripts/relay-admin.mjs" env \
    || { echo "error: could not write $ENV_OUT."; exit 1; }
fi
if [ -n "$TEST_KIND" ] && [ "$CONFIRMED" = "y" ]; then
  echo "5/5  Test signal through the relay (it may take a minute to start) …"
  if RELAY_URL="https://$HOST/api/signal" VAULT="$VAULT" TEST_KIND="$TEST_KIND" node "$HERE/scripts/relay-admin.mjs" test; then
    echo "     The test signal was received. The guide shows \"First signal received\"."
  else
    echo "     The test signal was not received (see STATUS). Is the fingerprint confirmed? Try again with --test."
  fi
else
  echo "5/5  No test signal now. Send it later with --test."
fi
echo
echo "Relay: https://$HOST/api/signal"
