#!/usr/bin/env bash
# Installs or updates the connector in your Function App from a public release, but only after
# checking that the package is exactly what this repository's release workflow built from that tag.
#
#   bash install.sh <resource group> <version, e.g. v0.1.0>
#
# Run it in Azure Cloud Shell (Bash) or a terminal on macOS (bash 3.2 works) after "Deploy to Azure", and again with a newer version to
# update. It needs the GitHub CLI signed in (gh auth login; any GitHub account) to fetch the
# attestation, and Azure rights to deploy to the Function App.
#
# What is checked before anything is installed:
#   1. The SHA-256 of connector.zip matches SHA256SUMS in the release.
#   2. GitHub's build attestation (Sigstore): connector.zip was built by
#      .github/workflows/release.yml in mflorinj/kill-switch-connector, from refs/tags/<version>.
# If either check fails, nothing is installed.
set -euo pipefail

REPO="mflorinj/kill-switch-connector"
RG="${1:-}"
TAG="${2:-}"
if [[ -z "$RG" || ! "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Usage: bash install.sh <resource group> <version, e.g. v0.1.0>" >&2
  exit 2
fi
command -v gh >/dev/null || { echo "The GitHub CLI (gh) is needed." >&2; exit 1; }
gh auth status >/dev/null 2>&1 || { echo "Sign in to GitHub first: gh auth login" >&2; exit 1; }

APPS="$(az functionapp list -g "$RG" --query "[].name" -o tsv)"
if [[ "$(wc -w <<<"$APPS")" -ne 1 ]]; then
  echo "Expected exactly one Function App in $RG, found: ${APPS:-none}" >&2
  exit 1
fi
APP="$APPS"

# sha256sum on Linux (Cloud Shell), shasum -a 256 on macOS: the same output and -c format.
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

echo "Downloading ${TAG}…"
BASE="https://github.com/$REPO/releases/download/$TAG"
curl -fsSL -o connector.zip "$BASE/connector.zip"
curl -fsSL -o SHA256SUMS "$BASE/SHA256SUMS"

echo "Checking the SHA-256…"
grep ' connector.zip$' SHA256SUMS | sha256 -c -

echo "Checking the build attestation…"
gh attestation verify connector.zip --repo "$REPO" \
  --signer-workflow "$REPO/.github/workflows/release.yml" \
  --source-ref "refs/tags/$TAG"

echo "Installing ${TAG} in ${APP}…"
az functionapp deployment source config-zip -g "$RG" -n "$APP" --src connector.zip -o none
echo "Installed ${TAG} ($(sha256 connector.zip | cut -c1-16)…). The next cycle runs within a minute."
