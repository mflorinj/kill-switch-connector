#!/usr/bin/env bash
# Builds connector.zip for the Azure Function: compiled code, host.json, package.json and the
# production dependencies only. Usage: bash scripts/package.sh [output.zip]
set -euo pipefail
OUT="$(realpath -m "${1:-connector.zip}")"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

cd "$ROOT"
npm ci --no-audit --no-fund
npm run build
cp -r dist host.json package.json package-lock.json LICENSE "$STAGE/"
(cd "$STAGE" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund && rm package-lock.json)
rm -f "$OUT"
(cd "$STAGE" && zip -qr "$OUT" .)
sha256sum "$OUT"
