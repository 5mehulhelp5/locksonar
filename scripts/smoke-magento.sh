#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/smoke/source.sh
source scripts/smoke/source.sh
compose=(docker compose --env-file /dev/null -p "locksonar-smoke-$$" -f scripts/smoke/compose.yml)
trap '"${compose[@]}" down --volumes --timeout 5' EXIT
"${compose[@]}" run --rm -T test
