#!/usr/bin/env bash
# Requires Linux Docker bridge connectivity and Playwright with Chromium on the host.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/smoke/source.sh
source scripts/smoke/source.sh
test -f "$LOCKSONAR_SMOKE_SOURCE/pub/index.php"
(cd scripts/smoke/browser && node -e 'require("playwright")')
# Two simultaneous browser runs in this checkout would compete for the
# loopback port expected by the isolated Magento base URL.
exec 9<"$PWD/scripts/smoke-browser.sh"
flock -w 900 9
artifacts=$(mktemp -d /tmp/ls-browser-XXXXXXXX)
name=${artifacts##*/}
name=${name,,}
compose=(docker compose --env-file /dev/null -p "$name" -f scripts/smoke/compose.yml)
container_id=
# shellcheck disable=SC2329 # Invoked by the EXIT trap.
cleanup() {
    if [[ -n "$container_id" ]] && docker inspect "$name" >/dev/null 2>&1; then docker stop --timeout 2 "$container_id" >/dev/null || true; fi
    "${compose[@]}" down --volumes --timeout 5
    rm -rf -- "$artifacts"
}
trap cleanup EXIT
bash scripts/smoke/archive.sh HEAD candidate "$artifacts"
"${compose[@]}" up -d --wait --pull never --no-build db search
container_id=$("${compose[@]}" run --rm -d --no-deps --pull never --name "$name" \
    -v "$artifacts:/artifacts:ro" -v "$LOCKSONAR_SMOKE_SOURCE/pub/index.php:/test-index.php:ro" \
    -e PACKAGE_TEST=browser test)
# Keep all setup and HTTP logs inside the temporary lab.
for ((i=0; i<300; ++i)); do
    if docker exec "$name" php -r 'exit(@fsockopen("127.0.0.1",18645) ? 0 : 1);' 2>/dev/null; then
        platform=magento
        if [[ -d "$LOCKSONAR_SMOKE_SOURCE/vendor/mage-os/framework" ]]; then platform=mage-os; fi
        node scripts/smoke/browser/check.cjs "$name" "$platform"
        exit 0
    fi
    if [[ $(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null) != true ]]; then
        break
    fi
    sleep 2
done
echo 'The isolated Magento Admin did not start.' >&2
exit 1
