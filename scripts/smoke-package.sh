#!/usr/bin/env bash
# Rehearse exact committed module archives offline in disposable Magento roots.
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
    '') modes=(fresh upgrade) ;;
    rollback|clock|stability) modes=("$1") ;;
    *) echo "Usage: $0 [rollback|clock|stability]" >&2; exit 2 ;;
esac
if (( $# > 1 )); then
    echo "Usage: $0 [rollback|clock|stability]" >&2
    exit 2
fi
# shellcheck source=scripts/smoke/source.sh
source scripts/smoke/source.sh
candidate=$(git rev-parse --verify "HEAD^{commit}")
artifacts=$(mktemp -d /tmp/locksonar-dist.XXXXXXXX)
run_id=${artifacts##*.}
compose=()
cleanup() {
    if (( ${#compose[@]} )); then "${compose[@]}" down --volumes --timeout 5; fi
    rm -rf -- "$artifacts"
}
trap cleanup EXIT
bash scripts/smoke/archive.sh "$candidate" candidate "$artifacts"
bash scripts/smoke/archive.sh refs/tags/v1.0.1 previous "$artifacts"
for mode in "${modes[@]}"; do
    echo "Testing archive: $mode"
    compose=(docker compose --env-file /dev/null -p "locksonar-dist-${run_id,,}-$mode" -f scripts/smoke/compose.yml)
    run_options=()
    if [[ "$mode" == rollback ]]; then
        "${compose[@]}" up -d --wait --pull never --no-build db search
        run_options=(--no-deps --pull never)
    fi
    "${compose[@]}" run --rm -T "${run_options[@]}" -v "$artifacts:/artifacts:ro" -e "PACKAGE_TEST=$mode" test
    "${compose[@]}" down --volumes --timeout 5
    compose=()
done
