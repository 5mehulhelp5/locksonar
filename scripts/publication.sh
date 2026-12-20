#!/usr/bin/env bash
# Called only by the CI workflow, after the aggregate job.
set -euo pipefail
[[ $REQUIRED_RESULT == success && $GITHUB_SHA == "$(git rev-parse --verify HEAD)" ]] || exit 1
if [[ $GITHUB_EVENT_NAME == release ]]; then
    [[ $GITHUB_REF == refs/tags/* ]]
    [[ $(git rev-parse --verify "$GITHUB_REF^{commit}") == "$GITHUB_SHA" ]]
    [[ $(git rev-parse --verify refs/remotes/origin/main) == "$GITHUB_SHA" ]]
    echo mirror=true
    exit 0
fi
[[ $GITHUB_REF == refs/heads/main ]] || exit 1
case "$GITHUB_EVENT_NAME" in
    workflow_dispatch)
        case "$TARGET" in
            none) ;;
            pages|mirror) echo "$TARGET=true" ;;
            *) exit 1 ;;
        esac ;;
    push)
        [[ $BEFORE_SHA =~ ^[0-9a-f]{40}$ ]]
        git merge-base --is-ancestor "$BEFORE_SHA" "$GITHUB_SHA"
        changed() {
            local destination=$1 rc
            shift
            git diff --quiet "$BEFORE_SHA" "$GITHUB_SHA" -- "$@" && return 0
            rc=$?
            [[ $rc == 1 ]] || exit "$rc"
            echo "$destination=true"
        }
        changed pages demo/ .github/workflows/pages.yml
        changed mirror magento-module/ .github/workflows/split-module.yml \
            scripts/split-module.sh scripts/tests/split-module.sh ;;
    *) exit 1 ;;
esac
