#!/usr/bin/env bash
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
head=$(git rev-parse HEAD)
route() {
    GITHUB_SHA=$head GITHUB_REF=refs/heads/main GITHUB_EVENT_NAME=push \
    REQUIRED_RESULT=success BEFORE_SHA=$head env "$@" bash scripts/publication.sh
}
for result in failure cancelled skipped ''; do
    if route REQUIRED_RESULT="$result" >/dev/null 2>&1; then exit 1; fi
done
if route GITHUB_SHA=0000000000000000000000000000000000000000; then exit 1; fi
if route GITHUB_REF=refs/heads/other; then exit 1; fi
if route GITHUB_EVENT_NAME=pull_request; then exit 1; fi
test "$(route)" = ''
test "$(route GITHUB_EVENT_NAME=workflow_dispatch TARGET=pages)" = pages=true
test "$(route GITHUB_EVENT_NAME=workflow_dispatch TARGET=mirror)" = mirror=true
test "$(route GITHUB_EVENT_NAME=workflow_dispatch TARGET=none)" = ''
echo 'Publication dispatch and refusal checks passed'

# Local throwaway history, with no configured remotes. Include a quoted filename.
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
git init -q -b main "$scratch"
mkdir -p "$scratch"/{scripts,demo,magento-module,threat-feed/dist}
cp scripts/publication.sh "$scratch/scripts/"
cd "$scratch"
commit_fixture() {
    git add .
    git -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm fixture
    head=$(git rev-parse HEAD)
}
commit_fixture
before=$head
touch threat-feed/dist/feed-v1.json{,.sig}
commit_fixture
test "$(route BEFORE_SHA="$before")" = ''
before=$head
touch 'demo/demo résumé.js'
commit_fixture
test "$(route BEFORE_SHA="$before")" = pages=true
before=$head
touch magento-module/module.php
commit_fixture
test "$(route BEFORE_SHA="$before")" = mirror=true
echo 'Feed, Pages and mirror paths verified'
