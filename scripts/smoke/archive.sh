#!/usr/bin/env bash
set -euo pipefail
artifacts=$3
archive() {
    local commit tree
    commit=$(git rev-parse --verify "$1^{commit}")
    tree=$(git rev-parse --verify "$commit:magento-module")
    printf '%s source=%s module=%s\n' "$2" "$commit" "$tree"
    git archive --format=zip -o "$artifacts/$2.zip" "$commit" magento-module
    git show "$commit:magento-module/composer.json" > "$artifacts/$2.json"
    git ls-tree -r "$tree" > "$artifacts/$2.tree"
    printf '%s' "$tree" > "$artifacts/$2.ref"
    sha256sum "$artifacts/$2.zip"
}
archive "$1" "$2"
