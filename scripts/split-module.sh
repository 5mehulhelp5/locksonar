#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 ]]; then
    printf 'Usage: %s <mirror> <full-source-commit> <refs/heads/main|refs/tags/TAG>\n' "$0" >&2
    exit 2
fi

mirror=$1
source_commit=$2
destination_ref=$3

resolved_commit=$(git rev-parse --verify --end-of-options "${source_commit}^{commit}")
if [[ "$source_commit" != "$resolved_commit" ]]; then
    printf 'Expected the full source commit ID, got %s.\n' "$source_commit" >&2
    exit 1
fi

case "$destination_ref" in
    refs/heads/main)
        ;;
    refs/tags/*)
        git check-ref-format "$destination_ref"
        tag_object=$(git show-ref --verify --hash "$destination_ref")
        tag_commit=$(git rev-parse --verify "${tag_object}^{commit}")
        if [[ "$tag_commit" != "$source_commit" ]]; then
            printf 'Source tag %s resolves to %s, expected %s.\n' \
                "$destination_ref" "$tag_commit" "$source_commit" >&2
            exit 1
        fi
        ;;
    *)
        printf 'Unsupported mirror ref: %s\n' "$destination_ref" >&2
        exit 2
        ;;
esac

source_tree=$(git rev-parse --verify "${source_commit}:magento-module")
split_commit=$(git subtree split --quiet --prefix=magento-module "$source_commit")
split_tree=$(git rev-parse --verify "${split_commit}^{tree}")
if [[ "$split_tree" != "$source_tree" ]]; then
    printf 'Split tree %s differs from source module tree %s.\n' "$split_tree" "$source_tree" >&2
    exit 1
fi

# An explicit refspec keeps Git's fast-forward and tag immutability checks in effect.
git push --no-follow-tags --recurse-submodules=no -- "$mirror" "${split_commit}:${destination_ref}"
