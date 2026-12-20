#!/usr/bin/env bash
set -euo pipefail

split_script="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)/split-module.sh"
tmp_dir=$(mktemp -d /tmp/locksonar-split-test.XXXXXXXX)
trap 'rm -rf -- "$tmp_dir"' EXIT

export LC_ALL=C GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ALLOW_PROTOCOL=file
export GIT_AUTHOR_NAME=Fixture GIT_AUTHOR_EMAIL=fixture@example.invalid
export GIT_COMMITTER_NAME=Fixture GIT_COMMITTER_EMAIL=fixture@example.invalid
export GIT_AUTHOR_DATE=2026-01-01T00:00:00Z GIT_COMMITTER_DATE=2026-01-01T00:00:00Z

assert_equal() {
    if [[ "$1" != "$2" ]]; then
        printf '%s\nExpected: %s\nActual:   %s\n' "$3" "$1" "$2" >&2
        exit 1
    fi
}

expect_failure() {
    local expected=$1 output
    shift
    if output=$("$@" 2>&1); then
        printf 'Expected failure containing %s, but the command succeeded.\n%s\n' "$expected" "$output" >&2
        exit 1
    fi
    if [[ "$output" != *"$expected"* ]]; then
        printf 'Expected failure containing %s, got:\n%s\n' "$expected" "$output" >&2
        exit 1
    fi
}

mirror="$tmp_dir/mirror.git"
tags_only_mirror="$tmp_dir/tags-only.git"
git init -q -b main "$tmp_dir/source"
git init -q --bare -b main "$mirror"
git init -q --bare -b main "$tags_only_mirror"
cd "$tmp_dir/source"

mkdir magento-module
printf 'historical module\n' > magento-module/package
printf 'outside the module\n' > README
git add magento-module README
historical=$(git commit-tree "$(git write-tree)" -m 'Historical release')
git tag -a v1.0.0 -m 'Historical release' "$historical"
git tag v1.0.1 "$historical"

printf 'current module\n' > magento-module/package
git add magento-module
latest=$(git commit-tree "$(git write-tree)" -p "$historical" -m 'Advance source main')
git update-ref refs/heads/main "$latest"
git branch v1.0.1 "$latest"
git branch branch-only "$historical"

main_ref=refs/heads/main
release_ref=refs/tags/v1.0.0
historical_tree=$(git rev-parse "$historical:magento-module")
latest_tree=$(git rev-parse "$latest:magento-module")

bash "$split_script" "$mirror" "$historical" "$main_ref"
bash "$split_script" "$mirror" "$latest" "$main_ref"
mirror_main=$(git --git-dir="$mirror" rev-parse --verify "$main_ref")
assert_equal "$latest_tree" "$(git --git-dir="$mirror" rev-parse "${main_ref}^{tree}")" \
    'Main must contain the exact current module tree.'
assert_equal "$main_ref" "$(git --git-dir="$mirror" for-each-ref --format='%(refname)')" \
    'Main sync must only publish main.'
printf 'OK: main bootstraps and advances with the exact source tree.\n'

git tag v-current "$latest"
bash "$split_script" "$mirror" "$latest" refs/tags/v-current
assert_equal "$mirror_main" "$(git --git-dir="$mirror" rev-parse --verify refs/tags/v-current)" \
    'The current tag must resolve to the already synchronized main.'
printf 'OK: a release of the current commit matches mirror main.\n'

bash "$split_script" "$mirror" "$historical" "$release_ref"
mirror_tag=$(git --git-dir="$mirror" rev-parse --verify "$release_ref")
assert_equal "$(git --git-dir="$mirror" rev-parse "${main_ref}^")" "$mirror_tag" \
    'The historical tag must point to the historical split commit.'
assert_equal "$historical_tree" "$(git --git-dir="$mirror" rev-parse "${release_ref}^{tree}")" \
    'The historical tag must contain the exact historical module tree.'
assert_equal "$mirror_main" "$(git --git-dir="$mirror" rev-parse --verify "$main_ref")" \
    'Publishing a historical release must preserve the newer main.'
printf 'OK: an annotated historical tag publishes with mirror main ahead.\n'

mirror_refs=$(git --git-dir="$mirror" show-ref)
bash "$split_script" "$mirror" "$historical" "$release_ref"
bash "$split_script" "$mirror" "$latest" "$main_ref"
assert_equal "$mirror_refs" "$(git --git-dir="$mirror" show-ref)" \
    'Identical retries must preserve all mirror refs.'
printf 'OK: identical release and main retries preserve all refs.\n'

bash "$split_script" "$tags_only_mirror" "$historical" refs/tags/v1.0.1
assert_equal "$mirror_tag refs/tags/v1.0.1" "$(git --git-dir="$tags_only_mirror" show-ref)" \
    'A release must publish only the exact tag even when a branch has the same name.'
printf 'OK: a lightweight release resolves the exact tag and only creates that ref.\n'

# The same tree at another commit still conflicts with a published tag.
different_commit=$(git commit-tree "$historical_tree" -m 'Different commit with the same tree')
git tag v-conflict "$historical"
git push -q "$mirror" "$different_commit:refs/tags/v-conflict"
mirror_refs=$(git --git-dir="$mirror" show-ref)
expect_failure 'already exists' bash "$split_script" "$mirror" "$historical" refs/tags/v-conflict
expect_failure 'non-fast-forward' bash "$split_script" "$mirror" "$historical" "$main_ref"
expect_failure 'expected' bash "$split_script" "$mirror" "$latest" "$release_ref"
expect_failure 'not a valid ref' bash "$split_script" "$mirror" "$historical" refs/tags/branch-only
assert_equal "$mirror_refs" "$(git --git-dir="$mirror" show-ref)" \
    'Conflicts and invalid source refs must preserve all mirror refs.'
printf 'OK: tag conflicts, main rollback and invalid source refs fail without rewriting refs.\n'

mkdir "$tmp_dir/bin"
cat > "$tmp_dir/bin/git" <<'GIT'
#!/usr/bin/env bash
if [[ "$1" == subtree && "$2" == split ]]; then
    printf '%s\n' "$FIXTURE_WRONG_SPLIT"
else
    exec "$FIXTURE_GIT" "$@"
fi
GIT
chmod +x "$tmp_dir/bin/git"
expect_failure 'differs from source module tree' env \
    FIXTURE_GIT="$(command -v git)" FIXTURE_WRONG_SPLIT="$latest" PATH="$tmp_dir/bin:$PATH" \
    bash "$split_script" "$mirror" "$historical" "$release_ref"
assert_equal "$mirror_refs" "$(git --git-dir="$mirror" show-ref)" \
    'A split with the wrong tree must preserve all mirror refs.'
printf 'OK: a split with an incorrect tree aborts before push.\n'
