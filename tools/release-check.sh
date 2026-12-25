#!/usr/bin/env bash
set -euo pipefail

status=$(git status --porcelain --untracked-files=all)
if [[ -n "$status" ]]; then
    printf 'release: working tree is dirty\n%s\n' "$status" >&2
    exit 1
fi

fail() {
    printf 'release: %s\n' "$1" >&2
    exit 1
}

# tag <tag> [is-snapshot]: refuse a tag that HEAD must not carry. Run it before
# the tag exists; goreleaser runs it again, so a tag pushed by hand stops too.
# It reads the remote's branches, so the checkout must have fetched them.
check_tag() {
    local tag=$1 remote=${RELEASE_REMOTE:-origin}
    if [[ ! $tag =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)(-(alpha|beta|rc)\.[0-9]+)?$ ]]; then
        fail "tag $tag is not vX.Y.Z or vX.Y.Z-(alpha|beta|rc).N"
    fi
    local minor="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}" patch=${BASH_REMATCH[3]} pre=${BASH_REMATCH[4]}
    local version=${tag#v} branch head tip docs heading block tags other
    branch="$remote/release-branch/$minor"
    head=$(git rev-parse HEAD)

    tip=$(git rev-parse --verify --quiet "refs/remotes/$branch") \
        || fail "$branch does not exist: push the release branch before the tag"
    [[ $tip == "$head" ]] \
        || fail "HEAD is not the tip of $branch: fast-forward the release branch to it, or check the branch out"

    # Until X.Y.0 the release branch only follows main.
    if [[ -n $pre || $patch == 0 ]]; then
        git merge-base --is-ancestor "$head" "refs/remotes/$remote/main" \
            || fail "HEAD is not on $remote/main: until $minor.0 the release branch only fast-forwards to main"
    fi

    docs=$(awk '/^  headscale:$/ { found = 1; next } found && /^    version:/ { print $2; exit }' mkdocs.yml)
    [[ $docs == "$version" ]] \
        || fail "mkdocs.yml has extra.headscale.version ${docs:-unset}, not $version"

    heading=$(grep -m1 "^## ${minor/./\\.}\\.$patch (" CHANGELOG.md) \
        || fail "CHANGELOG.md has no section for $minor.$patch"

    [[ -n $pre ]] && return
    [[ $heading =~ \([0-9]{4}-[0-9]{2}-[0-9]{2}\)$ ]] \
        || fail "CHANGELOG.md has no date for $minor.$patch: $heading"
    # No pipe into grep -q: it stops early, and pipefail then hides the match.
    block=$(awk -v h="$heading" '$0 == h { found = 1; next } found && /^## / { exit } found && /^### Changes since / { print; exit }' CHANGELOG.md)
    [[ -z $block ]] \
        || fail "CHANGELOG.md still has the pre-release block in $minor.$patch: delete \"Changes since\""
    # A final release moves latest and stable, in the registries and the docs.
    tags=$(git tag --list 'v[0-9]*')
    for other in $tags; do
        [[ $other =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
        if [[ $other != "$tag" && $(printf '%s\n%s\n' "$tag" "$other" | sort -V | tail -n1) == "$other" ]]; then
            fail "$other is already released: $tag would move latest and stable back to an older version"
        fi
    done
}

if [[ ${1:-} == tag ]]; then
    # A snapshot build has no tag to hold to these rules.
    if [[ ${3:-false} != true ]]; then
        check_tag "${2:?release: tag needs a tag name}"
    fi
    exit 0
fi

for binary in "$@"; do
    info=$(go version -m "$binary")
    if ! grep -Eq '[[:space:]]vcs.modified=false$' <<< "$info"; then
        printf 'release: %s lacks clean VCS metadata\n%s\n' "$binary" "$info" >&2
        exit 1
    fi
    revision=$(git rev-parse HEAD)
    if ! grep -Eq "[[:space:]]vcs.revision=${revision}$" <<< "$info"; then
        printf 'release: %s was not built from HEAD\n%s\n' "$binary" "$info" >&2
        exit 1
    fi
done
