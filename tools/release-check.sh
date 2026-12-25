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
    local version=${tag#v} branch head tip docs heading other fork started= left=
    branch="$remote/release-branch/$minor"
    head=$(git rev-parse HEAD)

    tip=$(git rev-parse --verify --quiet "refs/remotes/$branch") \
        || fail "$branch does not exist: push the release branch before the tag"
    [[ $tip == "$head" ]] \
        || fail "HEAD is not the tip of $branch: bring the release branch to it, or check the branch out"

    # The release branch starts on main, leaves it at a release and from then on
    # holds every release of its minor.
    fork=$(git merge-base "$head" "refs/remotes/$remote/main") \
        || fail "HEAD shares no history with $remote/main"
    for other in $(git tag --list "v$minor.*"); do
        [[ $other == "$tag" ]] && continue
        started=1
        git merge-base --is-ancestor "$other" "$head" \
            || fail "HEAD does not contain $other: the release branch lost a release"
        git merge-base --is-ancestor "$fork" "$other" && left=1
    done
    if [[ -z $started ]]; then
        [[ $fork == "$head" ]] \
            || fail "HEAD is not on $remote/main: the first release of $minor starts from main"
    elif [[ -z $left ]]; then
        fail "HEAD holds commits of $remote/main newer than the last release: pick them, do not merge or fast-forward"
    fi

    docs=$(awk '/^  headscale:$/ { found = 1; next } found && /^    version:/ { print $2; exit }' mkdocs.yml)
    [[ $docs == "$version" ]] \
        || fail "mkdocs.yml has extra.headscale.version ${docs:-unset}, not $version"

    heading=$(grep -m1 -F "## $minor.$patch (" CHANGELOG.md) \
        || fail "CHANGELOG.md has no section for $minor.$patch"
    # main opens the next section on top: it must not come along with a pick.
    [[ $(grep -m1 '^## ' CHANGELOG.md) == "$heading" ]] \
        || fail "CHANGELOG.md has a section above $minor.$patch: the release branch holds work for a newer version"

    [[ -n $pre ]] && return
    [[ $heading =~ \([0-9]{4}-[0-9]{2}-[0-9]{2}\)$ ]] \
        || fail "CHANGELOG.md has no date for $minor.$patch: $heading"
    if awk -v h="$heading" '$0 == h { found = 1; next } found && /^## / { exit } found' CHANGELOG.md \
        | grep '^### Changes since ' > /dev/null; then
        fail "CHANGELOG.md still has the pre-release block in $minor.$patch: delete \"Changes since\""
    fi
    # A final release moves latest and stable, in the registries and the docs.
    for other in $(git tag --list 'v[0-9]*' | grep -Ex 'v[0-9]+\.[0-9]+\.[0-9]+'); do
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
