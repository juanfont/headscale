#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GOWORK=off CGO_ENABLED=0 LC_ALL=C
unset GOFLAGS GOOS GOARCH

mkdir -p "$tmp/headscale/cmd/headscale" "$tmp/headscale/tools" "$tmp/headscale/docs/ref"
cp "$root/.goreleaser.yml" "$tmp/headscale/"
cp "$root/tools/release-check.sh" "$root/tools/release-generate.sh" "$tmp/headscale/tools/"
cd "$tmp/headscale"
cat > go.mod <<'MOD'
module example.com/headscale

go 1.24.0

// Tidy removes this block, reproducing release-time go.mod edits.
require (
)
MOD
# Prints a line for any arguments, so each generate command writes a file.
printf 'package main\nimport "fmt"\nfunc main() { fmt.Println("generated") }\n' > cmd/headscale/main.go
printf 'dist/\nvendor/\nrelease-assets/\n' > .gitignore
printf '.TH HEADSCALE 1\n.SH NAME\nheadscale\n' > docs/ref/headscale.1
git init -q
git config user.name 'Release check test'
git config user.email 'release-check@example.invalid'
git remote add origin https://github.com/juanfont/headscale.git
git add .
git commit -qm 'Create release fixture'
git tag v0.0.1
check="$PWD/tools/release-check.sh"

expect_failure() {
    local label=$1 message=$2
    shift 2
    if "$@" > "$tmp/failure.log" 2>&1; then
        printf 'FAIL: %s unexpectedly succeeded\n' "$label" >&2
        exit 1
    fi
    if ! grep -Fq "$message" "$tmp/failure.log"; then
        cat "$tmp/failure.log" >&2
        exit 1
    fi
    printf 'PASS: %s\n' "$label"
}

# Use the real release hooks and every configured target, without publishing.
if ! goreleaser build --snapshot --clean > "$tmp/build.log" 2>&1; then
    cat "$tmp/build.log" >&2
    exit 1
fi
binaries=(dist/headscale_*/headscale)
bash "$check" "${binaries[@]}"
printf 'PASS: clean release builds, including cross-compiled binaries\n'
for asset in config-example.yaml headscale-nixos-options.nix headscale.1.gz; do
    if [[ ! -s release-assets/$asset ]]; then
        printf 'FAIL: release-assets/%s not generated\n' "$asset" >&2
        exit 1
    fi
done
if ! gzip -dc release-assets/headscale.1.gz | cmp -s - docs/ref/headscale.1; then
    printf 'FAIL: release-assets/headscale.1.gz is not the committed man page\n' >&2
    exit 1
fi
printf 'PASS: release assets generated, the man page is the committed one\n'

git config status.showUntrackedFiles no
printf '// dirty\n' >> cmd/headscale/main.go
expect_failure 'unstaged change' 'working tree is dirty' bash "$check"
go build -o dist/dirty ./cmd/headscale
git add cmd/headscale/main.go
expect_failure 'staged change' 'working tree is dirty' bash "$check"
git restore --staged --worktree cmd/headscale/main.go
expect_failure 'dirty binary after source cleanup' 'lacks clean VCS metadata' bash "$check" dist/dirty

touch untracked
expect_failure 'untracked file despite Git display settings' 'working tree is dirty' bash "$check"
rm untracked

go build -buildvcs=false -o dist/unstamped ./cmd/headscale
expect_failure 'missing VCS metadata' 'lacks clean VCS metadata' bash "$check" dist/unstamped
expect_failure 'missing binary' 'no such file or directory' bash "$check" dist/missing

git commit --allow-empty -qm 'Advance fixture HEAD'
expect_failure 'binary from another commit' 'was not built from HEAD' bash "$check" "${binaries[0]}"

# Tag guards: a fixture release at HEAD, with its remote branches as refs. main is
# at HEAD too, unless the third argument says where the release branch left it.
release_fixture() {
    local docs=$1 changelog=$2
    printf 'extra:\n  headscale:\n    version: %s\n' "$docs" > mkdocs.yml
    printf '# CHANGELOG\n\n%b\n' "$changelog" > CHANGELOG.md
    git add mkdocs.yml CHANGELOG.md
    git commit -qm 'Prepare fixture release'
    git update-ref refs/remotes/origin/main "${3:-HEAD}"
    git update-ref refs/remotes/origin/release-branch/1.2 HEAD
}

release_fixture 1.2.0-alpha.1 '## 1.2.0 (202x-xx-xx)'
bash "$check" tag v1.2.0-alpha.1
printf 'PASS: pre-release tag on the tip of its release branch\n'
bash "$check" tag not-a-tag true
printf 'PASS: snapshot build skips the tag guards\n'
expect_failure 'malformed tag' 'is not vX.Y.Z' bash "$check" tag 1.2.0
expect_failure 'missing release branch' 'does not exist' bash "$check" tag v1.3.0-alpha.1
expect_failure 'docs version of another release' 'mkdocs.yml has extra.headscale.version 1.2.0-alpha.1, not 1.2.0-beta.1' \
    bash "$check" tag v1.2.0-beta.1

git update-ref refs/remotes/origin/release-branch/1.2 HEAD~1
expect_failure 'release branch behind HEAD' 'is not the tip of' bash "$check" tag v1.2.0-alpha.1
git update-ref refs/remotes/origin/release-branch/1.2 HEAD
git update-ref refs/remotes/origin/main HEAD~1
expect_failure 'first pre-release off main' 'is not on origin/main' bash "$check" tag v1.2.0-alpha.1
git tag v1.2.0-alpha.1
release_fixture 1.2.0-beta.1 '## 1.2.0 (202x-xx-xx)'
expect_failure 'release branch fast-forwarded to main' 'holds commits of origin/main' bash "$check" tag v1.2.0-beta.1
git update-ref refs/remotes/origin/main HEAD~1
bash "$check" tag v1.2.0-beta.1
printf 'PASS: later pre-release on a release branch that left main\n'
git tag v1.2.0-alpha.2 "$(git commit-tree -m 'Lost release' 'HEAD^{tree}')"
expect_failure 'release branch without an earlier release' 'does not contain v1.2.0-alpha.2' \
    bash "$check" tag v1.2.0-beta.1
git tag -d v1.2.0-alpha.2 > /dev/null
release_fixture 1.2.0-beta.1 '## 1.3.0 (202x-xx-xx)\n\n## 1.2.0 (202x-xx-xx)' v1.2.0-alpha.1
expect_failure 'release branch that took main' 'has a section above 1.2.0' bash "$check" tag v1.2.0-beta.1

release_fixture 1.2.0 '## 1.1.0 (2001-01-01)' v1.2.0-alpha.1
expect_failure 'no changelog section' 'has no section for 1.2.0' bash "$check" tag v1.2.0
release_fixture 1.2.0 '## 1.2.0 (202x-xx-xx)' v1.2.0-alpha.1
expect_failure 'undated final release' 'has no date for 1.2.0' bash "$check" tag v1.2.0
# Longer than a pipe holds, as the real section is.
long=$(printf -- '- entry %s\\n' {1..20000})
release_fixture 1.2.0 "## 1.2.0 (2001-01-01)\n\n### Changes since 1.2.0-beta.1\n\n$long\n## 1.1.0 (2000-01-01)" v1.2.0-alpha.1
expect_failure 'pre-release block in a final release' 'still has the pre-release block' bash "$check" tag v1.2.0
release_fixture 1.2.0 '## 1.2.0 (2001-01-01)\n\n## 1.1.0 (2000-01-01)\n\n### Changes since 1.1.0-beta.1' v1.2.0-alpha.1
bash "$check" tag v1.2.0
printf 'PASS: final tag, dated and without the pre-release block\n'
git tag v1.2.0
bash "$check" tag v1.2.0
printf 'PASS: final tag that already exists, as in the release workflow\n'
git tag v9.0.0
expect_failure 'patch of an old line' 'v9.0.0 is already released' bash "$check" tag v1.2.0
git tag -d v9.0.0 v1.2.0 > /dev/null

release_fixture 1.2.1 '## 1.2.1 (2001-02-01)' v1.2.0-alpha.1
bash "$check" tag v1.2.1
printf 'PASS: patch tag on a release branch that left main\n'

changelog="$root/tools/changelog-check.sh"
next='# CHANGELOG\n\n## 1.3.0 (202x-xx-xx)\n\n### Changes\n\n- New. [#1](https://example.invalid/pull/1)\n\n## 1.2.0 (202x-xx-xx)'
printf '%b\n' "$next\n\n- Intro.\n\n## 1.1.0 (2000-01-01)\n\n### Changes\n\n- Released." > CHANGELOG.md
bash "$changelog"
printf 'PASS: changelog with a next version section\n'
printf '%b\n' "$next\n\n### Changes\n\n- No link." > CHANGELOG.md
expect_failure 'entry without a link below the next version' 'No link.' bash "$changelog"
git restore CHANGELOG.md

# Reintroducing a mutating preparation hook must abort the actual build pipeline.
sed -i '/    - go mod vendor/a\    - go mod tidy' .goreleaser.yml
git add .goreleaser.yml
git commit -qm 'Reproduce release-time tidy'
expect_failure 'preparation dirties source' 'working tree is dirty' goreleaser build --snapshot --clean --single-target

cd "$tmp"
expect_failure 'Git failure' 'not a git repository' bash "$check"
