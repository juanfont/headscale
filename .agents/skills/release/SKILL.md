---
name: release
description: Use when cutting a Headscale release (alpha, beta, release candidate, final or patch), when creating or moving a release branch, when tagging, or when writing the text of a GitHub release.
---

# Release

The human owns the release. You prepare each step and ask before every step that other people can see.

## Your role

- Ask before each of these: push a branch, push a tag, publish a release.
- Show the exact command, the tag and the commit in the question.
- Never force-push. Never move or delete a pushed tag.
- Stop and ask when a guard fails. Do not work around it.
- Use the changelog skill for every change to `CHANGELOG.md`.

## Names

- Tags: `v0.30.0-alpha.1`, `v0.30.0-beta.1`, `v0.30.0-rc.1`, `v0.30.0`, `v0.30.1`.
- Branch: `release-branch/0.30`.
- Remote: the one that points to `juanfont/headscale`. Its name differs per clone: find it with `git remote -v`.

## Branches

- Create `release-branch/<minor>` at the first pre-release of a minor version.
- Until the final release, only fast-forward the branch to `main`. All work lands on `main` first.
- After the final release, the branch takes backports only. `main` moves on.
- Tag only the tip of a release branch.

## Every release

1. Fetch the remote.
2. Prepare the commit on `main` (or on the release branch for a patch):
   - Set `extra.headscale.version` in `mkdocs.yml` to the version without `v`.
   - Update `CHANGELOG.md` as the release kind below says.
3. Check that CI is green on that commit. Fast-forward the release branch to it and push it. Ask first. A patch commit reaches the branch through its PR.
4. Run `git fetch <remote> --tags && RELEASE_REMOTE=<remote> bash tools/release-check.sh tag <tag>`. It must pass immediately before the tag push: the push itself moves the container and docs aliases, before you publish the release.
5. Create the tag on the tip of the release branch and push it. Ask first.
6. Watch the Release action: `gh run watch` on the run for the tag. Read the log if it fails.
7. Write the release text into the draft (see "Release text").
8. Check the draft and recheck contributors immediately before asking to publish (see "Check"). Publish only after approval.
9. Do the follow-up of the release kind.

## First pre-release of a minor (alpha.1)

- Changelog: the heading stays `## 0.30.0 (202x-xx-xx)`. No "Changes since" block.
- Create the release branch at the commit.
- Release text: the whole section.

## Later pre-release (beta.1, rc.1)

- Changelog: check the "Changes since" block against `git log <last tag>..HEAD`.
- Release text: the block first, then the whole section.
- Follow-up: empty and rename the block in the first commit on `main` after the tag.

## Final release (0.30.0)

- Changelog: delete the "Changes since" block. Set the date in the heading.
- Release text: the whole section.
- Follow-up: check that the docs deployed as `stable` and that the containers have `latest`.
- Follow-up: add the heading of the next version on `main` with the first entry that needs it.

## Patch release (0.30.1)

- Open a PR to the release branch: `release-branch/0.30: prepare 0.30.1`. It holds the backports, the changelog section and the mkdocs version.
- Cherry-pick backports with `git cherry-pick -x`. Adapt them to the branch's API in the same commit.
- Never bring a newer minor's feature or API change to make a backport or an update fit. Ask when a fix needs more than a small change.
- Changelog: a new section `## 0.30.1 (date)` on the release branch. Keep `(202x-xx-xx)` until the release day is set.
- Stop and ask when a newer minor is already released. The guard refuses the tag, because `latest` would move back.
- Follow-up: copy the section to `main`: `CHANGELOG: add 0.30.1`. Set the mkdocs version on `main` too, unless `main` documents a newer minor.

### Security updates

- Read the Go release notes at `https://go.dev/doc/devel/release`. Use the newest patch of the branch's Go minor.
- Change every Go pin together. Find them with `git grep -nF '<old version>'`.
- When the branch takes Go from nixpkgs and nixpkgs lacks that version, override `go` in the flake with the go.dev source tarball. Say why in one comment.
- Update modules to the versions on `main` where they build on the branch. Some modules move only together: follow `tools/bump/AGENTS.md` on `main` and the notes in the branch's `go.mod`. Keep `tailscale.com` on the newest patch of the branch's Tailscale minor.
- Leave out a module whose update pulls a newer `tailscale.com` minor. Say so in the PR.
- Run `go run golang.org/x/vuln/cmd/govulncheck@latest -show verbose ./...`. Update each module that has a fix, indirect ones too. List the findings without a fix in the PR.
- Run `go run ./cmd/vendorhash update` after each change of `go.mod` or `go.sum`. Then, when the branch has `tools/bump`, run `go run ./tools/bump verify` and fix what it reports about the pins you changed. Leave its other findings out of the patch.
- Run the unit tests and `nix build`. Check the Go version of the binary with `go version <binary>`.

## Patch of an older minor (0.29.9 while 0.30 is in pre-release)

- Use the skills and the tools of `main`. The release branch has old ones or none.
- Tell the human which guards the branch's Release action and `.goreleaser.yml` run, and which they lack.
- Work in a checkout of the release branch, and take the scripts from a checkout of `main`. In step 4, put `<main checkout>/tools/release-check.sh` in place of the script path. Do the same for `tools/changelog-check.sh`.
- The guard refuses the tag when a newer stable version is out, because `latest`, `stable` and the docs would move back. Stop and ask.
- Publish with `gh release edit <tag> --draft=false --latest`. Look first at `git ls-remote --tags <remote>`: when a newer stable version came out after your tag, stop and ask.
- Follow-up on `main`: put the section below the newer minor's section, above the previous patch of the same minor. Take what the patch shipped out of the newer minor's section, as the changelog skill says.

## Release text

- Keep what GoReleaser wrote: "## Upgrade" and "## Changelog".
- Put the tagged release notes first, then one `## Contributors` section immediately before `## Upgrade`. Keep credits out of `CHANGELOG.md`.
- Copy the text from `CHANGELOG.md` at the tag. Do not rewrite it.
- Use `gh release view <tag> --json body` and `gh release edit <tag> --notes-file <file>`.
- Check the complete body against GitHub’s 125,000-character limit before writing the draft. When the text does not fit, replace the commit list under "## Changelog" with the compare link: `https://github.com/juanfont/headscale/compare/<previous tag>...<tag>`.
- If the body still exceeds the limit, attach the full list as `CONTRIBUTORS.md` and link it below the thank-you in place of the inline list. Check the link and size again. Never truncate the list.

## Contributors

Use this format for every release. Replace the example handles with one comma-separated list sorted alphabetically by handle, ignoring case.

```markdown
## Contributors

Thank you to everyone who opened a pull request, wrote or co-authored a commit, reported an issue, reviewed a change, tested Headscale or helped through discussion.

@alex, @blair, @casey
```

Choose the range for `git log <base>..<tag>` by release kind.

- First pre-release and final release: use the merge base of the previous stable minor’s latest patch (or its initial release) and the target tag. The final credits the whole cycle, including all pre-releases.
- Later pre-release: use the preceding pre-release of this minor. For example, `v0.30.0-alpha.1..v0.30.0-beta.1`.
- Patch: use the preceding stable tag on this release branch. Trace backports to the original PR and credit both the original work and the backport.

Build the list from public evidence. Keep source links for review.

1. Check all commits and associated merged PRs, including docs, tests and CI. Include PR authors, commit authors and `Co-authored-by` trailers. Check original commits for squashed PRs.
2. Follow issue links in commits, PRs and discussions, including duplicate reports. Credit reporters even when the issue predates the range. Check milestones and issues opened or closed during the cycle for missed reports.
3. Review PR reviews, inline comments, issue threads, GitHub Discussions and pre-release feedback through publication. Include reviewers, testers and people who helped reproduce, diagnose or resolve problems. Check unlinked reports and feedback for relevance.
4. Include maintainers. Exclude bot accounts, `[bot]` handles and known automation. Merge roles and aliases by GitHub account ID. Check Git identities against `.mailmap` and verified aliases. Review uncertain matches manually. Use a public name when no handle exists. Never publish email addresses or private reports.

## Check

- Repeat the contributor lookup against the exact tag and fresh GitHub activity. Reconcile late reports, reviews and testing with the draft. If the list changes, update the draft and repeat the check.
- Read back the draft with `gh release view <tag> --json body`. Verify one Contributors section immediately before Upgrade and the complete alphabetical list inline or in the linked asset. Each human appears once. Check for bots and unresolved identities before asking to publish.
- The draft has the binaries, the deb packages, `checksums.txt` and the extra files that `.goreleaser.yml` lists at the tag.
- A pre-release is marked as a pre-release. Its containers have `unstable`, not `latest`.
- A final or patch release has containers with `latest` and `stable`.

## When a step fails

- A guard fails before the tag: fix the commit, then run the guard again.
- The Release action fails after the tag is pushed: stop and ask. A pushed tag is never moved; the fix is a new version.
