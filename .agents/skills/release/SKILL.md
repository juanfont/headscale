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

1. Fetch the remote. Check that CI is green on the commit to release.
2. Prepare the commit on `main` (or on the release branch for a patch):
   - Set `extra.headscale.version` in `mkdocs.yml` to the version without `v`.
   - Update `CHANGELOG.md` as the release kind below says.
3. Fast-forward the release branch to that commit and push it. Ask first.
4. Run `RELEASE_REMOTE=<remote> bash tools/release-check.sh tag <tag>`. It must pass.
5. Create the tag on the tip of the release branch and push it. Ask first.
6. Watch the Release action: `gh run watch` on the run for the tag. Read the log if it fails.
7. Write the release text into the draft (see "Release text").
8. Check the result (see "Check"). Then publish the draft. Ask first.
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
- Changelog: a new section `## 0.30.1 (date)` on the release branch.
- Stop and ask when a newer minor is already released. The guard refuses the tag, because `latest` would move back.
- Follow-up: copy the section to `main`: `CHANGELOG: add 0.30.1`. Set the mkdocs version on `main` too.

## Release text

- Keep what GoReleaser wrote: "## Upgrade" and "## Changelog".
- Put the changelog text above "## Upgrade".
- Copy the text from `CHANGELOG.md` at the tag. Do not rewrite it.
- Use `gh release view <tag> --json body` and `gh release edit <tag> --notes-file <file>`.
- GitHub cuts a release body at 125,000 characters. When the text does not fit, replace the commit list under "## Changelog" with the compare link: `https://github.com/juanfont/headscale/compare/<previous tag>...<tag>`.

## Check

- The draft has the binaries, the deb packages, `checksums.txt` and `headscale-nixos-options.nix`.
- A pre-release is marked as a pre-release. Its containers have `unstable`, not `latest`.
- A final release has containers with `latest` and `stable`.

## When a step fails

- A guard fails before the tag: fix the commit, then run the guard again.
- The Release action fails after the tag is pushed: stop and ask. A pushed tag is never moved; the fix is a new version.
