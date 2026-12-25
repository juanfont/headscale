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
- From then on, the branch takes backports only: cherry-picks of commits already on `main`. Never merge or fast-forward `main` into it. All work lands on `main` first, and `main` moves on to the next minor version.
- Only the release commit is made on the branch: the docs version and the changelog section.
- A release runs the tools and workflows of its own branch. Pick changes to them too.
- Tag only the tip of a release branch.

## Every release

1. Fetch the remote. Agree with the human which commits the release takes.
2. Prepare the release in a PR. The first pre-release goes to `main`. Every other release goes to the release branch, as `release-branch/0.30: prepare <version>`:
   - Cherry-pick the backports with `git cherry-pick -x`. Leave `CHANGELOG.md` out of each pick.
   - Set `extra.headscale.version` in `mkdocs.yml` to the version without `v`.
   - Update `CHANGELOG.md` as the release kind below says. For a later pre-release and the final release, first correct the section on `main`, then copy it to the branch (see "Next version" in the changelog skill).
3. After the merge, fetch and check out the tip of the branch the PR went to: the merge gave the commits new IDs. Check that the tip is the merge commit of the PR (`gh pr view <PR> --json mergeCommit`), that CI was green on the PR and that its base did not move. Stop and ask when one is not so. For the first pre-release, create the release branch at that commit and push it. Ask first.
4. Run `git fetch <remote> --tags && RELEASE_REMOTE=<remote> bash tools/release-check.sh tag <tag>`. It must pass immediately before the tag push: the push itself moves the container and docs aliases, before you publish the release.
5. Create the tag on the tip of the release branch and push it. Ask first.
6. Watch the Release action: `gh run watch` on the run for the tag. Read the log if it fails.
7. Write the release text into the draft (see "Release text").
8. Check the draft and recheck contributors immediately before asking to publish (see "Check"). Publish only after approval.
9. Do the follow-up of the release kind. Set the docs version on `main` too, unless `main` has a newer one.

## First pre-release of a minor (alpha.1)

- Changelog: the heading stays `## 0.30.0 (202x-xx-xx)`. No "Changes since" block.
- Right after the tag push: open the next version section in the first commit on `main`. See "Next version" in the changelog skill.
- Release text: the whole section.

## Later pre-release (beta.1, rc.1)

- Changelog: check the "Changes since" block against `git log <last tag>..HEAD`.
- Release text: the block first, then the whole section.
- Follow-up: empty and rename the block in the first commit on `main` after the tag.

## Final release (0.30.0)

- Changelog: delete the "Changes since" block. Set the date in the heading.
- Release text: the whole section.
- Follow-up: correct the section on `main` once more against the tag, for entries that came after the copy. Then set the date and delete the block there too.
- Follow-up: check that the docs deployed as `stable` and that the containers have `latest`.

## Patch release (0.30.1)

- Open a PR to the release branch: `release-branch/0.30: prepare 0.30.1`. It holds the backports, the changelog section and the mkdocs version.
- Changelog: a new section `## 0.30.1 (date)` on the release branch.
- Stop and ask when a newer minor is already released. The guard refuses the tag, because `latest` would move back.
- Follow-up: copy the section to `main`: `CHANGELOG: add 0.30.1`. Set the mkdocs version on `main` too.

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
- The draft has the binaries, the deb packages, `checksums.txt` and `headscale-nixos-options.nix`.
- A pre-release is marked as a pre-release. Its containers have `unstable`, not `latest`.
- A final release has containers with `latest` and `stable`.

## When a step fails

- A guard fails before the tag: fix the commit, then run the guard again.
- The Release action fails after the tag is pushed: stop and ask. A pushed tag is never moved; the fix is a new version.
