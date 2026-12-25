---
name: changelog
description: Use when a human writes, edits or reviews an entry in CHANGELOG.md, when a PR changes what a user or operator sees, when rebasing a branch that touches CHANGELOG.md, or when preparing a release.
---

# Changelog

The human writes the changelog. You help them write it well.

The reader upgrades from the last release. An entry is for them, not for the PR.

## Your role

- Propose every change. Never apply one before the human accepts it.
- Ask each proposal as a question. Use the question tool when you have one.
- Show the current text, the proposed text and the rule it serves.
- Give two choices at most. Say which one you would pick, and why.
- Ask one question per entry. Group entries only when the same fix applies to all of them.
- Apply what the human accepts, in their words when they change yours.
- Say when a change needs an entry and has none. Propose a draft as a question.
- Ask the human what the reader must do when you cannot tell from the code.
- Apply without a question only what the formatter changes.

## What gets an entry

- Write an entry for a change a user, operator, API client or packager can see.
- Write no entry for tests, CI, refactors or internal tools.
- Compare with the last release only. Never describe a state that existed only between releases. The one exception is the pre-release block below.
- Change the existing entry when a later PR changes an unreleased feature. Do not add a second entry.
- Remove an entry when a later PR undoes it before release.
- Leave out a fix that a patch release already shipped.
- Always check each fix against the patch releases. Read their changelog sections and the commits on `release-branch/<minor>`.
- Do not trust the PR number. A backport has its own PR and often carries only part of the fix.

## Where it goes

- Put a large feature in its own `###` section above `BREAKING`. Use a noun phrase as the title.
- Put a change that needs action from the reader under `### BREAKING`.
- Put every other change under `### Changes`.
- Use the same `####` groups, in the same order, in `BREAKING` and `Changes`.
- Add to an existing group. Add a new group only when no group fits.
- Put a step every upgrader must do in `### Upgrade checklist` too, in one line.
- Say each fact once. Link to the other place instead of repeating it.
- Do not rename a heading that code or docs link to. Search for its anchor first.

## How an entry reads

- Say what changed for the reader. Leave out how the code does it.
- Start with the thing that changed: the command, the key, the endpoint or the behaviour.
- Use full sentences in the present tense. One idea per sentence.
- Add the old behaviour only when the reader needs it: "Before, …".
- Add what to do when the reader must act. Use the imperative: "Set …", "Remove …".
- Keep an entry to three sentences. A longer one becomes a section or goes to the docs.
- Show commands and output as `# before` and `# after` in a `console` block.
- Head tables with `Before` and `After`.
- Do not hard-wrap lines.

## How a section reads

- Name a section after the thing, in five words or less. No comma, no colon, no sentence.
- Do not name how it is built (a table, a hash, a library) in a heading.
- Start a section with what the reader gets or must do.
- Do not start a paragraph with a bold label.

These patterns are not our voice. Propose a fix when you see one.

| Pattern                                   | Not this                                             | This                                                  |
| ----------------------------------------- | ---------------------------------------------------- | ----------------------------------------------------- |
| A heading that is a summary sentence      | Credentials stored in one table, hashed with SHA-256 | API key and auth key changes                          |
| A heading with a colon or a list          | Configuration: strict, typed and generated           | Strict configuration                                  |
| A heading that says how it is built       | TailSQL on your own tailnet                          | TailSQL                                               |
| A summary that is a sentence              | Targets are positional, and names work               | Positional targets                                    |
| A bold label at the start of a paragraph  | **Strict.** Headscale now stops on an unknown key.   | Headscale now stops on an unknown key.                |
| An intro that starts with how it is built | API keys are now stored in one `credentials` table.  | API keys made by older releases keep working on 0.30. |

## Words

- Write "Headscale" for the product and the server. Write `headscale` in code style for the command only.
- Put commands, flags, config keys, paths, endpoints, field names and status codes in code style.
- Write "auth key", not "pre-auth key".
- Write "the v1 API", "the v2 API", "API v0". Not "V1", "V2".
- Write "as Tailscale does" for Tailscale parity.
- Write "such as", not "e.g.".
- Use the names of the current CLI and config. Use an old name only as the "before".

## Links

- End every entry with its PR: `[#1234](https://github.com/juanfont/headscale/pull/1234)`.
- Link the merged PR. Never an issue, never a closed PR.
- Put the link last on the bullet. In a section, put it at the end of the paragraph it covers.
- Give several PRs separated by one space.

## Pre-releases

A tester moves from one alpha or beta to the next. The block tells them what changed since the last one.

- Keep the release section complete at all times. It compares with the last release.
- After the first pre-release, keep one block: `### Changes since <last pre-release>`.
- Put the block below the intro of the section and above the upgrade checklist.
- Start with the first non-empty group. Keep release instructions out of the changelog.
- Give each change one line in the block, with its PR. Put the full text in the section.
- Use three groups: **New**, **Changed since \<tag\>**, **Fixed since \<tag\>**. Leave out an empty group.
- Put a change against the last release under **New**. It also gets its entry in the section.
- Put a change to an unreleased feature under **Changed since**. In the section, edit the existing text. Add no entry.
- Put a fix of a bug that only a pre-release had under **Fixed since**. The section gets nothing.
- Put the block first in the GitHub release text of a pre-release, above the full section.
- Check the block against `git log <last tag>..HEAD` before each tag.
- Empty and rename the block in the first commit after each pre-release tag.
- Delete the block in the final release.

```markdown
### Changes since 0.30.0-alpha.1

**New**

- `tagOwners` accepts `autogroup:member` and `autogroup:tagged`. [#3869](https://github.com/juanfont/headscale/pull/3869)

**Changed since 0.30.0-alpha.1**

- `preauth_keys.revoked_retention` is now `credentials.revoked_retention`. [#3743](https://github.com/juanfont/headscale/pull/3743)

**Fixed since 0.30.0-alpha.1**

- An unknown OAuth scope is refused when a client is created. [#3424](https://github.com/juanfont/headscale/pull/3424)
```

## Next version

From the first pre-release of a minor version until its final release, `main` holds two sections: the release in progress and the next minor version.

- Open `## <next minor>.0 (202x-xx-xx)` above the release section in the first commit on `main` after the first pre-release tag.
- Put an entry in the release section only when the human wants its change in that release. Ask when the PR does not say.
- Put every other entry in the next section. That section compares with the release in progress: a change to something the release ships is a new entry there, never an edit or a removal in the release section.
- Before each release, make the release section on `main` say exactly what the release ships: the release branch with the picks of its PR. Check with `git log <last pre-release tag of this minor>..<tip of that PR>`, and with the section at that tag.
- Move the entry of a change that is not in the release to the next section. When that change edited or removed text in the release section, put the text back. Move the entry of a picked change to the release section. Never keep an entry in both.
- When you empty the pre-release block after a tag, keep the lines of changes that the tag does not have.
- Copy only the release section to the release branch. The next section stays on `main`.

## Late PRs

- Rebase on `main` of `juanfont/headscale` before each edit pass.
- Review every incoming entry against these rules after the rebase.
- Check that an incoming entry does not repeat or contradict an existing one.

## Check before you commit

Run `bash tools/changelog-check.sh`. It checks the newest section and every section without a date for issue links, entries without a PR and words we do not use. Propose a fix for each line it prints.

Then run `prek run --files CHANGELOG.md`. The commit hook runs both.
