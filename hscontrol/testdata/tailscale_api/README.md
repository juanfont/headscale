# Raw Tailscale API recordings

Transcripts of calls against the live Tailscale API, made on the tscap test
tailnet with disposable nodes and keys that each probe deleted again. They are
not in tscap's step format and no test reads them; the `/api/v2` tests cite
their row IDs (`probe-U U5k`) in the comments that explain why Headscale
answers as it does.

Each file states its own time and setup in its first lines. Secrets are cut to
`…-REDACTED`, IPs to `REDACTED-IP`, the tailnet owner's login to `REDACTED-USER`
and the second user's to `REDACTED-USER2`; their user ids to `REDACTED-USER-ID`,
`REDACTED-USER2-ID` and their numeric client ids to `REDACTED-USER-UID`,
`REDACTED-USER2-UID`. Keep every file as it is; a new recording is a new file.

| File      | What it records                                                  |
| --------- | ---------------------------------------------------------------- |
| `probe-A` | auth keys with tags in and out of the policy, admin API key      |
| `probe-G` | key and OAuth client errors, delete and read-after-delete        |
| `probe-J` | device calls: tags, authorized, attributes, delete               |
| `probe-N` | one exit prefix enabled, as the node sees it                     |
| `probe-P` | one exit prefix enabled, as a peer sees it                       |
| `probe-Q` | an OAuth token deleting its own client                           |
| `probe-R` | tags of a new OAuth client, admin API key                        |
| `probe-T` | keys, OAuth clients, descriptions, listing with `all=true`       |
| `probe-U` | OAuth token rules: tags, scopes, refusals by scope, key listing  |
| `probe-V` | devices by token scope; tag writes by tagged tokens              |
| `probe-W` | keys in use, joins with ended keys, description characters       |
| `probe-X` | a second login on one machine key; tagged node key rotation      |
| `probe-Y` | two users on one machine key: which user's node a tagged one is  |
| `probe-Z` | a tagged node taken by an untagged login: its user or tag owners |
| `probe-AA` | untagged nodes on one machine key: client and admin actions      |
| `probe-AB` | several tagged nodes on one machine key; OAuth keys; API untag   |
| `probe-AC` | several nodes qualify for one login: which one is taken (runs 1-9) |
| `probe-AC2` | the same, runs 10-17, with the numeric device ids                |
| `probe-AD` | who may take a tagged node: groups, autogroups, retag, OAuth, expiry |
| `probe-AE` | the second user as a plain member: API key, keys minted as admin, takeovers |
| `probe-IA` | browser logins on one machine key: which node is taken, untag, expiry |
| `probe-IB` | browser logins with the second user as member: tagged node takeover |
| `probe-IC` | browser logins by an admin onto tagged nodes it does not own |
| `probe-FE` | soak case F38: reusable key, API-tagged second profile, force-reauth |
| `probe-ID` | browser logins: OAuth, expired, logged-out, other user, force-reauth, retag, unowned tags |
| `probe-IE` | browser logins with two candidates; a member advertising tags |
| `probe-EG` | ephemeral nodes taken by another user; a tag owned by a tag |
| `probe-AP` | device approval on: waiting state, /admin URL, takeovers of approved nodes |
| `probe-TW` | login onto two untagged nodes of its user; OAuth node retagged; two logins at once |
| `probe-SK` | same tagged key again after an API tag change |

## Index of logins

`logins.jsonl` lists every client command of `probe-X` to `probe-AE`, `EG`, `FE`,
`AP`, `TW`, `SK` and `IA` to `IE`, one JSON object per line. It names what the row labels
say in free text; the states stay in the probe files.

- `file`, `line`: the command. `before`, `after`: lines of the device rows around it
  (JSON after `: `), 0 when there was none.
- `login`: `key`, `oauth` (key minted by an OAuth client), `browser`, or empty for a
  command without a login (switch, restart, logout). `user`, `tags`: of that login.
  `role` is given where it was not constant: `odin` is the owner, `thor` else an admin.
- `key`: the auth key of that login, by the name its `mint` line gives it. The same name
  within one case (`hosts`) is the same key used again. Absent for a browser login, and
  where the file does not tell which of several single-use keys it was.
- `nodeKey`, `oldNodeKey`: from the client's register request. Labels are unique within
  one run of a file; compare them only between a row and its own states.
- `outcome`: `new` node, `took` an existing one, `kept` (key ignored, node key still
  valid), `refused`, `overwritten` (accepted, then replaced by the login at the same
  moment), `unclear` (two commands before one device row), `reconnect`, `none`.
  `node` is the node the client got.
- `sharesSnapshot`, `apiBetweenBeforeAndLogin`, `apiBetweenLoginAndAfter`: something
  else happened between `before` and `after`.

Tag owners in all of them: `tag:server`, `tag:client`, `tag:router` odin;
`tag:slotm-thor` thor; `tag:slotm-both` odin and thor; `tag:slotm-any`
`autogroup:member`; `tag:slotm-grp` a group of thor; `tag:slotm-adm`
`autogroup:admin`; `tag:slotm-tt` `tag:slotm-thor`.
