# Headscale Threat Model

Snapshot of the unreleased 0.30.0 line. Paths are under `hscontrol/` unless noted. This names what could go wrong, who would do it, and what matters most. It lists no fixes; concrete gaps live in a separate findings list.

## 1. System and scope

Headscale is a self-hosted Tailscale control server for one tailnet on one host (systemd, Docker, or NixOS). It is the trust root. Every node believes what it says about which WireGuard key owns which IP, which peers it may reach, which DNS and relays to use, and whether an SSH login may proceed. Node traffic bypasses it unless the embedded DERP relay is on.

In scope: public router (`router.go`), Noise server (`noise.go`), registration and OIDC (`auth.go`, `oidc.go`), State and NodeStore (`state/`), map streamer (`mapper/`), policy engine (`policy/v2/`), admin APIs with their rate limit and CORS (`api/`, `scope/`, `ratelimit.go`, `cors.go`), database (`db/`), DNS and node certificates (`dns/`), listeners and TLS (`serve.go`, `tls.go`), embedded DERP (`derp/`), the optional TailSQL node on the tailnet (`tailsql.go`, `embedded.go`), metrics listener (`debug.go`), templates, and the release pipeline (`.github/workflows/`, `.goreleaser.yml`, `flake.nix`, `tools/bump`).

Out of scope: `HEADSCALE_DEBUG_*` switches and the NixOS test kit; the local host (socket group, database bypass flag (`offline/`), file permissions); third-party API consumers as software; dev and CI tooling (`cmd/hi`, `integration/`, `servertest/`); Tailscale client bugs; root on the server.

Deployment assumptions: headscale terminates TLS on public port 443; the admin API and OAuth token endpoint share that port; admins are trusted, tailnet users probably but not certainly; all four registration paths are used; relay is mostly Tailscale's public DERP map; node certificates through a DNS provider are on; the metrics listener stays on loopback.

## 2. Trust boundaries

| ID  | Edge                                                                                 | What checks it                                                                                                                                                                                                                                                                                                                                                                                                            |
| --- | ------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| B1  | Internet to public router                                                            | HTTPS, or plain HTTP with a warning. No authentication. 30 s timeouts, bodies capped per route at 1 MiB or less. `/api` is rate limited per client address (B7); no other route is.                                                                                                                                                                                                                                       |
| B2  | Any machine key to Noise tunnel                                                      | Any client key completes the handshake and gets a private HTTP/2 server (`noise.go:118-154`). Inside, only `/machine/register` serves unregistered keys; every other route needs a registered NodeKey bound to this MachineKey (`noise.go:1119-1130`). 1 MiB body, 30 s read and idle, no per-IP cap.                                                                                                                     |
| B3  | Registered node to State                                                             | NodeKey lookup plus MachineKey match. Hostinfo bounded by size and count only. Routes take effect once approved.                                                                                                                                                                                                                                                                                                          |
| B4  | State to every visible peer                                                          | Peers if a rule matches in either direction. A peer receives a Hostinfo subset (hostname, OS, services, SSH host keys, AppConnector), endpoints, node and disco keys, owner email, every extra DNS record, the full DERP map, and filter rules with complete source lists.                                                                                                                                                |
| B5  | Browser to registration, OIDC callback, confirm                                      | 96-bit auth IDs, single-use state and nonce, CSRF token on confirm, PKCE optional.                                                                                                                                                                                                                                                                                                                                        |
| B6  | Headscale and the identity provider                                                  | Identity is issuer plus subject. Claims overwrite name and email on every login. `allowed_*` filters optional. User row written before confirm.                                                                                                                                                                                                                                                                           |
| B7  | API client to `/api/headscale/v0`, `/api/v1` (deprecated), `/api/v2`, token endpoint | Constant-time SHA-256 of random secrets. 100 requests per 10 s per client address by default (`ratelimit.go`), which the operator can raise or turn off; behind a reverse proxy every client shares one address unless `trusted_proxies` is set. No lockout or audit log. Admin keys are all-access and can mint more admin keys; in v0 an OAuth token cannot mint one. OAuth tokens are scope and tag bounded, one hour. |
| B8  | Node through headscale to DNS provider                                               | Only the node's own `_acme-challenge` name, four in flight per node. Provider token sits in config.                                                                                                                                                                                                                                                                                                                       |
| B9  | Tailscale DERP map URL to all nodes                                                  | Fetched every three hours. A non-200 answer or a map that breaks the region rules is refused; no size limit, no check of where relays point. Pushed to everyone.                                                                                                                                                                                                                                                          |
| B11 | DERP clients to embedded relay, `/verify`, STUN                                      | Admitted if the NodeKey is registered (`derp.server.verify_clients`, on by default). STUN open.                                                                                                                                                                                                                                                                                                                           |
| B13 | Policy document to engine                                                            | `tagOwners` defines who may claim tags. `TagOwnedByTags` reads the live policy, one hop: a tag owns itself and the tags whose `tagOwners` list it.                                                                                                                                                                                                                                                                        |
| B14 | Release pipeline to operator hosts                                                   | Tag push, goreleaser, GitHub Releases, ghcr.io, Docker Hub. Checksums only, no signatures. Base image by tag.                                                                                                                                                                                                                                                                                                             |

Route sources of truth: `router.go` `createRouter`, the `/machine` block in `noise.go`, the Huma registrations in `api/headscale/v0`, `api/v1` and `api/v2`, the mux in `debug.go`.

## 3. Assets

The Noise private key is the root of trust and has no rotation or revocation path. Next: the TLS key and ACME account, admin API keys, OAuth clients and tokens, pre-auth keys, pending auth IDs, and the policy document, whose `tagOwners` section is tag authority. Node identity records and approved routes decide who is who and where traffic goes. Peer metadata (home IP endpoints, Hostinfo, user emails) is confidential. The DNS provider token controls a public zone and certificate issuance under `base_domain`. The metrics listener is a privileged introspection surface (node records, policy, config). Availability matters less than it looks: WireGuard sessions survive an outage, but joins, key rotation, policy pushes, SSH check mode, node certificates, and embedded relay stop. Release artefacts run on every operator host.

## 4. Attackers

| ID  | Who                                                            | Reaches                                                        | Cannot                                                         |
| --- | -------------------------------------------------------------- | -------------------------------------------------------------- | -------------------------------------------------------------- |
| A1  | Anonymous Internet                                             | B1, B2 (tunnel layer), B5, B11. Every route in `createRouter`. | Read other tunnels, forge server keys, guess a 256-bit secret. |
| A2  | Hostile registered node, possibly a modified client            | A1 plus B3, B4, B8, B11. The `/machine` block in `noise.go`.   | Change policy, see other tunnels, forge peers' keys.           |
| A3  | Hostile tailnet user with an IdP account                       | B5, B6. Becomes A2 per device.                                 | Assert another user's claims.                                  |
| A4  | Holder of a leaked pre-auth key or OAuth secret                | B3 or B7 within the credential's declared limits.              | Anything beyond declared scope, if enforcement holds (T2, T3). |
| A5  | Holder of a leaked admin API key                               | B7 in full. Equivalent to an admin.                            | Read the Noise key or database directly.                       |
| A6  | Compromised dependency: IdP, DERP map source, DNS provider, CA | B6, B8, B9.                                                    |                                                                |
| A7  | Supply-chain adversary                                         | B14.                                                           |                                                                |

Not modelled: root on the host, WireGuard or Noise flaws, client-only bugs, legitimate admins.

## 5. Threats

Entries end with likelihood, impact, priority.

**T1. A leaked admin API key gives silent total control.** Elevation, repudiation. A5 at B7. Keys sit in web-UI configs, CI secrets, and Terraform state. The holder rewrites policy, registers their own machine as any user, mints tagged pre-auth keys, and mints fresh admin keys to outlive revocation. Nothing records which key acted. Evidence: `api/v1/apikeys.go:82-100`; `api/headscale/v0/apikeys.go:232-240`; no failed-auth logging in `api/` or `db/`. Medium, High, **High**.

**T2. A scoped OAuth credential escalates to admin through policy and tag ownership.** Elevation. A4 at B7 and B13. In database policy mode, `policy_file` replaces the whole policy including `tagOwners`. Ownership checks read the live policy, so the holder then owns any tag and can mint keys or retag devices; one-hop ownership does not help once the holder writes `tagOwners`. The v0 policy write takes the same scope. Scope names copy Tailscale's, so operators assume Tailscale's blast radius. Evidence: `api/v2/acl.go:118-173`; `api/headscale/v0/policy.go:149`; `policy/v2/policy.go:1672-1707`. Medium, High, **High**.

**T3. A leaked pre-auth key is a standing join credential.** Spoofing, elevation. A4 at B3. Keys are pasted into cloud-init, Dockerfiles, and CI. The holder joins as the key's user or tags and becomes A2 with that identity's grants. Evidence: v2 default and maximum expiry 90 days (`api/v2/keys.go:24,407-413`); v0 requires an expiry (`api/headscale/v0/authkeys.go:98`), v1 does not; admin-created key tags are checked for shape only (`db/preauth_keys.go:33-48`), and at registration only for being defined in `tagOwners`, not for who owns them (`state/state.go:4914-4915`); reusable keys have no node cap. High, High, **High**.

**T4. A victim completes a registration the attacker started.** Spoofing. A1 at B5 and B6. The attacker runs `tailscale up`, receives `/register/{auth_id}`, and sends the link to a user. The user authenticates at the genuine IdP and lands on the confirm page, which shows an attacker-chosen hostname. One click binds the attacker's machine to the user's identity. An admin approving the wrong auth ID has the same effect. Evidence: `oidc.go:192-201,933-970`; `api/v1/auth.go:77-94`. Medium, High, **High**.

**T5. The identity provider chain admits or confuses users.** Spoofing, elevation. A3 and A6 at B6 and B13. With `allowed_*` unset, anyone who can log in at the IdP joins. Policy names users by name or email, both overwritten from claims. A user who can choose their IdP name or email makes a policy alias ambiguous, or becomes the sole match when the victim's row is absent. A policy write with an ambiguous alias is refused, but for a policy already in force the alias matches nobody, with one error logged at boot and on each user change. An email match beats a name match, so a chosen name no longer collides with another user's email; two users with one email, or one name, still do. Evidence: `oidc.go:386,399,558-591`; `policy/v2/types.go:498-546`; `policy/v2/policy.go:179-191,309-312,1435-1438`; `policy/v2/compiled.go:595-603`. Medium, High, **High**.

**T6. Re-registration lets a user or node change ownership, tags, or lifetime.** Elevation, tampering. A2 and A3 at B3. Registration reconciles MachineKey, NodeKey, user, tags, and auth method across first join, re-auth, user switch, and key reuse. Any inconsistency grants a device, tag, or lifetime nobody approved. Evidence: a login-registered tagged node is claimable by any user on that machine (`state/state.go:4753-4775`); client-supplied expiry is stored uncapped on first join and on key rotation (`state/state.go:5019-5022,5271-5290`); 0.29.7 fixed several such cases. Medium, High, **High**.

**T7. A hostile node steers traffic through routes or names.** Spoofing, tampering. A2 at B3 and B4. A compromised router inside an `autoApprovers` prefix announces a more specific route and is approved automatically. Primary election goes to the available router with the oldest control session, so a hostile router that stays connected through one reconnect of the legitimate router takes the route and keeps it. Freed MagicDNS names can be taken. Evidence: `policy/v2/policy.go:1819-1867`; `state/node_store.go:1171-1236`. Medium, High, **High**.

**T8. The netmap over-discloses peers.** Information disclosure. A2 and A3 at B4. One low-privilege device learns every reachable peer's OS, services, SSH host keys, home IP endpoints, and owner email. Evidence: `types/node.go:1592-1626`; `mapper/mapper.go:68-147`. High, Low to Medium, Medium.

**T9. Anyone exhausts the control plane.** Denial of service. A1 and A2 at B1 to B3. Throwaway machine keys open unlimited tunnels and fill the 1024-entry registration cache, which then refuses every enrolment and OIDC login for 15 minutes. A registered node holds at most four map sessions, a fifth closing the oldest, but tunnels stay uncounted. Evidence: the rate limit covers `/api` only (`router.go:110-122`); `noise.go:1162-1178`; `mapper/node_conn.go:26,252-273`; `state/state.go:3551-3566`. High, Medium, **High**.

**T10. A stolen node key gets Tailscale SSH despite check mode.** Elevation. A2 at B3. Check mode forces re-authentication when a node key is stolen. A check completes on the OIDC confirm page, for the source node's owner only, or through an admin's API approval. Any weakness in who may complete a check, how long an approval lasts, or whose word is trusted defeats its purpose. Evidence: `noise.go:475-597,721-793`; `oidc.go:758-810,849-856`; `api/v1/auth.go:107-121`. Low to Medium, Medium, Medium.

**T11. The node-certificate path abuses the public zone or its token.** Spoofing, tampering. A2 at B8. Every node can cause TXT writes under `base_domain` and obtain a public certificate for its MagicDNS name, including a name another service used before. The provider token is usually zone-wide, so a config leak or code execution yields the zone. Evidence: `noise.go:973-999`; `types/node.go:973-1009`. Low to Medium, High, Medium.

**T12. Theft of the Noise or TLS key yields a lasting fake control plane.** Spoofing. Any file read, at B1 and B2. Nodes pin nothing but `server_url` and the Noise key from `/key`. An attacker with the key and traffic steering maps their own key to victims' IPs and reads everything. No rotation, no revocation. Evidence: `handlers.go:222-260`. Low, Critical, Medium.

**T13. An unvalidated external feed steers or crashes the server.** Tampering, denial of service. A6 at B9. The DERP map from Tailscale is checked for HTTP status and region consistency only, then goes to every node. A hostile source still directs relayed traffic through attacker relays (metadata and outages, not plaintext) or sends an unbounded body. Evidence: `derp/derp.go:141-184`. Low, Medium, Low.

**T14. The release pipeline ships a backdoored build.** Tampering. A7 at B14. Consumers cannot tell a tampered artefact from a genuine one, so a compromised token, Action, runner, or dependency reaches every host unnoticed. Evidence: checksums only (`.goreleaser.yml:172-173`); base image by tag (`.goreleaser.yml:114,147`); the release job holds `contents: write`, `packages: write`, and the Docker Hub token (`.github/workflows/release.yml:18-41`); one provider from a personal namespace (`go.mod:33`). Controls: Actions named by release tag with their commits pinned in `.github/workflows/actions.lock`, `build.yml` read-only apart from pull-request comments, reproducible builds, vendor hash check. Low, Critical, Medium.

## 6. Priorities

| Priority | Threats                        |
| -------- | ------------------------------ |
| High     | T1, T2, T3, T4, T5, T6, T7, T9 |
| Medium   | T8, T10, T11, T12, T14         |
| Low      | T13                            |

Nothing is Critical. Every path to full control needs a leaked credential, a hostile insider, a compromised dependency, or a file-read bug. Anonymous attackers get denial of service, not control.

Assumptions that move the ranking most:

1. Admin API Internet-reachable. Firewalled, T1 and T2 drop to Medium.
2. Registered nodes may be hostile. Trusted nodes lower or remove T6, T7, T8, T10, T11, and half of T9.
3. OIDC filters often unset. Strict filters drop T5 to Medium.
4. `autoApprovers` in use. Manual approval drops T7 to Medium.
5. Host compromise out of scope. In scope, T12 is the top item.
6. Node certificates on with a zone-wide token. Off, T11 disappears.
7. Policy in the database. File mode drops T2 to Medium.

## 7. Triage rules

- Any file read, path traversal, or config dump is Critical (T12).
- A node-facing path that skips expiry or revocation checks is High.
- A tag-ownership decision resolved from mutable policy is High (T2).
- A bypass of the registration confirm step is High (T4).
- A new field peers receive is Medium (T8); a leak to non-visible peers is High.
- Registration changes in `state/state.go` need adversarial review (T6).
