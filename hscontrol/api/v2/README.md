# API v2: Headscale's v2 API

This is Headscale's v2 HTTP API, served at `/api/v2`. Some of its endpoints are
**ported from Tailscale's API**, reusing Tailscale's wire shapes, so the
Tailscale ecosystem that cannot talk to Headscale today works: the
[Terraform/OpenTofu provider], [tscli], and the official [Go client]
(`tailscale.com/client/tailscale/v2`).

It is **not** a port of the whole Tailscale API. Ported endpoints are added one
at a time, only as we need them; a headscale-native v2 endpoint may use
headscale's own conventions. The headscale-native admin API is API v0, at
`/api/headscale/v0` (`hscontrol/api/headscale/v0`). This guide is for the endpoints **ported from Tailscale**.

[Terraform/OpenTofu provider]: https://registry.terraform.io/providers/tailscale/tailscale/latest
[tscli]: https://github.com/jaxxstorm/tscli
[Go client]: https://pkg.go.dev/tailscale.com/client/tailscale/v2

## Conventions

- Operations derived from Tailscale carry the `Tailscale compat` tag.
- `POST /device/{id}/update-client` is undocumented by Tailscale. Its shape
  comes from SaaS captures (`servertest/testdata/steps/update-client*.hujson`):
  no body, `200 {}` once the node started the update, `404 "not found"` for
  every device it will not update. It reaches the node as c2n `POST /update`.
- The `{tailnet}` path segment must be `-` (the single Headscale tailnet);
  anything else is `404`. See `requireDefaultTailnet`.
- Errors use **Tailscale's** body (`{"message","data","status"}`), installed as
  a per-API transform (`tailscaleErrorTransformer` in `errors.go`). A future
  headscale-native v2 operation would keep Huma's RFC 9457 problem+json.
- Auth accepts a credential as **HTTP Basic** (key as username, what the SDK
  sends) or **Bearer**: an admin API key (`hskey-api-…`), or an OAuth access
  token (`hskey-oauthtok-…`). See `authMiddleware`.
- Each operation declares the Tailscale scope it requires (`auth_keys`,
  `oauth_keys`, `devices:core`, `devices:routes`,
  `devices:posture_attributes`, `policy_file`, `feature_settings`, each with a
  `:read` subset, plus `all`/`all:read`).
  `requireScope` records it both for the middleware and in the generated
  OpenAPI, as an `x-required-scope` extension and a sentence in the operation
  description, so the scope shows up in the docs and spec. Enforcement: an
  **admin API key is all-access** (scope checks skipped); an **OAuth access
  token is scope-limited**, the middleware checks the operation's declared scope
  against the token's grant (`scope.Grants`, where a write scope subsumes its
  `:read` and `all`/`all:read` are super-scopes). The two are told apart by
  credential prefix. A token without the scope is refused as Tailscale does
  (`scopeRefusal`): 403 when it holds the `:read` half of a write scope, 404
  `"not found"` otherwise.
- Resolve one entity by id with a typed getter (`GetNodeByID`, `GetUserByID`,
  `GetAPIKeyByID`, `GetPreAuthKeyByID`); add one to state/db if it is missing
  rather than scanning a `List`. Build responses from the view accessors
  (`NodeView`/`UserView`/`PreAuthKeyView`), never `AsStruct()`.
- Reuse upstream wire shapes, but declare the request/response structs here:
  Huma reflects these to build the OpenAPI schema, and the upstream `Key`'s
  `ExpirySeconds *time.Duration` marshals as nanoseconds, which the spec and
  every client read as seconds.

## OAuth clients & scopes

Most of the Tailscale ecosystem (the Terraform provider, `tscli`, the Go client)
accepts **either** an API key **or OAuth 2.0 client-credentials**; the Kubernetes
operator is OAuth-only. Supporting OAuth lets all of them drive Headscale.

- **OAuth clients** are not a separate resource; they are `keyType:"client"` on
  the keys endpoint, exactly as Tailscale does it. Create
  (`POST /api/v2/tailnet/-/keys` with `{"keyType":"client","scopes":[…],"tags":[…]}`)
  returns a `Key` whose `id` is the client id and whose `key` is the secret,
  **shown once**; get/list never re-expose it. The secret is
  `hskey-client-<clientID>-<secret>`, embedding the client id so the token
  endpoint derives it from the secret (Tailscale's `get-authkey` trick). See
  `keys.go` (`createOAuthClient`) and `db/oauth.go`.
- **Token endpoint** `POST /api/v2/oauth/token` (`oauth.go`) is a plain handler,
  not a Huma operation: it takes `application/x-www-form-urlencoded` and emits
  RFC 6749 OAuth2 error bodies (`{"error","error_description"}`). Credentials
  arrive in the body or HTTP Basic; optional space-delimited `scope`/`tags`
  give the token some of the client's scopes, and tags by the rule below. It
  returns a 1-hour `Bearer` access token (`hskey-oauthtok-…`).
- **Scope enforcement** is the one seam in `authMiddleware`. **Tag enforcement**:
  a token gives a key, a client or a device all the tags it holds, or tags that
  each are owned by one of them in the policy's `tagOwners`, and nothing between
  (`State.TagsRefused` → `policy/v2`), so e.g. an operator token tagged
  `tag:k8s-operator` may mint `tag:k8s` keys.
- Credentials/tokens are stored like API keys, as rows of the unified
  `credentials` table: a public id/prefix plus a **SHA-256** hash of the
  256-bit secret (no JWT, no signing keys). `OAuthClient` and
  `OAuthAccessToken` live in `types/oauth.go` and `db/oauth.go`.

## OAuth with the tailscale client and GitHub Action

The stock `tailscale` client (`feature/oauthkey`) accepts an OAuth client secret
as an auth key: it exchanges it at `/api/v2/oauth/token`, mints a tagged key via
`CreateKey`, then registers re-advertising those tags. Server-side this relies on
two things: `db.AuthenticateOAuthClient` accepting the `tskey-client-` prefix
alias (the client only runs the exchange for it), and pre-auth key registration
tolerating `RequestTags` that are a subset of the key's tags.
`TestAPIv2OAuthTailscaleClientAuthKey` in `servertest/` drives the real client
code through this; `.github/workflows/tailscale-action-integration.yaml` covers
the GitHub Action. User-facing setup is in `docs/ref/api.md`.

## Intentional differences from Tailscale

Each has a test whose comment gives Tailscale's answer, Headscale's, the
reason and the recording (`hscontrol/testdata/tailscale_api/probe-*`).

- `POST /device/{id}/tags` with `[]` or `null` is 200 and changes nothing;
  Tailscale answers 400. Terraform's destroy sends it.
  `TestAPIv2DeviceTagsEmptyIsNoChange`.
- `PATCH /tailnet/-/settings` is 501 for every change, `devicesApprovalOn`
  too: device approval is set in the configuration (`node.device_approval`)
  and `GET` reports it. A body that changes nothing is 200, so a Terraform
  configuration that mirrors the server applies.
  `TestAPIv2SettingsPatchUnsupported`.
- A forced reauthentication with a pre-approved key publishes the peer update
  immediately. In the SaaS credential capture, the observer picked up the
  peers only after reconnecting.
- `POST /device/{id}/routes` with one exit prefix approves and reports both.
  `TestAPIv2DeviceOneExitPrefix`.
- A key description over 50 characters is refused (422); Tailscale truncates it to 50. Tailscale refuses characters such as `.` `:` `@`; Headscale accepts all.
  `TestAPIv2KeyDescription`.

Known differences not yet removed are listed with a reason in
`apiv2CompatSkipReasons` (`hscontrol/apiv2_compat_test.go`).

## Adding an endpoint

Worked example: the keys resource (`keys.go`) = Tailscale auth keys = Headscale
pre-auth keys.

1. **Read the Tailscale spec.** Find the operation in the [Tailscale API
   reference](https://tailscale.com/api) (OpenAPI 3.1). Note method, path,
   request/response schema, and which variant(s) Headscale supports (auth keys
   only, for keys).

2. **Capture golden samples.** Pull the request + response JSON examples from the
   spec, prune to the variant, and use them as the assertion in the contract
   test. _Acceptance: the captured request and response are recorded in the
   test._

3. **Map to Headscale.** Write the field ↔ field ↔ `state` call mapping. Record
   gaps and the decision for each. _Acceptance: every
   request field is consumed or deliberately ignored; every response field has a
   source._

4. **Implement the Huma operation.** Declare named request/response structs with
   validation/`default`/`example`/`doc` tags; tag the operation `Tailscale
compat`; declare its `Errors`; enforce the tailnet and scope. Map state
   errors with `mapError`. _Acceptance: `go build ./hscontrol/api/v2/` and the
   operation appears in `Spec()`._

5. **Contract test (in-process, `humatest`).** Assert the server accepts the
   golden request and returns the golden response shape, with secrets and
   timestamps neutralised. Pin the wire facts (e.g. `expirySeconds` in seconds,
   the list `{"keys":[...]}` envelope, the error `message`). See
   `hscontrol/apiv2_keys_test.go`. _Acceptance: the test is green._

6. **Roundtrip the real clients.** Add a `t.Run` subtest to `TestAPIv2`
   (`hscontrol/servertest/apiv2_test.go`) for each of the Go client, tscli, and
   OpenTofu, full create→read→list→delete against one shared server on a real
   loopback port (`servertest.WithRealListener`). tscli and tofu come from the
   nix dev shell; a missing binary fails the test. _Acceptance: `nix develop -c
go test ./hscontrol/servertest/ -run TestAPIv2` is green._

7. **Leave the CLI alone.** It speaks `/api/headscale/v0`, not v2. Tailscale
   has no separate key-expire verb (its `DELETE` _is_ the revoke), so v2 maps
   `DELETE` to a soft revoke: the key stays retrievable with `invalid: true`
   until the collector reaps it (`credentials.revoked_retention`; keys still
   backing a node are kept), as v0 and `headscale auth keys delete` do.
