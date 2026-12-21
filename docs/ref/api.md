# API

Headscale provides a [HTTP REST API](#rest-api) which may be used to integrate a [web
interface](integration/web-ui.md), [remote control Headscale](#remote-control) or provide a base for custom
integration and tooling.

The API requires a valid API key before use. To create an API key, log into your Headscale server and generate
one:

```shell
headscale api keys create
```

Copy the output of the command and save it for later. Please note that you can not retrieve an API key again. If the API
key is lost, delete the old one, and create a new one.

To list the API keys currently associated with the server:

```shell
headscale api keys list
```

and to delete an API key, which stops it working at once:

```shell
headscale api keys delete <PREFIX>
```

## REST API

- API endpoint: `/api/headscale/v0`, e.g. `https://headscale.example.com/api/headscale/v0`
- Documentation: `/api/headscale/v0/docs`, e.g. `https://headscale.example.com/api/headscale/v0/docs`, and the
  [OpenAPI document](api/headscale-v0.yaml) of this release
- Errors: every error is a problem (RFC 9457) with a stable `code`, listed under [problem codes](api/problems.md)
- Headscale Version: `/version`, e.g. `https://headscale.example.com/version`
- Authenticate using HTTP Bearer authentication by sending the [API key](#api) with the HTTP `Authorization: Bearer <API_KEY>` header.
- Go: use the package [`github.com/juanfont/headscale/client`](https://pkg.go.dev/github.com/juanfont/headscale/client),
  as the CLI does. It sets up the generated client (`gen/client/headscale/v0`, which holds the types) with the version
  check, a timeout for each request, the unix socket of a local server and the refusal of redirects; lists are walked
  page by page, answers are decoded strictly and every refusal carries its typed problem.

API v0 may change in any minor release; every change is in the changelog under "API v0", and a patch release does not
break it. The legacy API at `/api/v1` is deprecated and removed in Headscale 0.33: the
[changelog of 0.30](https://github.com/juanfont/headscale/blob/main/CHANGELOG.md#apiv1-is-deprecated-and-removed-in-033) takes each call to its v0 form.

Start by [creating an API key](#api) and test it with the examples below. Read the API documentation provided by your
Headscale server at `/api/headscale/v0/docs` for details.

=== "List users"

    ```console
    curl -H "Authorization: Bearer <API_KEY>" \
        https://headscale.example.com/api/headscale/v0/users
    ```

    This is the first page. When the answer has `nextPageToken`, send it back as `?pageToken=` for the next one.
    A user there for the whole walk comes on exactly one page, in ID order; one created or deleted meanwhile may come
    or not.

=== "Get details for user 'bob'"

    ```console
    curl -H "Authorization: Bearer <API_KEY>" \
        "https://headscale.example.com/api/headscale/v0/users?name=bob"
    ```

=== "Register a node"

    ```console
    curl -H "Authorization: Bearer <API_KEY>" \
        --json '{"userId": "<USER_ID>"}' \
        "https://headscale.example.com/api/headscale/v0/auth-requests/<AUTH_ID>/register"
    ```

## Join nodes with an OAuth client

Headscale also serves a subset of the Tailscale-compatible API at `/api/v2`, which
accepts **OAuth 2.0 client-credentials** in addition to API keys. The Tailscale
client can use an OAuth client secret in place of an auth key: it exchanges the
secret for an access token, mints a single-use tagged auth key and registers with
it. This works anywhere the client takes an auth key: `tailscale up`, the
container image, `tsnet` and the
[`tailscale/github-action`](https://github.com/tailscale/github-action). One
long-lived secret joins any number of nodes. A client keeps its newest 1000
access tokens and minting more ends the oldest, so give a long-lived integration
its own client.

Create an OAuth client with the `auth_keys` scope and the tags its nodes get.
Each tag must exist in the policy's `tagOwners`, or the create fails. The secret
is shown once:

```shell
headscale api oauth-clients create auth_keys --tags tag:ci
```

Scopes apply to the whole tailnet, as in Tailscale: an `auth_keys` token can read
and revoke auth keys of any tag, an `oauth_keys` token every OAuth client, and a
`devices:core:read` token reads every device, routes included with `fields=all`.
Keep the secret as safe as any credential that can revoke keys. Without
`all=true`, a token lists only the auth keys made through a token, whatever their
tags; with it, every valid auth key. An admin API key lists OAuth clients only
with `all=true`. No listing holds a
spent, expired or revoked key. Tags limit only the tags a token puts on keys, clients and devices, and
which tagged devices it may retag. Deleting an OAuth client revokes its secret
and its access tokens; auth keys, clients and nodes created with it stay until
you remove them.

Build the auth key from the secret:

1. Swap the prefix: `hskey-client-…` becomes `tskey-client-…`. The client only
   runs the exchange for `tskey-client-`; Headscale accepts both.
1. Append `?baseURL=<your Headscale URL>`.
1. Set `--advertise-tags`. Each tag must be one of the OAuth client's tags, or
   owned by one of them.

```text
tskey-client-<id>-<secret>?baseURL=https://headscale.example.com
```

!!! warning

    Without `baseURL` the client sends the secret to `https://api.tailscale.com`.

### Attributes

These are all the attributes the client understands; any other is an error.
Order does not matter and an empty value means the default.

| Attribute       | Default                     | Effect                                                                                                   |
| --------------- | --------------------------- | -------------------------------------------------------------------------------------------------------- |
| `baseURL`       | `https://api.tailscale.com` | Where the exchange and key creation go. Your Headscale URL, no trailing slash.                           |
| `ephemeral`     | `true`                      | Node is removed after it goes offline (`node.ephemeral.inactivity_timeout`). `false` to keep it.         |
| `preauthorized` | `false`                     | `true` makes the key pre-approved: the node needs no [device approval](registration.md#device-approval). |

Booleans take any Go `strconv.ParseBool` value (`true`, `false`, `1`, `0`, …).

### Examples

`tailscale up`, either as the auth key or via `--client-secret` (which also takes
`file:/path/to/secret`):

```shell
tailscale up --login-server https://headscale.example.com --advertise-tags tag:ci \
  --auth-key 'tskey-client-<id>-<secret>?baseURL=https://headscale.example.com&ephemeral=false'
```

Container image:

```shell
docker run -d --name tailscale \
  -e TS_AUTHKEY='tskey-client-<id>-<secret>?baseURL=https://headscale.example.com' \
  -e TS_EXTRA_ARGS='--login-server=https://headscale.example.com --advertise-tags=tag:ci' \
  tailscale/tailscale
```

`tsnet` (`TS_CLIENT_SECRET` works too); import `tailscale.com/feature/oauthkey`:

```go
srv := &tsnet.Server{
    ControlURL:    "https://headscale.example.com",
    AuthKey:       "tskey-client-<id>-<secret>?baseURL=https://headscale.example.com",
    AdvertiseTags: []string{"tag:ci"},
}
```

GitHub Action, with the whole string stored as a repository secret:

{% raw %}

```yaml
- uses: tailscale/github-action@v4
  with:
    authkey: ${{ secrets.HEADSCALE_AUTHKEY }}
    args: --login-server=https://headscale.example.com --advertise-tags=tag:ci
```

{% endraw %}

Use `authkey` even though upstream marks it deprecated: `oauth-secret` appends its
own `?…` to the secret, which corrupts `baseURL`.

## Join nodes with workload identity federation

A workload that has an OIDC ID token from its platform (a GitHub Actions job, a
cloud VM, a Kubernetes pod) can join without a stored secret. A **federated
identity** names the issuer it trusts, and the claims a token must have. The
Tailscale client exchanges the ID token for an access token of the identity
(`POST /api/v2/oauth/token-exchange`), mints a single-use tagged auth key with
it, and registers, as it does with an
[OAuth client](#join-nodes-with-an-oauth-client).

Create a federated identity through the API, with an API key or an access token
with the `federated_keys` scope. The `headscale` CLI has no command for federated
identities.

```shell
curl -X POST https://headscale.example.com/api/v2/tailnet/-/keys \
  -H "Authorization: Bearer $HEADSCALE_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
    "keyType": "federated",
    "issuer": "https://token.actions.githubusercontent.com",
    "subject": "repo:example-org/example-repo:*",
    "customClaimRules": {"repository_id": "123456789"},
    "scopes": ["auth_keys"],
    "tags": ["tag:ci"]
  }'
```

The answer holds the identity's client ID (`id`, starting `fed-`) and the
audience its ID tokens must be for (`audience`). Neither is secret.

| Field              | Meaning                                                                                                                                       |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `issuer`           | The `iss` of the ID tokens: an `https` URL. Headscale fetches its signing keys through OIDC discovery.                                        |
| `subject`          | A [pattern](#patterns) the `sub` claim must match.                                                                                            |
| `customClaimRules` | Optional [claim rules](#claim-rules): names of other claims and the pattern each must match.                                                  |
| `audience`         | Optional. The `aud` the tokens must carry. Without it, the server's host and the client ID, such as `headscale.example.com/fed-0123456789ab`. |
| `scopes`, `tags`   | What the access token may do, as for an OAuth client.                                                                                         |

The `subject` pattern and every claim rule must match: an ID token that fails
one of them is refused, and so is a token without a `sub`. There is no "or"; for
a second set of workloads, create a second federated identity.

### Patterns

`subject` and the value of each claim rule are patterns:

- `*` matches any run of characters, an empty one too. It can stand anywhere in
  the pattern, and more than once: `repo:example-org/*:ref:refs/tags/v*`.
- Every other character matches itself, in the same case. There is no `?`, no
  character class and no regular expression, and no way to write a `*` that
  matches only itself.
- The pattern must match the whole value: `main` does not match
  `refs/heads/main`, `*/main` does.
- `*` matches `/` and `:` too, so end a name with the separator that follows it:
  `repo:example-org/app*` also matches the repository `example-org/app-fork`,
  `repo:example-org/app:*` does not.

### Claim rules

`customClaimRules` is an object. Each name in it names a claim of the ID token,
and its value is the pattern that claim must match.

- A name is a claim at the top of the token. `.` goes into a claim that is an
  object: `run.number` is the claim `number` inside the claim `run`.
- Put a name that itself holds a `.` in double quotes: `"kubernetes.io".namespace`
  is the claim `namespace` inside the claim `kubernetes.io`. In JSON, the quotes
  are written `\"`.
- A string claim is matched as it is. A number is matched as its digits in the
  token, and a boolean as `true` or `false`: the patterns are strings either way.
- A claim that is an array, an object or `null`, and a claim the token does not
  have, match no pattern, not even `*`.

For a token with these claims:

```json
{
  "environment": "production",
  "attempt": 2,
  "protected": true,
  "groups": ["dev", "ops"],
  "kubernetes.io": {
    "namespace": "ci",
    "serviceaccount": {"name": "deployer"}
  }
}
```

| Rule                                                 | Matches | Why                                                    |
| ---------------------------------------------------- | ------- | ------------------------------------------------------ |
| `"environment": "production"`                        | yes     |                                                        |
| `"environment": "prod*"`                             | yes     |                                                        |
| `"environment": "prod"`                              | no      | A pattern matches the whole value.                     |
| `"environment": "Production"`                        | no      | Case matters.                                          |
| `"attempt": "2"`                                     | yes     | A number is matched as its digits.                     |
| `"attempt": "2.0"`                                   | no      | The token says `2`.                                    |
| `"protected": "true"`                                | yes     | A boolean is matched as `true` or `false`.             |
| `"groups": "*"`                                      | no      | An array matches nothing.                              |
| `"team": "*"`                                        | no      | The token has no such claim.                           |
| `"\"kubernetes.io\".namespace": "ci"`                | yes     |                                                        |
| `"\"kubernetes.io\".serviceaccount.name": "deploy*"` | yes     |                                                        |
| `"kubernetes.io.namespace": "ci"`                    | no      | Unquoted, this is `namespace` in `io` in `kubernetes`. |

Match on claims an outsider cannot choose, and look at a real token of the
workload before writing the rules. This prints the claims of one:

```shell
echo "$ID_TOKEN" | jq -R 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | @base64d | fromjson'
```

### GitHub Actions

The issuer is `https://token.actions.githubusercontent.com`. The claims of a job
on the `main` branch that names no environment, in part (the IDs are strings,
and so is `ref_protected`):

```json
{
  "sub": "repo:example-org/example-repo:ref:refs/heads/main",
  "repository": "example-org/example-repo",
  "repository_id": "123456789",
  "repository_owner": "example-org",
  "repository_owner_id": "1234",
  "ref": "refs/heads/main",
  "ref_type": "branch",
  "ref_protected": "true",
  "event_name": "push",
  "job_workflow_ref": "example-org/example-repo/.github/workflows/deploy.yml@refs/heads/main",
  "runner_environment": "github-hosted"
}
```

| To allow                                  | `subject`                         | `customClaimRules`                                                                           |
| ----------------------------------------- | --------------------------------- | -------------------------------------------------------------------------------------------- |
| Any job of one repository                 | `repo:example-org/example-repo:*` | `{"repository_id": "123456789"}`                                                             |
| Only jobs on `main`                       | `repo:example-org/example-repo:*` | `{"repository_id": "123456789", "ref": "refs/heads/main"}`                                   |
| Only jobs on a tag `v…`                   | `repo:example-org/example-repo:*` | `{"repository_id": "123456789", "ref": "refs/tags/v*"}`                                      |
| Only jobs in the environment `production` | `repo:example-org/example-repo:*` | `{"repository_id": "123456789", "environment": "production"}`                                |
| Any repository of one organization        | `repo:example-org/*`              | `{"repository_owner_id": "1234"}`                                                            |
| Only jobs that call one reusable workflow | `repo:example-org/*`              | `{"job_workflow_ref": "example-org/workflows/.github/workflows/deploy.yml@refs/heads/main"}` |

A repository name can be taken over after a rename or deletion, which
`repository_id` and `repository_owner_id` cannot: they stay the same through
renames, so keep a rule on one of them. `job_workflow_ref` names a workflow file
and a ref: it is as trustworthy as that ref is protected.

A job that names an environment has that in `sub` in place of the ref, and an
`environment` claim; the ref is still in `ref`:

```json
{
  "sub": "repo:example-org/example-repo:environment:production",
  "environment": "production",
  "ref": "refs/heads/main"
}
```

So a `subject` that ends in `:ref:refs/heads/main` refuses the jobs on `main`
that name an environment. The subjects in the table end in `:*` and tell
branches, tags and environments apart by rules, which hold for either form.

The format of `sub` depends on the repository:

| Repository                                                           | `sub` of a job on `main`                                           | `subject`                                        |
| -------------------------------------------------------------------- | ------------------------------------------------------------------ | ------------------------------------------------ |
| Created before July 15, 2026                                         | `repo:example-org/example-repo:ref:refs/heads/main`                | `repo:example-org/example-repo:*`                |
| Created, renamed or transferred after July 15, 2026, or one opted in | `repo:example-org@1234/example-repo@123456789:ref:refs/heads/main` | `repo:example-org@1234/example-repo@123456789:*` |

A job triggered by a pull request has `pull_request` in place of the ref: its
`sub` ends in `:pull_request`. One that also names an environment ends in
`:environment:<name>` like any other, since the environment comes first. A
repository can also set a format of its own.

### AWS

A workload on AWS gets its token from
[outbound identity federation](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_outbound_token_claims.html)
(`sts:GetWebIdentityToken`). The issuer is the account's own, shown in the IAM
console, of the form `https://<id>.tokens.sts.global.api.aws`. `sub` is the ARN
of the IAM role, and what AWS knows of the workload is inside one claim named
`https://sts.amazonaws.com/`. The claims of an EC2 instance, in part:

```json
{
  "sub": "arn:aws:iam::123456789012:role/ci-runner",
  "https://sts.amazonaws.com/": {
    "aws_account": "123456789012",
    "source_region": "eu-north-1",
    "ec2_source_instance_arn": "arn:aws:ec2:eu-north-1:123456789012:instance/i-0abc123def456",
    "ec2_instance_source_vpc": "vpc-0abc123def456"
  }
}
```

That claim's name holds dots, so it is quoted in a rule. An identity for the
instances with the role `ci-runner` in one VPC:

```json
{
  "keyType": "federated",
  "issuer": "https://<id>.tokens.sts.global.api.aws",
  "subject": "arn:aws:iam::123456789012:role/ci-runner",
  "customClaimRules": {
    "\"https://sts.amazonaws.com/\".aws_account": "123456789012",
    "\"https://sts.amazonaws.com/\".ec2_instance_source_vpc": "vpc-0abc123def456"
  },
  "scopes": ["auth_keys"],
  "tags": ["tag:ci"]
}
```

A rule on `ec2_source_instance_arn` with the pattern
`arn:aws:ec2:eu-north-1:123456789012:instance/*` allows the instances of one
region; a token from Lambda has no such claim, and is refused by it.

### Audience and issuer

Keep the default audience unless the workload's platform cannot ask for one.
It is the identity's own, so a token for it was made for this exchange. An
audience that another service also accepts lets whoever runs that service
exchange the tokens workloads send it.

Headscale fetches from the issuer's URL, and from the URLs its discovery
document names, when a token is exchanged. Whoever may create federated
identities chooses those URLs, so grant `federated_keys` as you would access to
the server's network.

Each ID token is exchanged once: a token that was exchanged before is refused
until it expires. A token is told apart by its `jti` claim, or by all of its
claims when it has none, so a platform that hands a workload the same token
again while it is valid, as a cloud's metadata server may, gets one exchange
out of it. Deleting a federated identity ends its access tokens; auth keys and
nodes created with them stay.

GitHub Action, with `permissions: id-token: write` on the job:

{% raw %}

```yaml
- uses: tailscale/github-action@v4
  with:
    oauth-client-id: fed-0123456789ab
    audience: headscale.example.com/fed-0123456789ab
    tags: tag:ci
    args: --login-server=https://headscale.example.com
```

{% endraw %}

`tailscale up`, with an ID token from elsewhere (`--id-token` also takes
`file:/path/to/token`), or with `--audience` in place of `--id-token` to fetch
one on GitHub Actions, AWS, GCP or Azure:

```shell
tailscale up --login-server https://headscale.example.com --advertise-tags tag:ci \
  --client-id fed-0123456789ab --id-token "$ID_TOKEN"
```

## Remote control

The `headscale` binary can control a Headscale instance from a remote machine over the HTTP API.

### Prerequisite

- A workstation to run `headscale` (any supported platform, e.g. Linux).
- The Headscale server reachable over HTTP(S).
- An [API key](#api) to authenticate with the Headscale server.

### Setup remote control

1. Download the [`headscale` binary from GitHub's release page](https://github.com/juanfont/headscale/releases). Make
   sure to use the same version as on the server.

1. Put the binary somewhere in your `PATH`, e.g. `/usr/local/bin/headscale`

1. Make `headscale` executable: `chmod +x /usr/local/bin/headscale`

1. [Create an API key](#api) on the Headscale server.

1. Provide the connection parameters for the remote Headscale server either via a minimal YAML configuration file or
   via environment variables:

    === "Minimal YAML configuration file"

        ```yaml title="config.yaml"
        cli:
            address: <HEADSCALE_URL>
            api_key: <API_KEY>
        ```

    === "Environment variables"

        ```shell
        export HEADSCALE_CLI_ADDRESS="<HEADSCALE_URL>"
        export HEADSCALE_CLI_API_KEY="<API_KEY>"
        ```

    This instructs the `headscale` binary to connect to a remote instance at `<HEADSCALE_URL>` (e.g.
    `https://headscale.example.com`), instead of connecting to the local instance. A bare host without a scheme is
    assumed to be `https`.

1. Test the connection by listing all nodes:

    ```shell
    headscale nodes list
    ```

    You should now be able to see a list of your nodes from your workstation, and you can
    now control the Headscale server from your workstation.

### Behind a proxy

The remote CLI uses the same HTTP API as everything else, so it works through the reverse proxy already in front of
Headscale with no extra setup.

### Troubleshooting

- Make sure you have the _same_ Headscale version on your server and workstation: the CLI refuses a server of
  another major or minor version.
- Verify that your TLS certificate is valid and trusted.
- If you don't have access to a trusted certificate (e.g. from Let's Encrypt), either:
    - Add your self-signed certificate to the trust store of your OS _or_
    - Disable certificate verification by either setting `cli.insecure: true` in the configuration file or by setting
      `HEADSCALE_CLI_INSECURE=1` via an environment variable. We do **not** recommend to disable certificate validation.
