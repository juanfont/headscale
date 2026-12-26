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
1. Set `--advertise-tags`: all tags of the OAuth client, or only tags that each
   are owned by one of them in `tagOwners`. A part of the client's tags is
   refused, and so is one of them beside a tag it owns.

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
