# Registration methods

Headscale supports multiple ways to register a node. The preferred registration method depends on the identity of a node
and your use case.

## Identity model

Tailscale's identity model distinguishes between personal and tagged nodes:

- A personal node (or user-owned node) is owned by a human and typically refers to end-user devices such as laptops,
  workstations or mobile phones. End-user devices are managed by a single user.
- A tagged node (or service-based node or non-human node) provides services to the network. Common examples include web-
  and database servers. Those nodes are typically managed by a team of users. Some additional restrictions apply for
  tagged nodes, e.g. a tagged node is not allowed to [Tailscale SSH](https://tailscale.com/docs/features/tailscale-ssh)
  into a personal node.

Headscale implements Tailscale's identity model and distinguishes between personal and tagged nodes where a personal
node is owned by a Headscale user and a tagged node is owned by a tag. Tagged devices are grouped under the special user
`tagged-devices`.

## Registration methods

There are two main ways to register new nodes, [web authentication](#web-authentication) and [registration with a pre
authenticated key](#pre-authenticated-key). Both methods can be used to register personal and tagged nodes.

### Web authentication

Web authentication is the default method to register a new node. It's interactive, where the client initiates the
registration and the Headscale administrator needs to approve the new node before it is allowed to join the network. A
node can be approved with:

- Headscale CLI (described in this documentation)
- [Headscale API](api.md)
- Or delegated to an identity provider via [OpenID Connect](oidc.md)

Web authentication relies on the presence of a Headscale user. Use the `headscale users` command to create a new
user[^1]:

```console
headscale users create <USER>
```

=== "Personal devices"

    Run `tailscale up` to login your personal device:

    ```console
    tailscale up --login-server <YOUR_HEADSCALE_URL>
    ```

    Usually, a browser window with further instructions is opened. This page explains how to complete the registration
    on your Headscale server and it also prints the Auth ID required to approve the node:

    ```console
    headscale auth register <AUTH_ID> <USER>
    ```

    Congrations, the registration of your personal node is complete and it should be listed as "online" in the output of
    `headscale nodes list`. The `OWNER` column displays `<USER>` as the owner of the node.

=== "Tagged devices"

    Your Headscale user needs to be authorized to register tagged devices. This authorization is specified in the
    [`tagOwners`](https://tailscale.com/docs/reference/syntax/policy-file#tag-owners) section of the
    [policy](policy.md). A simple example looks like this:

    ```json title="The user alice can register nodes tagged with tag:server"
    {
      "tagOwners": {
        "tag:server": ["alice@"]
      },
      // more rules
    }
    ```

    Run `tailscale up` and provide at least one tag to login a tagged device:

    ```console
    tailscale up --login-server <YOUR_HEADSCALE_URL> --advertise-tags tag:<TAG>
    ```

    Usually, a browser window with further instructions is opened. This page explains how to complete the registration
    on your Headscale server and it also prints the Auth ID required to approve the node:

    ```console
    headscale auth register <AUTH_ID> <USER>
    ```

    Headscale checks that `<USER>` is allowed to register a node with the specified tag(s) and then transfers ownership
    of the new node to the special user `tagged-devices`. The registration of a tagged node is complete and it should be
    listed as "online" in the output of `headscale nodes list`. The `OWNER` column displays the tags that own the
    node.

### Pending authentication limits

Headscale keeps admitted authentication requests until they complete or expire.
When registration capacity is reached, new requests receive HTTP 503 with
`Retry-After` instead of invalidating someone else's pending approval. Existing
approvals and pre-authenticated key registration remain available. SSH checks
have 64 reserved entries beyond the registration allocation, including in the
OIDC state cache.

The default registration allocation is 1024 entries. The advanced
`tuning.register_cache_max_entries` setting changes that allocation. Pending
registration retains only hostname, OS and requested tags from Hostinfo; other
metadata arrives with the node's first MapRequest. The full cached registration
must fit within 64 KiB when serialized; larger payloads are rejected without
truncating authentication metadata. Noise
registrations return HTTP 200 with `RegisterResponse.Error` so the Tailscale
client displays the permanent size error. The admin API reports this size error
as HTTP 413.
At the default allocation, retained registration payloads use at most 64 MiB
plus record overhead. This is a cache-storage bound, not a bound on total server
memory or concurrent request processing.

OIDC login URLs must reference an existing pending authentication of the matching
type. OIDC callback state is single-use, including when the identity provider
exchange fails; restart the browser login flow after such an error. Capacity
limits protect admitted requests but cannot guarantee admission during sustained
overload.

### Pre authenticated key

Registration with a pre authenticated key (or auth key) is a non-interactive way to register a new node. The Headscale
administrator creates a preauthkey upfront and this preauthkey can then be used to register a node non-interactively.
Its best suited for automation.

=== "Personal devices"

    A personal node is always assigned to a Headscale user. Use the `headscale users` command to create a new user[^1]:

    ```console
    headscale users create <USER>
    ```

    Create a new pre authenticated key for your user, by name or by the `<USER_ID>` that `headscale users list` shows:

    ```console
    headscale auth keys create <USER>
    ```

    The above prints a pre authenticated key with the default settings (can be used once and is valid for one hour). Use
    this auth key to register a node non-interactively:

    ```console
    tailscale up --login-server <YOUR_HEADSCALE_URL> --auth-key <YOUR_AUTH_KEY>
    ```

    Congrations, the registration of your personal node is complete and it should be listed as "online" in the output of
    `headscale nodes list`. The `OWNER` column displays `<USER>` as the owner of the node.

=== "Tagged devices"

    Create a new pre authenticated key owned by at least one tag, as a comma separated list:

    ```console
    headscale auth keys create tag:<TAG>
    ```

    The above prints a pre authenticated key with the default settings (can be used once and is valid for one hour). Use
    this auth key to register a node non-interactively. You don't need to provide the `--advertise-tags` parameter as
    the tags are automatically read from the pre authenticated key. Advertising a subset of the key's tags is accepted;
    any other tag is rejected:

    ```console
    tailscale up --login-server <YOUR_HEADSCALE_URL> --auth-key <YOUR_AUTH_KEY>
    ```

    The registration of a tagged node is complete and it should be listed as "online" in the output of
    `headscale nodes list`. The `OWNER` column displays the tags that own the node.

## Device approval

With device approval a new device registers but waits until an administrator approves it. It is off by default. Turn it
on in the configuration and restart Headscale:

```yaml title="config.yaml"
node:
  device_approval: true
```

A device that waits is registered and connected to Headscale, but it is not part of the tailnet: it has no peers, no
peer sees it, its MagicDNS name does not resolve, it gets no DNS configuration or certificate, it serves no routes and the embedded DERP server refuses it when
`derp.server.verify_clients` is on. On the device, `tailscale status` reports that
it is not yet approved; it starts to work as soon as it is approved, without a new login.
`tailscale up` prints a link to `<server_url>/admin`; Headscale serves a page there that tells an administrator how to
approve the device.

What happens to a new device depends on how it registers:

| Registration method                                | New device                                        |
| -------------------------------------------------- | ------------------------------------------------- |
| [Web authentication](#web-authentication)          | Approved: `headscale auth register` is the review |
| [OpenID Connect](oidc.md)                          | Waits                                             |
| [Pre authenticated key](#pre-authenticated-key)    | Waits                                             |
| Pre authenticated key created with `--preapproved` | Approved                                          |

List the devices that wait, approve one, or take an approval back:

```console
headscale nodes list --filter approved=false
headscale nodes approve <NODE>
headscale nodes unapprove <NODE>
```

Create a pre-approved key for devices that must join unattended. The flag is accepted whether device approval is on or
off; existing keys are not pre-approved.

```console
headscale auth keys create <OWNER> --preapproved
```

Approval belongs to the device, not to the node. Each user who logs in on a device gets a node of their own; approving
or unapproving one of them changes all of them, and a later login on a device keeps the decision the device has. Two
logins approve a device again: `headscale auth register`, and a new login with a pre-approved key. Revoke the key
before you unapprove a device that holds one. The decision is stored with the nodes of the device; a device whose
nodes are all deleted is a new device when it comes back.

Devices registered before the upgrade, or while device approval was off, are approved. Turning the option on or off
changes no existing device, so a device that was unapproved stays unapproved. Key expiry is separate and still applies.

[^1]: [Ensure that the Headscale username does not end with `@`.](oidc.md#reference-a-user-in-the-policy)
