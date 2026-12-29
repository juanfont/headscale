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

There are two main ways to register new nodes, [web authentication](#web-authentication) and [registration with an auth
key](#auth-key). Both methods can be used to register personal and tagged nodes.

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

### Auth key

Registration with an auth key (or pre authenticated key) is a non-interactive way to register a new node. The Headscale
administrator creates an auth key upfront and this auth key can then be used to register a node non-interactively. Its
best suited for automation.

=== "Personal devices"

    A personal node is always assigned to a Headscale user. Use the `headscale users` command to create a new user[^1]:

    ```console
    headscale users create <USER>
    ```

    Create a new auth key for your user, either by user name or user id (see `headscale users list`):

    ```console
    headscale auth keys create <USER>
    ```

    The above prints an auth key with the default settings (can be used once and is valid for one hour). Use this auth
    key to register a node non-interactively:

    ```console
    tailscale up --login-server <YOUR_HEADSCALE_URL> --auth-key <YOUR_AUTH_KEY>
    ```

    Congrations, the registration of your personal node is complete and it should be listed as "online" in the output of
    `headscale nodes list`. The `OWNER` column displays `<USER>` as the owner of the node.

=== "Tagged devices"

    Create a new auth key owned by at least one tag, as a comma separated list:

    ```console
    headscale auth keys create tag:<TAG>
    ```

    The above prints an auth key with the default settings (can be used once and is valid for one hour). Use this auth
    key to register a node non-interactively. You don't need to provide the `--advertise-tags` parameter as the tags are
    automatically read from the auth key. Advertising a subset of the key's tags is accepted; any other tag is rejected:

    ```console
    tailscale up --login-server <YOUR_HEADSCALE_URL> --auth-key <YOUR_AUTH_KEY>
    ```

    The registration of a tagged node is complete and it should be listed as "online" in the output of
    `headscale nodes list`. The `OWNER` column displays the tags that own the node.

## Log in again on the same device

A device can hold several nodes, one for each `tailscale` profile that logged in on it. A new login on the device takes
over an existing node instead of adding one if the user of the login:

- was the last to log that node in, or
- owns every tag of that node in [`tagOwners`](https://tailscale.com/docs/reference/syntax/policy-file#tag-owners). A tag
  that owns a tag does not count.

If several nodes qualify, the login takes the oldest one. If none does, it adds a new node and leaves the others alone.
The node keeps its ID, its addresses and whether it is ephemeral: a node that joined with an ephemeral auth key is still
deleted when it goes offline, whoever takes it over. It then belongs to the user, or to the tags of the auth key or
`--advertise-tags`. Tags an administrator set before the login are gone, also when the login uses the auth key the node
joined with.

The login also sets when the node key expires, whatever time the node had before. While key expiry is turned off for the
node it gets no time. A login that gives the node tags, from the auth key or `--advertise-tags`, turns key expiry off. A
login that gives a tagged node back to a user leaves key expiry as it is: turn it on if the node should expire.

!!! note "The owner of a tag can turn key expiry off for their own devices"

    A user who owns a tag in `tagOwners` can log a device in with that tag and then again without it. Key expiry is then
    off and stays off, also after later logins, so [`node.expiry`](configuration-options.md#node.expiry) no longer applies
    to that device. Tailscale does the same. To turn key expiry on again, set an expiry as an administrator:

    ```console
    headscale nodes set <NODE> --expiry 90d
    ```

    Later logins then follow `node.expiry` again, until the user repeats the two logins.

The user of a login with an auth key is the user the key belongs to, or the user who made a tagged key:

- A tagged key made with `headscale auth keys create tag:<TAG>` has no user. It takes over only a node that another such
  key made.
- A key made by an [OAuth client](api.md) always adds a new node.
- After its user is deleted, a tagged key always adds a new node. A key whose user was deleted before Headscale recorded
  this cannot be told from one that has no user, and counts as such: revoke it if it should not take over nodes.

A client that restarts and kept its state is not a new login. It stays the node it was, even if it sends an auth key that
is used, expired or revoked.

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
`tailscale up` prints a link to `<server_url>/admin`. Headscale shows approval instructions there when `node.device_approval`
is enabled. When the setting is disabled, `/admin` returns `404`, even for a manually unapproved device.

What happens to a new device depends on how it registers:

| Registration method                                | New device                                        |
| -------------------------------------------------- | ------------------------------------------------- |
| [Web authentication](#web-authentication)          | Approved: `headscale auth register` is the review |
| [OpenID Connect](oidc.md)                          | Waits                                             |
| [Auth key](#auth-key)                              | Waits                                             |
| [Auth key](#auth-key) created with `--preapproved` | Approved                                          |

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
