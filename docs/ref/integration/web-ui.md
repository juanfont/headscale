# Web interfaces for headscale

## Built-in admin panel

Headscale serves an admin panel at `/admin` when `web_ui.enabled` is set. It
covers machines (approve, rename, tags, routes and exit nodes, key expiry,
removal), users, the access control policy, and auth and API keys.

The panel signs people in through the [OIDC provider](../oidc.md) headscale
already uses, and lets in only the people you list:

```yaml title="config.yaml"
oidc:
  issuer: https://idp.example.com
  client_id: headscale
  client_secret: file:/run/secrets/oidc_client_secret

web_ui:
  enabled: true
  admin_emails: ["alice@example.com"]
  admin_groups: ["headscale-admins"] # from the provider's groups claim
```

Add `<server_url>/admin/oidc/callback` to the redirect URIs of the client at
your provider. A person must also pass `oidc.allowed_domains`,
`oidc.allowed_emails` and `oidc.allowed_groups`, and an email counts only when
it passes `oidc.require_verified_email`.

How the panel is protected:

- Login uses the authorization code flow with PKCE (S256), a nonce, and a state
  bound to the browser by a cookie; the callback is single use.
- The session is a random token in an `HttpOnly`, `SameSite=Lax` cookie
  (`__Host-` and `Secure` over HTTPS), kept in memory: a restart signs everyone
  out. It ends after 1 hour idle or 12 hours.
- Every request needs the session's CSRF token in a header; every write must
  carry `server_url`'s origin; cross-site fetches are refused.
- Pages carry a strict Content Security Policy (no inline script, no third
  parties) and are never cached.
- The panel reaches only the nodes, users, auth keys, API keys, tags and policy
  parts of the [Headscale API](../api.md); each change is logged with the email
  of the admin who made it.
- `server_url` must be HTTPS, except for `localhost` and loopback addresses.

### Before you enable it

- An `oidc` section also changes how devices join: `tailscale up` without an auth
  key now sends people to your provider, and a login there creates a separate
  OIDC user. Machines that are already registered and auth keys are not affected.
- Everyone who gets in is a full admin; there are no roles.
- If the provider can be down while headscale starts, set
  `oidc.require_provider_at_startup: false`, so that the tailnet does not depend
  on it. The panel then answers 503 until headscale is restarted.

### Troubleshooting

| What you see | Why, and what to do |
| --- | --- |
| `admin panel unavailable` (503) | The provider did not answer when headscale started. Check it, then restart headscale. |
| "Your account is not allowed to use the admin panel" | The person is in neither `web_ui.admin_emails` nor `web_ui.admin_groups`, or fails an `oidc.allowed_*` check. If they are listed by email, the provider may be sending `email_verified: false`; list a group instead. |
| The provider reports a redirect URI error | `<server_url>/admin/oidc/callback` is missing from the client's redirect URIs. |
| Everyone has to sign in again | Sessions live in memory, so a restart of headscale ends them. |
| The policy is read-only | `policy.mode` is `file`. Edit the file and reload it, or use `policy.mode: database`. |

Sign-ins, refused sign-ins and changes are logged with the prefix `web ui:`.

## Community projects

!!! warning "Community contributions"

    This page contains community contributions. The projects listed here are not
    maintained by the headscale authors and are written by community members.

Users may also pick one of these.

- [headscale-ui](https://github.com/gurucomputing/headscale-ui)
    - ![GitHub stars](https://img.shields.io/github/stars/gurucomputing/headscale-ui?style=flat)
      ![GitHub last commit](https://img.shields.io/github/last-commit/gurucomputing/headscale-ui)
    - A web frontend for the headscale Tailscale-compatible coordination server
- [HeadscaleUi](https://github.com/simcu/headscale-ui)
    - ![GitHub stars](https://img.shields.io/github/stars/simcu/headscale-ui?style=flat)
      ![GitHub last commit](https://img.shields.io/github/last-commit/simcu/headscale-ui)
    - A static headscale admin ui, no backend environment required
- [Headplane](https://github.com/tale/headplane)
    - ![GitHub stars](https://img.shields.io/github/stars/tale/headplane?style=flat)
      ![GitHub last commit](https://img.shields.io/github/last-commit/tale/headplane)
    - An advanced Tailscale inspired frontend for headscale
- [headscale-admin](https://github.com/GoodiesHQ/headscale-admin)
    - ![GitHub stars](https://img.shields.io/github/stars/GoodiesHQ/headscale-admin?style=flat)
      ![GitHub last commit](https://img.shields.io/github/last-commit/GoodiesHQ/headscale-admin)
    - Headscale-Admin is meant to be a simple, modern web interface for headscale
- [ouroboros](https://github.com/yellowsink/ouroboros)
    - ![GitHub stars](https://img.shields.io/github/stars/yellowsink/ouroboros?style=flat)
      ![GitHub last commit](https://img.shields.io/github/last-commit/yellowsink/ouroboros)
    - Ouroboros is designed for users to manage their own devices, rather than for
      admins
- [unraid-headscale-admin](https://github.com/ich777/unraid-headscale-admin)
    - ![GitHub stars](https://img.shields.io/github/stars/ich777/unraid-headscale-admin?style=flat)
      ![GitHub last commit](https://img.shields.io/github/last-commit/ich777/unraid-headscale-admin)
    - A simple headscale admin UI for Unraid, it offers Local (`docker exec`) and
      API Mode
- [headscale-console](https://github.com/rickli-cloud/headscale-console)
    - ![GitHub stars](https://img.shields.io/github/stars/rickli-cloud/headscale-console?style=flat)
      ![GitHub last commit](https://img.shields.io/github/last-commit/rickli-cloud/headscale-console)
    - WebAssembly-based client supporting SSH, VNC and RDP with optional
      self-service capabilities
- [headscale-piying](https://github.com/wszgrcy/headscale-piying)
    - ![GitHub stars](https://img.shields.io/github/stars/wszgrcy/headscale-piying?style=flat)
      ![GitHub last commit](https://img.shields.io/github/last-commit/wszgrcy/headscale-piying)
    - headscale web ui, support visual ACL configuration
- [HeadControl](https://github.com/ahmadzip/HeadControl)
    - ![GitHub stars](https://img.shields.io/github/stars/ahmadzip/HeadControl?style=flat)
      ![GitHub last commit](https://img.shields.io/github/last-commit/ahmadzip/HeadControl)
    - Minimal Headscale admin dashboard, built with Go and HTMX
- [Headscale Manager](https://github.com/hkdone/headscalemanager)
    - ![GitHub stars](https://img.shields.io/github/stars/hkdone/headscalemanager?style=flat)
      ![GitHub last commit](https://img.shields.io/github/last-commit/hkdone/headscalemanager)
    - Headscale UI for Android
- [Headscale UI](https://github.com/MunMunMiao/headscale-ui)
    - ![GitHub stars](https://img.shields.io/github/stars/MunMunMiao/headscale-ui?style=flat)
      ![GitHub last commit](https://img.shields.io/github/last-commit/MunMunMiao/headscale-ui)
    - Headscale UI online and Self-hosting
- [Headscale Panel](https://github.com/headscale-panel/panel)
    - ![GitHub stars](https://img.shields.io/github/stars/headscale-panel/panel?style=flat)
      ![GitHub last commit](https://img.shields.io/github/last-commit/headscale-panel/panel)
    - A modern Headscale management panel with a clean, network-operations-focused
      UI

You can ask for support on our [Discord server](https://discord.gg/c84AZQhmpx) in the "web-interfaces" channel.
