<!-- Generated from the command specs by `headscale generate cli-reference`; do not edit. -->

# Command line reference

!!! note "Generated page"

    This page is generated from the command specs in `cmd/headscale` by `headscale generate cli-reference`.
    Edit the specs, not this page. `man headscale` shows the same.

## Command tree

### Local commands

These need no server.

```text
headscale
├── serve                      Run the control server
├── version                    Print the version
├── check                      Check files offline: no server, no database, no prompt
│   ├── config [file]          Check a config file
│   ├── policy <file>          Check a policy file and run its tests
│   ├── derp-map <file>        Check a DERP map file
│   ├── extra-records <file>   Check an extra records file
│   └── all [config-file]      Check the config and every file it points at
├── generate                   Print a key, a config file or the pages made from the code
│   ├── private-key            Print a new private key
│   ├── config                 Print a configuration file with every key
│   ├── nixos-options          Print the NixOS options for services.headscale.settings
│   ├── cli-reference          Print the reference page of the command line
│   ├── man                    Print the man page
│   ├── grafana-dashboard      Print the Grafana dashboard for the metrics of this version
│   └── prometheus-rules       Print the Prometheus alert rules for the metrics of this version
└── completion <shell>         Print the completion script of a shell
```

### Server commands

These talk to a running headscale.

```text
headscale
├── nodes                           Manage nodes
│   ├── list                        List the nodes (alias: ls)
│   ├── get <node>                  Show one node
│   ├── set <node>                  Change the name or expiry of a node
│   ├── expire <node>               Log a node out
│   ├── approve <node>              Approve a device
│   ├── unapprove <node>            Take back the approval of a device
│   ├── delete <node>               Delete a node (alias: rm)
│   ├── update-client <node>        Ask a node to update its Tailscale client
│   ├── routes                      Manage the routes of a node
│   │   ├── list [node]             List routes (alias: ls)
│   │   ├── set <node> <routes>     Replace the enabled routes of a node (alias: approve)
│   │   └── clear <node>            Remove all enabled routes of a node
│   └── tags                        Manage the tags of a node
│       ├── list [node]             List tags and their nodes (alias: ls)
│       └── set <node> <tags>       Replace the tags of a node
├── users                           Manage users
│   ├── list                        List the users (alias: ls)
│   ├── get <user>                  Show one user
│   ├── create <name>               Create a local user
│   ├── set <user>                  Change a local user
│   └── delete <user>               Delete a user with its keys (alias: rm)
├── auth                            Authentication of nodes to headscale
│   ├── register <auth-id> <user>   Register a node that waits to join
│   ├── approve <auth-id>           Let an SSH check pass
│   ├── reject <auth-id>            Refuse a registration or an SSH check
│   └── keys                        Manage auth keys
│       ├── list                    List the auth keys (alias: ls)
│       ├── get <key>               Show one auth key
│       ├── create <owner>          Create an auth key
│       └── delete <key>            Revoke an auth key (alias: rm)
├── api                             Authentication towards the headscale API
│   ├── whoami                      Show who the server sees calling
│   ├── keys                        Manage API keys
│   │   ├── list                    List the API keys (alias: ls)
│   │   ├── get <key>               Show one API key
│   │   ├── create                  Create an API key
│   │   └── delete <key>            Revoke an API key (alias: rm)
│   └── oauth-clients               Manage OAuth clients
│       ├── list                    List the OAuth clients (alias: ls)
│       ├── get <client>            Show one OAuth client
│       ├── create <scopes>         Create an OAuth client
│       └── delete <client>         Revoke an OAuth client (alias: rm)
└── policy                          Read, check and replace the policy
    ├── get                         Print the policy
    ├── set <file>                  Replace the policy
    └── reload                      Read the policy again from where it is kept
```

### Debug

```text
headscale
└── debug             A health check and test tools
    ├── health        Check that the server is healthy
    ├── create-node   Make a registration of a made-up node, for tests
    └── mockoidc      Run a mock OIDC server for tests
```

## Global flags

| Flag        | Short | On                                                                                            |
| ----------- | ----- | --------------------------------------------------------------------------------------------- |
| `--output`  | `-o`  | every server command except `debug create-node`; also `version`                               |
| `--config`  | `-c`  | every server command; also `serve`, `version`, `check config`, `check all`, `generate config` |
| `--help`    | `-h`  | every command                                                                                 |
| `--version` |       | `headscale` alone                                                                             |

## Short flags

A short flag has one meaning in the whole CLI. Every other flag is long only.

| Short | Long            | On                                                 |
| ----- | --------------- | -------------------------------------------------- |
| `-c`  | `--config`      | see [Global flags](#global-flags)                  |
| `-d`  | `--description` | `auth keys create`, `api oauth-clients create`     |
| `-e`  | `--expiry`      | `nodes set`, `auth keys create`, `api keys create` |
| `-h`  | `--help`        | see [Global flags](#global-flags)                  |
| `-o`  | `--output`      | see [Global flags](#global-flags)                  |
| `-u`  | `--user`        | `api keys create`                                  |

## Aliases

| Alias     | Means    | On                                                                                                                              |
| --------- | -------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `ls`      | `list`   | `nodes list`, `nodes routes list`, `nodes tags list`, `users list`, `auth keys list`, `api keys list`, `api oauth-clients list` |
| `rm`      | `delete` | `nodes delete`, `users delete`, `auth keys delete`, `api keys delete`, `api oauth-clients delete`                               |
| `approve` | `set`    | `nodes routes set`                                                                                                              |

## Commands

### headscale serve

Run the headscale control server until it gets SIGINT or SIGTERM, and exit 0 then. A second one ends it at once; SIGQUIT exits with a stack dump.

The configuration is the file that `--config` or `HEADSCALE_CONFIG` names, or the first file found in /etc/headscale, `$XDG_CONFIG_HOME/headscale`, headscale under each `$XDG_CONFIG_DIRS` entry, ~/.headscale and the working directory, with the `HEADSCALE_*` variables of the environment. Each directory is searched for config.json, config.toml, config.yaml, config.yml, config.hujson, config.dotenv and config.env, in that order; a .toml, .dotenv or .env file, a format of old releases, is an error, and the search does not go past it. Without a file, the defaults and the environment are the configuration, and the log says so.

The log goes to stderr, or to stdout as JSON with log.format: json. At startup, serve checks GitHub for a newer release in the background and logs one line when there is one; `check_updates`: false turns this off.

serve exits 78 (`EX_CONFIG`) when the configuration file it loaded is wrong, which a restart cannot fix, and 1 for every other failure. The systemd units of headscale do not restart it on 78.

#### Usage { #headscale-serve-usage }

```text
headscale serve [flags]
```

#### Examples { #headscale-serve-examples }

```shell
headscale serve
headscale serve -c config.yaml
```

#### Flags { #headscale-serve-flags }

| Flag       | Short | Value  | Default | Description |
| ---------- | ----- | ------ | ------- | ----------- |
| `--config` | `-c`  | string |         | Config file |

### headscale version

Print the version of headscale, and check GitHub for a newer release.

The hint about a newer release goes to stderr. The check has a short timeout; when it fails, no hint is printed and the command still succeeds. The config key `check_updates` turns the check off. A build that is not a release does not check.

With `-o` json the command prints the version with the keys Version, Commit, BuildTime, Go and Dirty.

#### Usage { #headscale-version-usage }

```text
headscale version [flags]
```

#### Examples { #headscale-version-examples }

```shell
headscale version
headscale version -o json
```

#### Flags { #headscale-version-flags }

| Flag       | Short | Value  | Default | Description         |
| ---------- | ----- | ------ | ------- | ------------------- |
| `--output` | `-o`  | string |         | Output format: json |
| `--config` | `-c`  | string |         | Config file         |

### headscale check config

Check the configuration: its syntax, its keys and its values.

Unknown and removed keys are errors. The files that the configuration names are not checked; check all does that. Without a file, the command checks the file that `--config` or `HEADSCALE_CONFIG` names, or the one that serve finds, and the environment; with one, it does not look at `--config` or `HEADSCALE_CONFIG`. The file `-` reads the configuration from stdin, as HuJSON when it starts with { or `[` after space and comments, and as YAML otherwise; paths in it are relative to the working directory.

It prints one line to stdout when the configuration is valid. Otherwise it prints the reason to stderr and exits 1. What the configuration warns about goes to stderr either way, as "warning: ...".

It needs no server and no database, and it writes no file.

#### Usage { #headscale-check-config-usage }

```text
headscale check config [file] [flags]
```

`[file]` is the config file, or `-` for stdin; by default the one `--config` names or serve finds.

#### Examples { #headscale-check-config-examples }

```shell
headscale check config
headscale check config config.yaml
```

#### Flags { #headscale-check-config-flags }

| Flag       | Short | Value  | Default | Description |
| ---------- | ----- | ------ | ------- | ----------- |
| `--config` | `-c`  | string |         | Config file |

### headscale check policy

Check a policy file and run its "tests" and "sshTests".

The tests run against stand-in users and nodes built from the policy itself, one for each user and tag it names, not against your tailnet. A host alias or an IP address matches no stand-in, so an SSH test that names one is always denied. To test a policy against the users and nodes of a running server, use policy set `--dry-run`.

The file `-` reads the policy from stdin, as in "generate-policy.sh | headscale check policy `-`".

It prints one line to stdout when the policy is valid and its tests pass. Otherwise it prints the reason to stderr and exits 1. It needs no server, no database and no config, and it writes no file.

#### Usage { #headscale-check-policy-usage }

```text
headscale check policy <file> [flags]
```

`<file>` is the file to check, or `-` for stdin.

#### Examples { #headscale-check-policy-examples }

```shell
headscale check policy policy.hujson
```

### headscale check derp-map

Check a DERP map file, as derp.paths names one: its format, its keys and its regions. The extension names the format, .json, .hujson, .yaml or .yml; stdin, the file `-`, is read as HuJSON when it starts with { or `[` after space and comments, and as YAML otherwise.

It prints one line to stdout when the file is valid. Otherwise it prints the reason to stderr and exits 1. It needs no server and no config.

#### Usage { #headscale-check-derp-map-usage }

```text
headscale check derp-map <file> [flags]
```

`<file>` is the file to check, or `-` for stdin.

#### Examples { #headscale-check-derp-map-examples }

```shell
headscale check derp-map derp.yaml
```

### headscale check extra-records

Check a file of extra DNS records, as `dns.extra_records_path` names one. The extension names the format, .json, .hujson, .yaml or .yml; stdin, the file `-`, is read as HuJSON when it starts with { or `[` after space and comments, and as YAML otherwise.

It prints one line to stdout when the file is valid. Otherwise it prints the reason to stderr and exits 1. It needs no server and no config.

#### Usage { #headscale-check-extra-records-usage }

```text
headscale check extra-records <file> [flags]
```

`<file>` is the file to check, or `-` for stdin.

#### Examples { #headscale-check-extra-records-examples }

```shell
headscale check extra-records records.json
```

### headscale check all

Check the configuration, then each file it names: the policy, the DERP maps, the extra records, the TLS certificate and key, and the private keys.

It prints its whole report to stdout, one line per file: ok, FAIL with the error below it, or skip. Skip is a key file that startup creates when it is missing, or a "`file:<path>`" secret, which no check reads. It exits 1 when a line is FAIL. A derp.paths file that fails to parse is FAIL here, although startup only skips it with a warning.

Without a file, the command checks the file that `--config` or `HEADSCALE_CONFIG` names, or the one that serve finds; with one, it does not look at `--config` or `HEADSCALE_CONFIG`. The file `-` reads the configuration from stdin, as check config does. What the configuration warns about goes to stderr, as "warning: ...". It needs no server and no database, and it writes no file.

#### Usage { #headscale-check-all-usage }

```text
headscale check all [config-file] [flags]
```

`[config-file]` is the config file, or `-` for stdin; by default the one `--config` names or serve finds.

#### Examples { #headscale-check-all-examples }

```shell
headscale check all
headscale check all config.yaml
```

#### Flags { #headscale-check-all-flags }

| Flag       | Short | Value  | Default | Description |
| ---------- | ----- | ------ | ------- | ----------- |
| `--config` | `-c`  | string |         | Config file |

### headscale generate private-key

Print a new private key for the headscale server, such as for `noise.private_key_path` or `derp.server.private_key_path`, to stdout.

The key is printed alone. Headscale creates the key files that are missing at startup; this is for a key made beforehand.

#### Usage { #headscale-generate-private-key-usage }

```text
headscale generate private-key [flags]
```

#### Examples { #headscale-generate-private-key-examples }

```shell
headscale generate private-key
```

### headscale generate config

Print a YAML configuration with every key, its default and its documentation as comments, as for "`>` /etc/headscale/config.yaml". Set the keys marked "Required" before starting headscale. With `--minimal`, print only those keys.

With `--running`, print instead the configuration of the running server, without the client-only cli section: literal secrets, DNS provider settings other than its name, and the credentials in URLs are removed, "file:" references kept as written. `--running` asks the server, so it takes `--config` and needs a server; the rest needs none.

#### Usage { #headscale-generate-config-usage }

```text
headscale generate config [flags]
```

#### Examples { #headscale-generate-config-examples }

```shell
headscale generate config
headscale generate config --minimal
headscale generate config --running
```

#### Flags { #headscale-generate-config-flags }

| Flag        | Short | Value  | Default | Description                                                                        |
| ----------- | ----- | ------ | ------- | ---------------------------------------------------------------------------------- |
| `--no-docs` |       |        |         | Leave out the documentation comments                                               |
| `--running` |       |        |         | Print the running server's configuration, secrets removed, instead of the defaults |
| `--minimal` |       |        |         | Print only the keys every server must set                                          |
| `--config`  | `-c`  | string |         | Config file                                                                        |

### headscale generate nixos-options

Print the NixOS options for services.headscale.settings: one option per configuration key, with its type, default, documentation and an example. The output is a function of lib only, not a module:

```text
options = import ./options.generated.nix { inherit lib; };
```

With `--release`, its header names this binary's version and commit instead of the development tree.

#### Usage { #headscale-generate-nixos-options-usage }

```text
headscale generate nixos-options [flags]
```

#### Examples { #headscale-generate-nixos-options-examples }

```shell
headscale generate nixos-options
```

#### Flags { #headscale-generate-nixos-options-flags }

| Flag        | Short | Value | Default | Description                                                                                |
| ----------- | ----- | ----- | ------- | ------------------------------------------------------------------------------------------ |
| `--release` |       |       |         | Stamp the version and commit of this binary, which must be a clean build of a known commit |

### headscale generate cli-reference

Print the reference page of the command line, in Markdown: the command tree, the flags that more than one command takes, the short flags, the aliases, and the help of every command, with the columns of each list.

It is made from the command specs, as the help is, and committed as docs/ref/cli.md. A check fails when the committed page is stale.

#### Usage { #headscale-generate-cli-reference-usage }

```text
headscale generate cli-reference [flags]
```

#### Examples { #headscale-generate-cli-reference-examples }

```shell
headscale generate cli-reference
```

### headscale generate man

Print the man page headscale(1), in roff: one page with the command tree and every command, as the reference page has them.

It is made from the command specs, as the help is, and committed as docs/ref/headscale.1, which a package installs. A check fails when the committed page is stale.

#### Usage { #headscale-generate-man-usage }

```text
headscale generate man [flags]
```

#### Examples { #headscale-generate-man-examples }

```shell
headscale generate man
```

### headscale generate grafana-dashboard

Print a Grafana dashboard, as JSON, for the Prometheus metrics that this version of headscale serves on `metrics_listen_addr`. Import it in Grafana, or put it in a directory that Grafana provisions dashboards from. It asks for a Prometheus data source and filters on job and instance.

It is made from the code that defines the metrics, so take the dashboard of the version you run. It is committed as docs/ref/grafana-dashboard.json. A check fails when the committed copy is stale.

#### Usage { #headscale-generate-grafana-dashboard-usage }

```text
headscale generate grafana-dashboard [flags]
```

#### Examples { #headscale-generate-grafana-dashboard-examples }

```shell
headscale generate grafana-dashboard > headscale.json
```

### headscale generate prometheus-rules

Print a Prometheus rule file, as YAML, with the alert rules for the metrics that this version of headscale serves. Load it with `rule_files` in the Prometheus configuration. Every rule selects the scrape job given with `--job`; most name the panel of the Grafana dashboard that charts what they watch. The dashboard's Alerts panel shows the rules that fire.

It is made from the code that defines the metrics and the dashboard, so take the rules of the version you run. It is committed, for the job "headscale", as docs/ref/prometheus-rules.yaml. A check fails when the committed copy is stale.

#### Usage { #headscale-generate-prometheus-rules-usage }

```text
headscale generate prometheus-rules [flags]
```

#### Examples { #headscale-generate-prometheus-rules-examples }

```shell
headscale generate prometheus-rules > headscale.rules.yaml
headscale generate prometheus-rules --job hs-prod
```

#### Flags { #headscale-generate-prometheus-rules-flags }

| Flag    | Short | Value  | Default     | Description                                                        |
| ------- | ----- | ------ | ----------- | ------------------------------------------------------------------ |
| `--job` |       | string | `headscale` | The Prometheus scrape job of the headscale servers the rules watch |

### headscale completion

Print the completion script of a shell to stdout.

The script calls headscale itself to answer Tab, so it completes the commands, the flags and their values of the binary that runs. Tab reads no config and never calls the server. bash, zsh and fish are tested in real shells; PowerShell gets a script too.

To load completions in the running shell:

```text
bash:        source <(headscale completion bash)
zsh:         source <(headscale completion zsh)
fish:        headscale completion fish | source
PowerShell:  headscale completion powershell | Out-String | Invoke-Expression
```

#### Usage { #headscale-completion-usage }

```text
headscale completion <shell> [flags]
```

`<shell>` is bash, zsh, fish or powershell.

#### Examples { #headscale-completion-examples }

```shell
headscale completion bash
headscale completion zsh
headscale completion fish
headscale completion powershell
```

### headscale nodes list

List every node, with its owner, addresses, client and times.

OWNER is the user that owns the node, or its tags: a node is owned by one or the other. `--filter` owner=alice finds the nodes of a user, named as users get names one; `--filter` owner=tag:ci the nodes with that tag. `--filter` approved=false finds the nodes that wait for approval. PROBLEMS names the health checks a node fails, which debug health counts.

With `-o` json the command prints an array of the nodes as the API gives them; `--filter` and `--sort` apply to it as to the table.

#### Usage { #headscale-nodes-list-usage }

```text
headscale nodes list [flags]
```

Aliases: `ls`

#### Examples { #headscale-nodes-list-examples }

```shell
headscale nodes list
headscale nodes list --columns +os,+hostname --sort -last-seen
headscale nodes list --filter owner=alice -o json
headscale nodes ls --filter 'last-seen>30d'
headscale nodes list --filter 'version<1.80'
headscale nodes list --filter problems=node_expiry_invalid
```

#### Flags { #headscale-nodes-list-flags }

| Flag             | Short | Value  | Default | Description                                                           |
| ---------------- | ----- | ------ | ------- | --------------------------------------------------------------------- |
| `--columns`      |       | string |         | Column names, `'*'` for all, or `+name` and `-name` to amend defaults |
| `--list-columns` |       |        |         | List the columns, the API field behind each, and exit                 |
| `--filter`       |       | string |         | Keep the rows that match, such as owner=alice; may be repeated        |
| `--sort`         |       | string |         | Column to sort by; `-name` sorts in reverse                           |
| `--output`       | `-o`  | string |         | Output format: json (the API object)                                  |
| `--config`       | `-c`  | string |         | Config file                                                           |

#### Columns { #headscale-nodes-list-columns }

| Column              | Field                            | Kind    | Default | Description                                                        |
| ------------------- | -------------------------------- | ------- | ------- | ------------------------------------------------------------------ |
| `id`                | `id`                             | id      | yes     | Node ID                                                            |
| `name`              | `name`                           | text    | yes     | Name in headscale (MagicDNS uses it)                               |
| `owner`             | `owner`                          | owner   | yes     | Owning user, or the tags                                           |
| `ip`                | `addresses`                      | list    | yes     | Tailnet IP addresses                                               |
| `version`           | `clientVersion`                  | version | yes     | Tailscale client version                                           |
| `online`            | `connectedToControl`             | bool    | yes     | Whether the node is connected                                      |
| `approved`          | `approved`                       | bool    | yes     | Whether the device may join the tailnet                            |
| `last-seen`         | `lastSeen`                       | time    | yes     | Time of last contact                                               |
| `expiry`            | `expiry`                         | time    | yes     | When the node key expires                                          |
| `hostname`          | `hostname`                       | text    | no      | Hostname the node reports                                          |
| `os`                | `os`                             | text    | no      | Operating system                                                   |
| `enabled-routes`    | `enabledRoutes`                  | list    | no      | Routes the admin approved                                          |
| `advertised-routes` | `advertisedRoutes`               | list    | no      | Routes the node announces                                          |
| `serving-routes`    | `servingRoutes`                  | list    | no      | Routes in use                                                      |
| `public-ip`         | `attributes["ip:publicAddress"]` | text    | no      | Last seen public address                                           |
| `ephemeral`         | `ephemeral`                      | bool    | no      | Whether the node is ephemeral                                      |
| `update-available`  | `updateAvailable`                | bool    | no      | Whether a newer Tailscale client exists                            |
| `register-method`   | `registerMethod`                 | text    | no      | How the node joined: authKey, cli or oidc                          |
| `auth-key`          | `authKeyId`                      | id      | no      | ID of the auth key the node joined with                            |
| `machine-key`       | `machineKey`                     | text    | no      | Machine key                                                        |
| `node-key`          | `nodeKey`                        | text    | no      | Node key                                                           |
| `disco-key`         | `discoKey`                       | text    | no      | Disco key                                                          |
| `created`           | `created`                        | time    | no      | When the node registered                                           |
| `problems`          | `problems`                       | list    | no      | Health checks the node fails, by code, as debug health counts them |

### headscale nodes get

Show one node, with every column of nodes list and its attributes.

An ID wins, then a tailnet IP; the name and the hostname are searched together, and a word that matches more than one node is an error that lists them. Attributes are the node attributes of the server, under their Tailscale names.

With `-o` json the command prints the node as the API gives it.

#### Usage { #headscale-nodes-get-usage }

```text
headscale nodes get <node> [flags]
```

`<node>` is an ID, a tailnet IP, a name or a hostname.

#### Examples { #headscale-nodes-get-examples }

```shell
headscale nodes get mynode
headscale nodes get 12 -o json
headscale nodes get 100.64.0.12
```

#### Flags { #headscale-nodes-get-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale nodes set

Change the name of a node, the expiry of its key, or both.

A flag you do not pass leaves the field alone, and at least one is needed. `--name` "" gives the node the name made from its hostname again. `--expiry` takes a time (2999-08-27T10:00:00Z), a date (midnight in your time zone), a duration from now (90d), now, which expires the node like nodes expire, or never. A time in the past is an error. Both fields change in one call, or neither does.

With `-o` json the command prints the node after the change.

#### Usage { #headscale-nodes-set-usage }

```text
headscale nodes set <node> [flags]
```

`<node>` is an ID, a tailnet IP, a name or a hostname.

#### Examples { #headscale-nodes-set-examples }

```shell
headscale nodes set mynode --name web-1
headscale nodes set mynode --expiry 2999-08-27T10:00:00Z
headscale nodes set mynode --expiry 2999-08-27
headscale nodes set mynode --expiry 90d
headscale nodes set mynode --expiry now
headscale nodes set mynode --expiry never
headscale nodes set mynode --name web-1 --expiry never
headscale nodes set 12 --name web-1 -o json | jq -r .name
```

#### Flags { #headscale-nodes-set-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--name`   |       | string |         | New name of the node                 |
| `--expiry` | `-e`  | string |         | New expiry of the node key           |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale nodes expire

Expire the key of a node now: the node is logged out and must log in again. It keeps its record, so this can be undone by a new login. It does the same as nodes set `--expiry` now, at the server's clock.

With `-o` json the command prints the node after the change.

#### Usage { #headscale-nodes-expire-usage }

```text
headscale nodes expire <node> [flags]
```

`<node>` is an ID, a tailnet IP, a name or a hostname.

#### Examples { #headscale-nodes-expire-examples }

```shell
headscale nodes expire mynode
```

#### Flags { #headscale-nodes-expire-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale nodes approve

Let the device of a node join the tailnet. A device that waits for approval is registered but reaches no peer. Every node registered from the same device, one for each user that logged in on it, is approved with it. nodes list `--filter` approved=false shows the nodes that wait.

With `-o` json the command prints the node after the change.

#### Usage { #headscale-nodes-approve-usage }

```text
headscale nodes approve <node> [flags]
```

`<node>` is an ID, a tailnet IP, a name or a hostname.

#### Examples { #headscale-nodes-approve-examples }

```shell
headscale nodes approve 12
```

#### Flags { #headscale-nodes-approve-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale nodes unapprove

Take the device of a node off the tailnet until it is approved again. The node keeps its record and its key, but reaches no peer. Every node registered from the same device loses its approval with it. The command asks first; `--force` does not ask.

With `-o` json the command prints the node after the change.

#### Usage { #headscale-nodes-unapprove-usage }

```text
headscale nodes unapprove <node> [flags]
```

`<node>` is an ID, a tailnet IP, a name or a hostname.

#### Examples { #headscale-nodes-unapprove-examples }

```shell
headscale nodes unapprove 12
headscale nodes unapprove mynode --force
```

#### Flags { #headscale-nodes-unapprove-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |
| `--force`  |       |        |         | Do not ask                           |

### headscale nodes delete

Delete a node and its record. It cannot be undone: the node must be registered again. The command asks first; `--force` does not ask.

With `-o` json the command prints nothing; the exit code says it worked.

#### Usage { #headscale-nodes-delete-usage }

```text
headscale nodes delete <node> [flags]
```

`<node>` is an ID, a tailnet IP, a name or a hostname.

Aliases: `rm`

#### Examples { #headscale-nodes-delete-examples }

```shell
headscale nodes delete mynode
headscale nodes delete 12 --force
```

#### Flags { #headscale-nodes-delete-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |
| `--force`  |       |        |         | Do not ask                           |

### headscale nodes update-client

Ask a connected node to update its Tailscale client. The command ends when the node started the update, not when it is done.

A node can refuse: when it is not connected, when it does not allow remote updates (tailscale set `--auto-update` allows them), when its client refuses, with the client's text, or when it does not answer in time.

With `-o` json the command prints the node.

#### Usage { #headscale-nodes-update-client-usage }

```text
headscale nodes update-client <node> [flags]
```

`<node>` is an ID, a tailnet IP, a name or a hostname.

#### Examples { #headscale-nodes-update-client-examples }

```shell
headscale nodes update-client mynode
```

#### Flags { #headscale-nodes-update-client-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale nodes routes list

List the nodes that have routes, with three route columns. ENABLED is what the admin approved, ADVERTISED what the node announces, SERVING what is in use. exit stands for the two exit routes, 0.0.0.0/0 and ::/0.

A node that has no enabled, advertised or serving route is left out. A node argument shows that node alone. The view has every column of nodes list.

With `-o` json the command prints an array of the nodes as the API gives them.

#### Usage { #headscale-nodes-routes-list-usage }

```text
headscale nodes routes list [node] [flags]
```

`<node>` narrows the list to one node: an ID, a tailnet IP, a name or a hostname.

Aliases: `ls`

#### Examples { #headscale-nodes-routes-list-examples }

```shell
headscale nodes routes list
headscale nodes routes list mynode
headscale nodes routes ls --filter enabled-routes=exit
```

#### Flags { #headscale-nodes-routes-list-flags }

| Flag             | Short | Value  | Default | Description                                                            |
| ---------------- | ----- | ------ | ------- | ---------------------------------------------------------------------- |
| `--columns`      |       | string |         | Column names, `'*'` for all, or `+name` and `-name` to amend defaults  |
| `--list-columns` |       |        |         | List the columns, the API field behind each, and exit                  |
| `--filter`       |       | string |         | Keep the rows that match, such as enabled-routes=exit; may be repeated |
| `--sort`         |       | string |         | Column to sort by; `-name` sorts in reverse                            |
| `--output`       | `-o`  | string |         | Output format: json (the API object)                                   |
| `--config`       | `-c`  | string |         | Config file                                                            |

#### Columns { #headscale-nodes-routes-list-columns }

| Column              | Field                            | Kind    | Default | Description                                                        |
| ------------------- | -------------------------------- | ------- | ------- | ------------------------------------------------------------------ |
| `id`                | `id`                             | id      | yes     | Node ID                                                            |
| `name`              | `name`                           | text    | yes     | Name in headscale (MagicDNS uses it)                               |
| `owner`             | `owner`                          | owner   | no      | Owning user, or the tags                                           |
| `ip`                | `addresses`                      | list    | no      | Tailnet IP addresses                                               |
| `version`           | `clientVersion`                  | version | no      | Tailscale client version                                           |
| `online`            | `connectedToControl`             | bool    | no      | Whether the node is connected                                      |
| `approved`          | `approved`                       | bool    | no      | Whether the device may join the tailnet                            |
| `last-seen`         | `lastSeen`                       | time    | no      | Time of last contact                                               |
| `expiry`            | `expiry`                         | time    | no      | When the node key expires                                          |
| `hostname`          | `hostname`                       | text    | no      | Hostname the node reports                                          |
| `os`                | `os`                             | text    | no      | Operating system                                                   |
| `enabled-routes`    | `enabledRoutes`                  | list    | yes     | Routes the admin approved                                          |
| `advertised-routes` | `advertisedRoutes`               | list    | yes     | Routes the node announces                                          |
| `serving-routes`    | `servingRoutes`                  | list    | yes     | Routes in use                                                      |
| `public-ip`         | `attributes["ip:publicAddress"]` | text    | no      | Last seen public address                                           |
| `ephemeral`         | `ephemeral`                      | bool    | no      | Whether the node is ephemeral                                      |
| `update-available`  | `updateAvailable`                | bool    | no      | Whether a newer Tailscale client exists                            |
| `register-method`   | `registerMethod`                 | text    | no      | How the node joined: authKey, cli or oidc                          |
| `auth-key`          | `authKeyId`                      | id      | no      | ID of the auth key the node joined with                            |
| `machine-key`       | `machineKey`                     | text    | no      | Machine key                                                        |
| `node-key`          | `nodeKey`                        | text    | no      | Node key                                                           |
| `disco-key`         | `discoKey`                       | text    | no      | Disco key                                                          |
| `created`           | `created`                        | time    | no      | When the node registered                                           |
| `problems`          | `problems`                       | list    | no      | Health checks the node fails, by code, as debug health counts them |

### headscale nodes routes set

Replace the enabled routes of a node with the given list. It does not add: a route left out is no longer enabled. routes clear removes them all.

exit is the pair 0.0.0.0/0 and ::/0, an exit node, and mixes with subnet routes. The server enables both when given one of them.

With `-o` json the command prints the node after the change.

#### Usage { #headscale-nodes-routes-set-usage }

```text
headscale nodes routes set <node> <routes> [flags]
```

`<node>` is an ID, a tailnet IP, a name or a hostname.

`<routes>` are IP prefixes, comma separated; exit is 0.0.0.0/0 and ::/0.

Aliases: `approve`

#### Examples { #headscale-nodes-routes-set-examples }

```shell
headscale nodes routes set 12 10.0.0.0/8,192.168.0.0/24
headscale nodes routes approve 12 10.0.0.0/8,192.168.0.0/24
headscale nodes routes set 14 exit
headscale nodes routes set 14 10.0.0.0/8,exit
headscale nodes routes set 14 0.0.0.0/0
```

#### Flags { #headscale-nodes-routes-set-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale nodes routes clear

Remove every enabled route of a node, the exit routes included. The node keeps advertising its routes, so they can be enabled again.

With `-o` json the command prints the node after the change.

#### Usage { #headscale-nodes-routes-clear-usage }

```text
headscale nodes routes clear <node> [flags]
```

`<node>` is an ID, a tailnet IP, a name or a hostname.

#### Examples { #headscale-nodes-routes-clear-examples }

```shell
headscale nodes routes clear 12
```

#### Flags { #headscale-nodes-routes-clear-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale nodes tags list

List every tag that the policy names or that a node has, one row per tag: a tag no node has counts 0, and a tag that is gone from the policy but still on a node is not in the policy.

A node argument keeps the rows of the tags that node has; COUNT and NODES still cover every node.

NODES is truncated to fit your terminal. For all nodes of a tag:

```text
headscale nodes list --filter owner=tag:ci -o json | jq -r '.[].name'
```

With `-o` json the command prints an array of the tags as the API gives them.

#### Usage { #headscale-nodes-tags-list-usage }

```text
headscale nodes tags list [node] [flags]
```

`<node>` narrows the list to one node: an ID, a tailnet IP, a name or a hostname.

Aliases: `ls`

#### Examples { #headscale-nodes-tags-list-examples }

```shell
headscale nodes tags list
headscale nodes tags list builder
headscale nodes tags list builder -o json
headscale nodes tags ls --filter in-policy=no
```

#### Flags { #headscale-nodes-tags-list-flags }

| Flag             | Short | Value  | Default | Description                                                           |
| ---------------- | ----- | ------ | ------- | --------------------------------------------------------------------- |
| `--columns`      |       | string |         | Column names, `'*'` for all, or `+name` and `-name` to amend defaults |
| `--list-columns` |       |        |         | List the columns, the API field behind each, and exit                 |
| `--filter`       |       | string |         | Keep the rows that match, such as in-policy=no; may be repeated       |
| `--sort`         |       | string |         | Column to sort by; `-name` sorts in reverse                           |
| `--output`       | `-o`  | string |         | Output format: json (the API object)                                  |
| `--config`       | `-c`  | string |         | Config file                                                           |

#### Columns { #headscale-nodes-tags-list-columns }

| Column      | Field       | Kind   | Default | Description                                   |
| ----------- | ----------- | ------ | ------- | --------------------------------------------- |
| `tag`       | `tag`       | text   | yes     | Tag                                           |
| `count`     | `nodeCount` | number | yes     | Nodes that have the tag                       |
| `in-policy` | `inPolicy`  | bool   | yes     | Whether tagOwners of the policy names the tag |
| `nodes`     | `nodes`     | list   | yes     | Names of the nodes that have the tag          |

### headscale nodes tags set

Replace the tags of a node with the given list. A tag that tagOwners of the policy does not name is refused.

A node is owned by a user or by its tags. Tagging a node that a user owns ends that ownership for good, so the command asks first; `--force` does not ask. A tagged node needs at least one tag.

With `-o` json the command prints the node after the change.

#### Usage { #headscale-nodes-tags-set-usage }

```text
headscale nodes tags set <node> <tags> [flags]
```

`<node>` is an ID, a tailnet IP, a name or a hostname.

`<tags>` are the tags, comma separated, each named in tagOwners of the policy.

#### Examples { #headscale-nodes-tags-set-examples }

```shell
headscale nodes tags set 13 tag:ci,tag:build,tag:test
headscale nodes tags set mynode tag:server --force
```

#### Flags { #headscale-nodes-tags-set-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |
| `--force`  |       |        |         | Do not ask                           |

### headscale users list

List every user, local and from OIDC, with the nodes each one owns.

NAME is the stored username; a user from OIDC can have none. COUNT and NODES are the nodes the user owns; a tagged node is owned by its tags and is in neither.

NODES is truncated to fit your terminal. For all nodes of a user:

```text
headscale users get carol -o json | jq -r '.nodes[].name'
```

With `-o` json the command prints an array of the users as the API gives them; `--filter` and `--sort` apply to it as to the table.

#### Usage { #headscale-users-list-usage }

```text
headscale users list [flags]
```

Aliases: `ls`

#### Examples { #headscale-users-list-examples }

```shell
headscale users list
headscale users list --filter provider=oidc --sort -count
headscale users ls --columns +login-name,-nodes
headscale users list --filter email=carol@example.com -o json
```

#### Flags { #headscale-users-list-flags }

| Flag             | Short | Value  | Default | Description                                                           |
| ---------------- | ----- | ------ | ------- | --------------------------------------------------------------------- |
| `--columns`      |       | string |         | Column names, `'*'` for all, or `+name` and `-name` to amend defaults |
| `--list-columns` |       |        |         | List the columns, the API field behind each, and exit                 |
| `--filter`       |       | string |         | Keep the rows that match, such as provider=oidc; may be repeated      |
| `--sort`         |       | string |         | Column to sort by; `-name` sorts in reverse                           |
| `--output`       | `-o`  | string |         | Output format: json (the API object)                                  |
| `--config`       | `-c`  | string |         | Config file                                                           |

#### Columns { #headscale-users-list-columns }

| Column            | Field           | Kind   | Default | Description                                                                                   |
| ----------------- | --------------- | ------ | ------- | --------------------------------------------------------------------------------------------- |
| `id`              | `id`            | id     | yes     | User ID                                                                                       |
| `name`            | `name`          | text   | yes     | Username; empty for some users from OIDC                                                      |
| `display-name`    | `displayName`   | text   | yes     | Display name                                                                                  |
| `email`           | `email`         | text   | yes     | Email address                                                                                 |
| `provider`        | `provider`      | text   | yes     | Where the user comes from: local or oidc                                                      |
| `count`           | `nodeCount`     | number | yes     | Nodes the user owns, tagged nodes not counted                                                 |
| `nodes`           | `nodes`         | list   | yes     | Names of the nodes the user owns                                                              |
| `login-name`      | `loginName`     | text   | no      | What headscale shows for the user: the email, else the username, else the provider identifier |
| `profile-pic-url` | `profilePicUrl` | text   | no      | URL of the profile picture                                                                    |
| `provider-id`     | `providerId`    | text   | no      | Identifier at the identity provider                                                           |
| `created`         | `created`       | time   | no      | When the user was created                                                                     |

### headscale users get

Show one user, with every column of users list.

An ID wins; the email, the username and the provider identifier are searched together, and a word that matches more than one user is an error that lists them.

With `-o` json the command prints the user as the API gives it.

#### Usage { #headscale-users-get-usage }

```text
headscale users get <user> [flags]
```

`<user>` is an ID, an email, a username or a provider identifier.

#### Examples { #headscale-users-get-examples }

```shell
headscale users get alice
headscale users get carol@example.com -o json
```

#### Flags { #headscale-users-get-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale users create

Create a local user with a username.

The server checks the values: the username, `--email` as one address, and `--picture-url` as an absolute http or https URL. A username or an email that equals the username, the email or the provider identifier of another user, in any case, is refused: a policy names a user by these texts.

With `-o` json the command prints the new user.

#### Usage { #headscale-users-create-usage }

```text
headscale users create <name> [flags]
```

#### Examples { #headscale-users-create-examples }

```shell
headscale users create dave
headscale users create dave --display-name "Dave D" --email dave@example.com
```

#### Flags { #headscale-users-create-flags }

| Flag             | Short | Value  | Default | Description                                    |
| ---------------- | ----- | ------ | ------- | ---------------------------------------------- |
| `--display-name` |       | string |         | Display name                                   |
| `--email`        |       | string |         | Email address                                  |
| `--picture-url`  |       | string |         | Profile picture: an absolute http or https URL |
| `--output`       | `-o`  | string |         | Output format: json (the API object)           |
| `--config`       | `-c`  | string |         | Config file                                    |

### headscale users set

Change any field of a local user, the username included.

A flag you do not pass leaves the field alone, and at least one is needed. An empty value clears the field; a user needs a username, so `--name` "" is refused. The server checks the values as for users create. All given fields change in one call, or none do. An OAuth access token cannot change the username or the email; an API key can.

A user from OIDC is refused: the identity provider owns its fields, and the next login would overwrite them.

With `-o` json the command prints the user after the change.

#### Usage { #headscale-users-set-usage }

```text
headscale users set <user> [flags]
```

`<user>` is an ID, an email, a username or a provider identifier.

#### Examples { #headscale-users-set-examples }

```shell
headscale users set alice --display-name "Alice A" --email a@b.c
headscale users set alice --name alice2
headscale users set 3 --name alice2 --email a@b.c
headscale users set alice --picture-url ""
```

#### Flags { #headscale-users-set-flags }

| Flag             | Short | Value  | Default | Description                           |
| ---------------- | ----- | ------ | ------- | ------------------------------------- |
| `--name`         |       | string |         | New username                          |
| `--display-name` |       | string |         | New display name; "" clears it        |
| `--email`        |       | string |         | New email address; "" clears it       |
| `--picture-url`  |       | string |         | New profile picture URL; "" clears it |
| `--output`       | `-o`  | string |         | Output format: json (the API object)  |
| `--config`       | `-c`  | string |         | Config file                           |

### headscale users delete

Delete a user together with its auth keys and its API keys, revoked and expired ones too, so the counts may be more than the lists show by default. Tagged keys and OAuth clients the user made stay.

A user who still owns nodes is refused; `--with-nodes` deletes the nodes too. It is one step on the server: all of it, or nothing.

The command asks the server first what the delete would remove, and shows it: the nodes by name, and the keys counted. The delete then removes only what was shown. When that changed in between, nothing is removed, and the command asks again with what is there now; with `--force` it tries once more without asking. A second change is an error. A node or a key that comes or goes is a change; a rename, an expiry or a revoke is not.

With `-o` json the command prints what was removed.

#### Usage { #headscale-users-delete-usage }

```text
headscale users delete <user> [flags]
```

`<user>` is an ID, an email, a username or a provider identifier.

Aliases: `rm`

#### Examples { #headscale-users-delete-examples }

```shell
headscale users delete bob
headscale users delete alice --with-nodes
headscale users delete alice --with-nodes --force
```

#### Flags { #headscale-users-delete-flags }

| Flag           | Short | Value  | Default | Description                          |
| -------------- | ----- | ------ | ------- | ------------------------------------ |
| `--with-nodes` |       |        |         | Delete the nodes of the user too     |
| `--output`     | `-o`  | string |         | Output format: json (the API object) |
| `--config`     | `-c`  | string |         | Config file                          |
| `--force`      |       |        |         | Do not ask                           |

### headscale auth register

Answer a registration: the node that shows the auth ID joins the tailnet, owned by the user. A node that asked for tags the user may give joins tagged instead.

The auth ID is a secret: whoever holds it can put that machine into the tailnet. The command sends it to the server and prints it nowhere. A request that timed out or was answered already is gone. An SSH check is answered with auth approve, not here.

With `-o` json the command prints the new node. In the examples, $id holds the auth ID.

#### Usage { #headscale-auth-register-usage }

```text
headscale auth register <auth-id> <user> [flags]
```

`<auth-id>` is the ID the node shows, hskey-authreq- and the rest, as at the end of its URL.

`<user>` is an ID, an email, a username or a provider identifier.

#### Examples { #headscale-auth-register-examples }

```shell
headscale auth register "$id" alice
headscale auth register "$id" 3 -o json
```

#### Flags { #headscale-auth-register-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale auth approve

Answer an SSH check with yes: the SSH connection that waits for it goes on.

The command reads the request first, so its message says which nodes the check is between. The auth ID is a secret, which the command sends to the server and prints nowhere. A registration is answered with auth register, not here. A request that timed out or was answered already is gone.

With `-o` json the command prints nothing; the exit code says it worked. In the example, $id holds the auth ID.

#### Usage { #headscale-auth-approve-usage }

```text
headscale auth approve <auth-id> [flags]
```

`<auth-id>` is the ID the node shows, hskey-authreq- and the rest, as at the end of its URL.

#### Examples { #headscale-auth-approve-examples }

```shell
headscale auth approve "$id"
```

#### Flags { #headscale-auth-approve-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale auth reject

Answer an auth request with no: a node that waits to join must start again, and an SSH connection that waits for a check is refused.

The command reads the request first and asks, with what it is; `--force` does not ask. The auth ID is a secret, which the command sends to the server and prints nowhere. A request that timed out or was answered already is gone.

With `-o` json the command prints nothing; the exit code says it worked. In the examples, $id holds the auth ID.

#### Usage { #headscale-auth-reject-usage }

```text
headscale auth reject <auth-id> [flags]
```

`<auth-id>` is the ID the node shows, hskey-authreq- and the rest, as at the end of its URL.

#### Examples { #headscale-auth-reject-examples }

```shell
headscale auth reject "$id"
headscale auth reject "$id" --force
```

#### Flags { #headscale-auth-reject-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |
| `--force`  |       |        |         | Do not ask                           |

### headscale auth keys list

List the auth keys that work: the ones in the state valid.

A key that is used (single-use, and a node joined with it), expired or revoked is hidden; `--all` shows every key and adds the STATE column, and a filter on state shows the keys it names. A revoked key is listed until the server removes its record. No list shows the secret of a key; only auth keys create prints it, once.

`--filter` owner=alice finds the keys of a user, named as users get names one; `--filter` owner=tag:ci the keys for that tag.

With `-o` json the command prints an array of the keys as the API gives them, the hidden ones left out as in the table.

#### Usage { #headscale-auth-keys-list-usage }

```text
headscale auth keys list [flags]
```

Aliases: `ls`

#### Examples { #headscale-auth-keys-list-examples }

```shell
headscale auth keys list
headscale auth keys list --all
headscale auth keys list --filter owner=tag:ci
headscale auth keys list --filter state=expired
headscale auth keys ls --filter 'expiry<7d' -o json
```

#### Flags { #headscale-auth-keys-list-flags }

| Flag             | Short | Value  | Default | Description                                                           |
| ---------------- | ----- | ------ | ------- | --------------------------------------------------------------------- |
| `--columns`      |       | string |         | Column names, `'*'` for all, or `+name` and `-name` to amend defaults |
| `--list-columns` |       |        |         | List the columns, the API field behind each, and exit                 |
| `--filter`       |       | string |         | Keep the rows that match, such as owner=tag:ci; may be repeated       |
| `--sort`         |       | string |         | Column to sort by; `-name` sorts in reverse                           |
| `--all`          |       |        |         | Show every row, not only state=valid                                  |
| `--output`       | `-o`  | string |         | Output format: json (the API object)                                  |
| `--config`       | `-c`  | string |         | Config file                                                           |

#### Columns { #headscale-auth-keys-list-columns }

| Column        | Field         | Kind  | Default | Description                                                                                         |
| ------------- | ------------- | ----- | ------- | --------------------------------------------------------------------------------------------------- |
| `id`          | `id`          | id    | yes     | Auth key ID                                                                                         |
| `prefix`      | `prefix`      | text  | yes     | The part of the key that is not secret                                                              |
| `owner`       | `owner`       | owner | yes     | The user, or the tags, that a node joining with the key gets                                        |
| `state`       | `state`       | text  | no      | valid, used, expired or revoked; the list shows only state=valid, `--all` every row and this column |
| `reusable`    | `reusable`    | bool  | yes     | Whether more than one node may join with the key                                                    |
| `ephemeral`   | `ephemeral`   | bool  | yes     | Whether a node that joins is removed some time after it disconnects                                 |
| `preapproved` | `preapproved` | bool  | yes     | Whether a device that joins is approved without review                                              |
| `expiry`      | `expiry`      | time  | yes     | When the key stops working                                                                          |
| `created`     | `created`     | time  | yes     | When the key was made                                                                               |
| `description` | `description` | text  | no      | What the key is for                                                                                 |

### headscale auth keys get

Show the stored details of one auth key, in any state, with every column of auth keys list. It never shows the secret: the server keeps only a hash of it.

An ID wins over a prefix.

With `-o` json the command prints the key as the API gives it, with who made it (createdBy), when it was revoked and when its record is removed.

#### Usage { #headscale-auth-keys-get-usage }

```text
headscale auth keys get <key> [flags]
```

`<key>` is an ID or a prefix; `hskey-auth-<prefix>-***` names the key too.

#### Examples { #headscale-auth-keys-get-examples }

```shell
headscale auth keys get ab12cd345678
headscale auth keys get 7 -o json
```

#### Flags { #headscale-auth-keys-get-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale auth keys create

Create a key that lets a node join the tailnet. A node that joins with it is owned by the owner of the key: a user, or tags, never both. A tag must be in tagOwners of the policy.

`--expiry` says when the key expires, its default under Flags: a time (2999-08-27T10:00:00Z), a date (midnight in your time zone) or a duration from now (90d). A key must expire; there is no upper limit. A time in the past is an error.

`--preapproved` makes a key whose devices need no approval: a device that joins with it is approved at once. While device approval (`node.device_approval`) is off, a new device is approved with any key.

The key is printed on stdout, alone, so a script can capture it:

```text
KEY=$(headscale auth keys create tag:ci)
```

Its ID, owner and expiry go to stderr. This is the only time the key is shown: the server keeps only a hash of it.

With `-o` json the command prints the new key as the API gives it, the secret in the field key.

#### Usage { #headscale-auth-keys-create-usage }

```text
headscale auth keys create <owner> [flags]
```

`<owner>` is a user (an ID, an email, a username or a provider identifier), or tags, comma separated, each named in tagOwners of the policy.

#### Examples { #headscale-auth-keys-create-examples }

```shell
headscale auth keys create alice
headscale auth keys create alice --reusable --expiry 24h
headscale auth keys create tag:ci,tag:build --ephemeral -d "CI runners"
headscale auth keys create tag:ci --expiry 2999-08-27
headscale auth keys create tag:ci -o json | jq -r .key
```

#### Flags { #headscale-auth-keys-create-flags }

| Flag            | Short | Value  | Default | Description                                                           |
| --------------- | ----- | ------ | ------- | --------------------------------------------------------------------- |
| `--preapproved` |       |        |         | Let a device that joins with the key skip device approval             |
| `--reusable`    |       |        |         | Let more than one node join with the key                              |
| `--ephemeral`   |       |        |         | Remove a node that joined with the key some time after it disconnects |
| `--expiry`      | `-e`  | string | `1h`    | When the key stops working: a time, a date or a duration from now     |
| `--description` | `-d`  | string |         | What the key is for, shown by list and get                            |
| `--output`      | `-o`  | string |         | Output format: json (the API object)                                  |
| `--config`      | `-c`  | string |         | Config file                                                           |

### headscale auth keys delete

Revoke an auth key: it stops working at once. Nodes that joined with it are not touched. The command asks first; `--force` does not ask.

The record stays, in the state revoked, so that list `--all` and get show what was stopped. The server removes it after the retention time, `credentials.revoked_retention`; a retention of 0 keeps it, and so does a node that still refers to the key. Deleting a revoked key succeeds and changes nothing, and does not ask.

With `-o` json the command prints the revoked key as the API gives it, with removal, the time its record is removed; nothing when that read fails.

#### Usage { #headscale-auth-keys-delete-usage }

```text
headscale auth keys delete <key> [flags]
```

`<key>` is an ID or a prefix; `hskey-auth-<prefix>-***` names the key too.

Aliases: `rm`

#### Examples { #headscale-auth-keys-delete-examples }

```shell
headscale auth keys delete 7
headscale auth keys rm ab12cd345678 --force
headscale auth keys delete 7 --force -o json | jq -r .removal
```

#### Flags { #headscale-auth-keys-delete-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |
| `--force`  |       |        |         | Do not ask                           |

### headscale api whoami

Show who the server sees calling: who or what the call is from (the principal), how the call is proven (the credential), and what the server lets it do.

The key owner is not who is calling: it is the user recorded on the API key. "Tags: any" means that tags do not limit the caller; a token shows the tags it may give out, and none when it may give no tag. A line that does not apply is left out: the socket has no credential.

With `-o` json the command prints the answer of GET /me as it is.

#### Usage { #headscale-api-whoami-usage }

```text
headscale api whoami [flags]
```

#### Examples { #headscale-api-whoami-examples }

```shell
headscale api whoami
headscale api whoami -o json
```

#### Flags { #headscale-api-whoami-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale api keys list

List the API keys that work: the ones in the state valid.

An expired or revoked key is hidden; `--all` shows every key and adds the STATE column, and a filter on state shows the keys it names. A revoked key is listed until the server removes its record. No list shows the secret of a key; only api keys create prints it, once.

OWNER is the user recorded on the key, `-` for none; every API key may do everything, with or without an owner. LAST SEEN is when the key was last used, to the minute.

With `-o` json the command prints an array of the keys as the API gives them, the hidden ones left out as in the table.

#### Usage { #headscale-api-keys-list-usage }

```text
headscale api keys list [flags]
```

Aliases: `ls`

#### Examples { #headscale-api-keys-list-examples }

```shell
headscale api keys list
headscale api keys list --all
headscale api keys list --filter owner=alice
headscale api keys ls --filter 'last-seen>30d' -o json
```

#### Flags { #headscale-api-keys-list-flags }

| Flag             | Short | Value  | Default | Description                                                           |
| ---------------- | ----- | ------ | ------- | --------------------------------------------------------------------- |
| `--columns`      |       | string |         | Column names, `'*'` for all, or `+name` and `-name` to amend defaults |
| `--list-columns` |       |        |         | List the columns, the API field behind each, and exit                 |
| `--filter`       |       | string |         | Keep the rows that match, such as owner=alice; may be repeated        |
| `--sort`         |       | string |         | Column to sort by; `-name` sorts in reverse                           |
| `--all`          |       |        |         | Show every row, not only state=valid                                  |
| `--output`       | `-o`  | string |         | Output format: json (the API object)                                  |
| `--config`       | `-c`  | string |         | Config file                                                           |

#### Columns { #headscale-api-keys-list-columns }

| Column      | Field      | Kind  | Default | Description                                                                                   |
| ----------- | ---------- | ----- | ------- | --------------------------------------------------------------------------------------------- |
| `id`        | `id`       | id    | yes     | API key ID                                                                                    |
| `prefix`    | `prefix`   | text  | yes     | The part of the key that is not secret                                                        |
| `owner`     | `owner`    | owner | yes     | The user recorded on the key; it does not limit what the key may do                           |
| `state`     | `state`    | text  | no      | valid, expired or revoked; the list shows only state=valid, `--all` every row and this column |
| `expiry`    | `expiry`   | time  | yes     | When the key stops working                                                                    |
| `created`   | `created`  | time  | yes     | When the key was made                                                                         |
| `last-seen` | `lastSeen` | time  | yes     | When the key was last used, to the minute                                                     |

### headscale api keys get

Show the stored details of one API key, in any state, with every column of api keys list. It never shows the secret: the server keeps only a hash of it.

An ID wins over a prefix.

With `-o` json the command prints the key as the API gives it, with when it was revoked and when its record is removed.

#### Usage { #headscale-api-keys-get-usage }

```text
headscale api keys get <key> [flags]
```

`<key>` is an ID or a prefix; `hskey-api-<prefix>-***` names the key too.

#### Examples { #headscale-api-keys-get-examples }

```shell
headscale api keys get 2
headscale api keys get f0e1d2c3b4a5 -o json
```

#### Flags { #headscale-api-keys-get-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale api keys create

Create an API key. Every API key may do everything that the API allows, with or without an owner: keep it as a password of the server.

`--user` gives the key an owner. The owner does not limit the key; the key is deleted with its user, and the Tailscale API (/api/v2) makes the auth keys that this key asks for owned by that user.

`--expiry` says when the key expires, its default under Flags: a time (2999-08-27T10:00:00Z), a date (midnight in your time zone) or a duration from now (30d). A key must expire; there is no upper limit. A time in the past is an error.

The key is printed on stdout, alone, so a script can capture it:

```text
KEY=$(headscale api keys create)
```

Its ID, owner and expiry go to stderr. This is the only time the key is shown: the server keeps only a hash of it. Only an API key or the socket can make one; an OAuth access token cannot.

With `-o` json the command prints the new key as the API gives it, the secret in the field key.

#### Usage { #headscale-api-keys-create-usage }

```text
headscale api keys create [flags]
```

#### Examples { #headscale-api-keys-create-examples }

```shell
headscale api keys create
headscale api keys create --expiry 30d
headscale api keys create --user alice --expiry 90d
headscale api keys create -u alice -o json | jq -r .key
```

#### Flags { #headscale-api-keys-create-flags }

| Flag       | Short | Value  | Default | Description                                                                                       |
| ---------- | ----- | ------ | ------- | ------------------------------------------------------------------------------------------------- |
| `--user`   | `-u`  | string |         | The owner of the key: a user, named as users get names one. It does not limit what the key may do |
| `--expiry` | `-e`  | string | `90d`   | When the key stops working: a time, a date or a duration from now                                 |
| `--output` | `-o`  | string |         | Output format: json (the API object)                                                              |
| `--config` | `-c`  | string |         | Config file                                                                                       |

### headscale api keys delete

Revoke an API key: it stops working at once. The command asks first; `--force` does not ask. When the key is the one this CLI calls with, the question says so, and so does the error when no terminal can answer: the delete works, and every later call with the key is refused.

The record stays, in the state revoked, so that list `--all` and get show what was stopped. The server removes it after the retention time, `credentials.revoked_retention`; a retention of 0 keeps it. Deleting a revoked key succeeds and changes nothing, and does not ask.

With `-o` json the command prints the revoked key as the API gives it, with removal, the time its record is removed; nothing when that read fails, as it does after the CLI revoked the key it calls with.

#### Usage { #headscale-api-keys-delete-usage }

```text
headscale api keys delete <key> [flags]
```

`<key>` is an ID or a prefix; `hskey-api-<prefix>-***` names the key too.

Aliases: `rm`

#### Examples { #headscale-api-keys-delete-examples }

```shell
headscale api keys delete f0e1d2c3b4a5
headscale api keys rm 2 --force
headscale api keys delete 2 --force -o json | jq -r .removal
```

#### Flags { #headscale-api-keys-delete-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |
| `--force`  |       |        |         | Do not ask                           |

### headscale api oauth-clients list

List the OAuth clients that work: the ones in the state valid, in the order they were made.

A revoked client is hidden; `--all` shows every client and adds the STATE column, and a filter on state shows the clients it names. A revoked client is listed until the server removes its record. No list shows the secret of a client; only api oauth-clients create prints it, once.

An OAuth client has no expiry. Its ID is no number: it sorts as text, and a filter compares it with = and :, never with `<` or `>`.

With `-o` json the command prints an array of the clients as the API gives them, with who made each (createdBy), the hidden ones left out as in the table.

#### Usage { #headscale-api-oauth-clients-list-usage }

```text
headscale api oauth-clients list [flags]
```

Aliases: `ls`

#### Examples { #headscale-api-oauth-clients-list-examples }

```shell
headscale api oauth-clients list
headscale api oauth-clients list --all
headscale api oauth-clients ls --filter tags=tag:ci -o json
```

#### Flags { #headscale-api-oauth-clients-list-flags }

| Flag             | Short | Value  | Default | Description                                                           |
| ---------------- | ----- | ------ | ------- | --------------------------------------------------------------------- |
| `--columns`      |       | string |         | Column names, `'*'` for all, or `+name` and `-name` to amend defaults |
| `--list-columns` |       |        |         | List the columns, the API field behind each, and exit                 |
| `--filter`       |       | string |         | Keep the rows that match, such as tags=tag:ci; may be repeated        |
| `--sort`         |       | string |         | Column to sort by; `-name` sorts in reverse                           |
| `--all`          |       |        |         | Show every row, not only state=valid                                  |
| `--output`       | `-o`  | string |         | Output format: json (the API object)                                  |
| `--config`       | `-c`  | string |         | Config file                                                           |

#### Columns { #headscale-api-oauth-clients-list-columns }

| Column        | Field         | Kind | Default | Description                                                                          |
| ------------- | ------------- | ---- | ------- | ------------------------------------------------------------------------------------ |
| `id`          | `id`          | text | yes     | OAuth client ID, which is no number                                                  |
| `scopes`      | `scopes`      | list | yes     | The scopes the client may give its tokens                                            |
| `tags`        | `tags`        | list | yes     | The tags the client may give its tokens                                              |
| `description` | `description` | text | yes     | What the client is for                                                               |
| `created`     | `created`     | time | yes     | When the client was made                                                             |
| `state`       | `state`       | text | no      | valid or revoked; the list shows only state=valid, `--all` every row and this column |

### headscale api oauth-clients get

Show the stored details of one OAuth client, in any state, with every column of api oauth-clients list. A client is named by its ID only. It never shows the secret: the server keeps only a hash of it.

With `-o` json the command prints the client as the API gives it, with who made it (createdBy), when it was revoked and when its record is removed.

#### Usage { #headscale-api-oauth-clients-get-usage }

```text
headscale api oauth-clients get <client> [flags]
```

`<client>` is the ID of the client.

#### Examples { #headscale-api-oauth-clients-get-examples }

```shell
headscale api oauth-clients get c9f2aa000001
headscale api oauth-clients get c9f2aa000001 -o json
```

#### Flags { #headscale-api-oauth-clients-get-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale api oauth-clients create

Create an OAuth client: an ID and a secret that a program trades at POST /api/v2/oauth/token for short-lived access tokens, with the scopes and the tags of the client. Scopes are required; the scopes devices:core and `auth_keys` need at least one tag. A tag must be in tagOwners of the policy.

An OAuth client has no expiry. It works until it is deleted.

The secret is printed on stdout, alone, so a script can capture it:

```text
SECRET=$(headscale api oauth-clients create devices:core --tags tag:ci)
```

The client ID, its scopes and its tags go to stderr. This is the only time the secret is shown: the server keeps only a hash of it. An OAuth access token makes a client with only scopes it holds and tags it owns.

With `-o` json the command prints the new client as the API gives it, the secret in the field key.

#### Usage { #headscale-api-oauth-clients-create-usage }

```text
headscale api oauth-clients create <scopes> [flags]
```

`<scopes>` are the scopes the client may give its tokens, comma separated, such as `devices:core,auth_keys`; devices:core and `auth_keys` need `--tags`.

#### Examples { #headscale-api-oauth-clients-create-examples }

```shell
headscale api oauth-clients create devices:core:read
headscale api oauth-clients create devices:core,auth_keys --tags tag:ci
headscale api oauth-clients create devices:core --tags tag:ci -d "CI"
headscale api oauth-clients create devices:core --tags tag:ci -o json | jq -r '.id, .key'
```

#### Flags { #headscale-api-oauth-clients-create-flags }

| Flag            | Short | Value  | Default | Description                                                                                     |
| --------------- | ----- | ------ | ------- | ----------------------------------------------------------------------------------------------- |
| `--tags`        |       | string |         | The tags the client may give its tokens, comma separated, each named in tagOwners of the policy |
| `--description` | `-d`  | string |         | What the client is for, shown by list and get                                                   |
| `--output`      | `-o`  | string |         | Output format: json (the API object)                                                            |
| `--config`      | `-c`  | string |         | Config file                                                                                     |

### headscale api oauth-clients delete

Revoke an OAuth client: it stops working at once, and every access token it gave is refused from its next request. The command asks first, and names the client with its description; `--force` does not ask. When the CLI calls with a token of the client, the question says so, and so does the error when no terminal can answer.

The record stays, in the state revoked, so that list `--all` and get show what was stopped. The server removes it after the retention time, `credentials.revoked_retention`; a retention of 0 keeps it. Deleting a revoked client succeeds and changes nothing, and does not ask.

With `-o` json the command prints the revoked client as the API gives it, with removal, the time its record is removed; nothing when that read fails.

#### Usage { #headscale-api-oauth-clients-delete-usage }

```text
headscale api oauth-clients delete <client> [flags]
```

`<client>` is the ID of the client.

Aliases: `rm`

#### Examples { #headscale-api-oauth-clients-delete-examples }

```shell
headscale api oauth-clients delete c9f2aa000001
headscale api oauth-clients rm c9f2aa000001 --force
headscale api oauth-clients delete c9f2aa000001 --force -o json | jq -r .removal
```

#### Flags { #headscale-api-oauth-clients-delete-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |
| `--force`  |       |        |         | Do not ask                           |

### headscale policy get

Print the policy in force exactly as it is stored, comments, tabs and line ends included, so that policy get `>` file and policy set file give the same policy back. In file mode it is the file the server last took. With none in force it prints nothing, and says so on stderr.

With `-o` json the command prints the policy object of the API: policy, updated, mode and path.

With `--bypass-server-and-access-database-directly` the command does not talk to the server: it reads the policy the server would start with, from the database (or the policy file in file mode) that the config names. It needs the server's full config, and asks first, since the server must be stopped; `--force` answers.

#### Usage { #headscale-policy-get-usage }

```text
headscale policy get [flags]
```

#### Examples { #headscale-policy-get-examples }

```shell
headscale policy get > policy.hujson
headscale policy get -o json | jq -r .updated
headscale policy get --bypass-server-and-access-database-directly > p.hujson
```

#### Flags { #headscale-policy-get-flags }

| Flag                                           | Short | Value  | Default | Description                                                                                                 |
| ---------------------------------------------- | ----- | ------ | ------- | ----------------------------------------------------------------------------------------------------------- |
| `--bypass-server-and-access-database-directly` |       |        |         | Open the database of a stopped server, with no server: the rescue path when a policy keeps it from starting |
| `--output`                                     | `-o`  | string |         | Output format: json (the API object)                                                                        |
| `--config`                                     | `-c`  | string |         | Config file                                                                                                 |
| `--force`                                      |       |        |         | Do not ask                                                                                                  |

### headscale policy set

Replace the whole policy with a file, sent as it is. It does not ask: you hold the file, and the server refuses a policy that is not valid and keeps the one in force. A refusal names each problem and each failed test, at its line of the file. A file of `-` is read from stdin.

`--dry-run` runs every check of set against the users and nodes of the server, the tests of the policy included, and changes nothing. In file mode set is refused, and `--dry-run` still works.

With `-o` json the command prints the policy object of the API.

With `--bypass-server-and-access-database-directly` the command does not talk to the server: it runs the same checks against the users and nodes in the database that the config names, and stores the policy there. It needs the server's full config, and asks first, since the server must be stopped; `--force` answers, and stdin as the file needs it.

#### Usage { #headscale-policy-set-usage }

```text
headscale policy set <file> [flags]
```

`<file>` is the policy, HuJSON; `-` reads it from stdin.

#### Examples { #headscale-policy-set-examples }

```shell
headscale policy set policy.hujson
headscale policy set policy.hujson --dry-run
generate-policy.sh | headscale policy set -
headscale policy set p.hujson --dry-run --bypass-server-and-access-database-directly
headscale policy set p.hujson --bypass-server-and-access-database-directly
```

#### Flags { #headscale-policy-set-flags }

| Flag                                           | Short | Value  | Default | Description                                                                                                 |
| ---------------------------------------------- | ----- | ------ | ------- | ----------------------------------------------------------------------------------------------------------- |
| `--dry-run`                                    |       |        |         | Run every check of set against the users and nodes, and change nothing                                      |
| `--bypass-server-and-access-database-directly` |       |        |         | Open the database of a stopped server, with no server: the rescue path when a policy keeps it from starting |
| `--output`                                     | `-o`  | string |         | Output format: json (the API object)                                                                        |
| `--config`                                     | `-c`  | string |         | Config file                                                                                                 |
| `--force`                                      |       |        |         | Do not ask                                                                                                  |

### headscale policy reload

Ask the server to read the policy again from where it is kept, the policy file or the database, and put it in force. The server reads the file by itself when it is saved; reload is for knowing at once whether it took it. A policy it refuses leaves the one in force, and the refusal names each problem at its line.

With `-o` json the command prints the policy object of the API, as it is in force now.

#### Usage { #headscale-policy-reload-usage }

```text
headscale policy reload [flags]
```

#### Examples { #headscale-policy-reload-examples }

```shell
headscale policy reload
```

#### Flags { #headscale-policy-reload-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale debug health

Ask the running server whether it is healthy.

It prints healthy and exits 0, or prints the reasons on stderr and exits 1. A container healthcheck relies on the exit code.

A warning is something an admin should know that does not stop the server, such as a node whose stored data is not valid. Each warning is printed on stderr, a warning about nodes with the nodes list command that shows them, and the command still exits 0, so a healthcheck does not restart the server over one.

With `-o` json the command prints the answer of GET /health, warnings included, and writes no warning on stderr.

#### Usage { #headscale-debug-health-usage }

```text
headscale debug health [flags]
```

#### Examples { #headscale-debug-health-examples }

```shell
headscale debug health
headscale debug health -o json
```

#### Flags { #headscale-debug-health-flags }

| Flag       | Short | Value  | Default | Description                          |
| ---------- | ----- | ------ | ------- | ------------------------------------ |
| `--output` | `-o`  | string |         | Output format: json (the API object) |
| `--config` | `-c`  | string |         | Config file                          |

### headscale debug create-node

Make a registration that waits under the auth ID given with `--key`, as a node that wants to join would. auth register answers it with a user; the node never connects. It is a test tool: it is unstable, and it prints one fixed sentence, with no `-o` json.

The auth ID is yours: hskey-authreq- and 24 lower-case hex digits. The command does not print it back, and the help shows an ID it holds as `hskey-authreq-***`, so keep it for auth register:

```text
id="hskey-authreq-$(openssl rand -hex 12)"
headscale debug create-node --name fake-1 --key "$id"
headscale auth register "$id" alice
```

#### Usage { #headscale-debug-create-node-usage }

```text
headscale debug create-node [flags]
```

#### Examples { #headscale-debug-create-node-examples }

```shell
headscale debug create-node --name fake-1 --key "$id"
headscale debug create-node --name fake-2 --key "$id" --route 10.0.0.0/8,192.168.0.0/24
```

#### Flags { #headscale-debug-create-node-flags }

| Flag       | Short | Value  | Default | Description                                                       |
| ---------- | ----- | ------ | ------- | ----------------------------------------------------------------- |
| `--name`   |       | string |         | The hostname of the made-up node; required                        |
| `--key`    |       | string |         | The auth ID it waits under, hskey-authreq- and the rest; required |
| `--route`  |       | string |         | Routes it advertises once it is registered, comma separated       |
| `--config` | `-c`  | string |         | Config file                                                       |

### headscale debug mockoidc

Run a mock OpenID Connect server until it gets SIGINT or SIGTERM. It is a test tool for the integration tests: unstable, and outside the rules of the rest of the CLI.

It reads no headscale config. The environment sets it up: `MOCKOIDC_ADDR` and `MOCKOIDC_PORT` where it listens, `MOCKOIDC_CLIENT_ID` and `MOCKOIDC_CLIENT_SECRET`, `MOCKOIDC_USERS` (a JSON list of users, served in order), and `MOCKOIDC_ACCESS_TTL` (a Go duration, with a default when unset).

#### Usage { #headscale-debug-mockoidc-usage }

```text
headscale debug mockoidc [flags]
```

#### Examples { #headscale-debug-mockoidc-examples }

```shell
MOCKOIDC_ADDR=127.0.0.1 MOCKOIDC_PORT=10000 MOCKOIDC_CLIENT_ID=superclient MOCKOIDC_CLIENT_SECRET=supersecret MOCKOIDC_USERS='[]' headscale debug mockoidc
```
