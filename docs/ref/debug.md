# Debugging and troubleshooting

Headscale and Tailscale provide debug and introspection capabilities that can be helpful when things don't work as
expected. This page explains some debugging techniques to help pinpoint problems.

Please also have a look at [Tailscale's Troubleshooting guide](https://tailscale.com/docs/reference/troubleshooting). It
offers a many tips and suggestions to troubleshoot common issues.

## Tailscale

The Tailscale client itself offers many commands to introspect its state as well as the state of the network:

- [Check local network conditions](https://tailscale.com/docs/reference/tailscale-cli#netcheck): `tailscale netcheck`
- [Get the client status](https://tailscale.com/docs/reference/tailscale-cli#status): `tailscale status --json`
- [Get DNS status](https://tailscale.com/docs/reference/tailscale-cli#dns): `tailscale dns status --all`
- Client logs: `tailscale debug daemon-logs`
- Client netmap: `tailscale debug netmap`
- Test DERP connection: `tailscale debug derp headscale`
- And many more, see: `tailscale debug --help`

Many of the commands are helpful when trying to understand differences between Headscale and Tailscale SaaS.

## Headscale

### Application logging

The log levels `debug` and `trace` can be useful to get more information from Headscale.

```yaml hl_lines="3"
log:
  # Valid log levels: panic, fatal, error, warn, info, debug, trace
  level: debug
```

### Database logging

The database debug mode logs database queries: ordinary queries at level `debug`, queries slower than
`database.gorm.slow_threshold` at `warn` and failed queries at `error`. Enable it to see how Headscale interacts with its
database. Ordinary queries show only with the application log level set to either `debug` or `trace`.

```yaml hl_lines="3 7"
database:
  # Enable query logging. Ordinary queries need log.level "debug" or "trace".
  debug: false

log:
  # Valid log levels: panic, fatal, error, warn, info, debug, trace
  level: debug
```

### Metrics and debug endpoint

Headscale provides a metrics and debug endpoint. It allows to introspect different aspects such as:

- Information about the Go runtime, memory usage and statistics
- Connected nodes and pending registrations
- Active policy, filters and SSH policy
- Current DERPMap
- Prometheus metrics

!!! warning "Keep the metrics and debug endpoint private"

    The listen address and port can be configured with the `metrics_listen_addr` variable in the [configuration
    file](configuration.md). By default it listens on localhost, port 9090.

    Keep the metrics and debug endpoint private to your internal network and don't expose it to the Internet.

    The metrics and debug interface can be disabled completely by setting `metrics_listen_addr: null` in the
    [configuration file](configuration.md).

Query metrics via <http://localhost:9090/metrics> and get an overview of available debug information via
<http://localhost:9090/debug/>. Metrics may be queried from outside localhost but the debug interface is subject to
additional protection despite listening on all interfaces.

The debug interface accepts requests addressed to an IP literal, `localhost`, the host in `server_url`, or the hostname
in `metrics_listen_addr`. Hostnames are case-insensitive and may end in a dot. Other hostnames receive HTTP 403; use an
IP address or one of the accepted names. `dns.base_domain` does not add accepted hosts. This check covers all debug
paths, including statsviz. `/metrics` accepts any Host.

=== "Direct access"

    Access the debug interface directly on the server where Headscale is installed.

    ```console
    curl http://localhost:9090/debug/
    ```

=== "SSH port forwarding"

    Use SSH port forwarding to forward Headscale's metrics and debug port to your device.

    ```console
    ssh <HEADSCALE_SERVER> -L 9090:localhost:9090
    ```

    Access the debug interface on your device by opening <http://localhost:9090/debug/> in your web browser.

=== "Via debug key"

    The access control of the debug interface supports the use of a debug key. Traffic is accepted if the path to a
    debug key is set via the environment variable `TS_DEBUG_KEY_PATH` and the debug key sent as value for `debugkey`
    parameter with each request.

    ```console
    openssl rand -hex 32 | tee debugkey.txt
    export TS_DEBUG_KEY_PATH=debugkey.txt
    headscale serve
    ```

    Access the debug interface on your device by opening `http://<IP_OF_HEADSCALE>:9090/debug/?debugkey=<DEBUG_KEY>` in
    your web browser. The `debugkey` parameter must be sent with every request.

=== "Via debug IP address"

    The debug endpoint expects traffic from localhost. A different debug IP address may be configured by setting the
    `TS_ALLOW_DEBUG_IP` environment variable before starting Headscale. The debug IP address is ignored when the HTTP
    header `X-Forwarded-For` is present.

    ```console
    export TS_ALLOW_DEBUG_IP=192.168.0.10       # IP address of your device
    headscale serve
    ```

    Access the debug interface on your device by opening `http://<IP_OF_HEADSCALE>:9090/debug/` in your web browser.

### Grafana dashboard

Headscale makes a [Grafana](https://grafana.com) dashboard for its metrics. The top answers two questions: what do
users feel (how fast changes reach nodes, whether logins and the API work), and how much headroom is left (CPU, memory,
file descriptors, the time a write takes). Below it, the capacity row shows what each connected node costs, to size the server.
The rows further down are for finding why: map updates, sessions, HTTP, the node store, the process, the Go runtime and
the host, from [node_exporter](https://github.com/prometheus/node_exporter).

Metrics change between versions, so the dashboard comes from the `headscale` you run. There is no file to download:

```console
headscale generate grafana-dashboard > headscale.json
```

Put this command in the script that upgrades Headscale, so the dashboard follows every upgrade. It needs no server and
no configuration.

Import the file in Grafana (Dashboards → New → Import), or put it in a directory that Grafana provisions dashboards
from. It is in Grafana's classic JSON model.
Select the Prometheus data source, the job and the Headscale server at the top; with several servers in one Prometheus,
switch between them there. Each panel's info icon says what it shows and what to do when it looks wrong.

With Nix, the flake has the file as `packages.<system>.grafanaDashboards`:

```nix
services.grafana.provision.dashboards.settings.providers = [
  { options.path = inputs.headscale.packages.${pkgs.stdenv.hostPlatform.system}.grafanaDashboards; }
];
```

### Prometheus alert rules

Headscale also makes the alert rules that go with the dashboard. Most rules name the panel that charts what they watch.
The dashboard's Alerts panel shows the rules that fire. Give the scrape job of your Headscale servers:

```console
headscale generate prometheus-rules --job headscale > headscale.rules.yaml
```

Scrape at least every two minutes: the rules need several samples to count errors.

`HeadscaleMissing` fires when the job has no target, or a target is up without the metrics of this version. When only one of several servers leaves the job, as with
service discovery, no rule can tell whether you removed it on purpose. `HeadscaleUnhealthy` needs something that probes
`/health`, such as a load balancer, and waits at least two seconds for the answer.

When no node gets changes, `HeadscaleUpdatesStalled` (critical) and `HeadscaleNodeWaiting` (warning) fire together. To
get one message, let Alertmanager
[inhibit](https://prometheus.io/docs/alerting/latest/configuration/#inhibition-related-settings) the warning while the
critical alert fires for the same `job` and `instance`.

Load the file with `rule_files` in the Prometheus configuration. The rules for the job `headscale` are also
[here](prometheus-rules.yaml). With Nix, the flake makes the file for a job:

```nix
services.prometheus.ruleFiles = [
  (inputs.headscale.lib.prometheusRules { inherit pkgs; job = "headscale"; })
];
```
