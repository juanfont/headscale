package grafana

import (
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"
)

// Limits shared by the alert rules and the panels that chart them.
const (
	// Seconds a node store write may wait in a queue that never empties.
	// Above tuning.node_store_batch_timeout, which a healthy write waits.
	writeWaitLimit = 2
	// Open file descriptors over the limit.
	fdLimit = 0.8
	// CPU used over GOMAXPROCS.
	cpuLimit = 0.8
	// Seconds a change may take to reach a node; a bucket bound of
	// headscale_node_update_delay_seconds.
	updateDelayLimit = 5
	// Share of updates that may take longer than updateDelayLimit: p95.
	slowUpdateLimit = 0.05
	// Seconds the oldest undelivered change may wait. Far above any
	// healthy delay: a client that stops draining is dropped in seconds.
	stalledLimit = 60
	// Share of requests or logins Headscale may fail.
	serverErrorLimit = 0.05
)

// alertWin replaces the dashboard's rate window: a rule has no step to
// follow.
const alertWin = "[5m]"

// Rule is a Prometheus alerting rule. Panel is the title of the panel
// that charts what the rule watches, if one does.
type Rule struct {
	Alert       string            `yaml:"alert"`
	Expr        string            `yaml:"expr"`
	For         string            `yaml:"for,omitempty"`
	Labels      map[string]string `yaml:"labels"`
	Annotations map[string]string `yaml:"annotations"`
	Panel       string            `yaml:"-"`
}

func about(summary, description string) map[string]string {
	return map[string]string{"summary": summary, "description": description}
}

var (
	warning  = map[string]string{"severity": "warning"}
	critical = map[string]string{"severity": "critical"}
)

// rules are written with the dashboard's selector; Rules binds them to
// one scrape job.
var rules = []Rule{
	{
		Alert:  "HeadscaleDown",
		Expr:   metric("up") + " == 0",
		For:    "5m",
		Labels: critical,
		Annotations: about(
			"Prometheus cannot scrape Headscale on {{ $labels.instance }}",
			"The process is down or metrics_listen_addr is unreachable. "+
				"Every other Headscale alert is blind until it is back.",
		),
	},
	{
		// A target that is gone has no up series to compare with 0.
		Alert:  "HeadscaleMissing",
		Expr:   "absent(" + metric("up") + ")",
		For:    "5m",
		Labels: critical,
		Annotations: about(
			"Prometheus scrapes no Headscale in the job {{ $labels.job }}",
			"Every other Headscale alert is blind. The scrape job was removed "+
				"or finds no target, or the rules were generated for the "+
				"wrong --job.",
		),
	},
	{
		Alert: "HeadscaleUpdatesStalled",
		Expr: metric(
			"headscale_node_update_oldest_waiting_seconds",
		) + " > " + num(
			stalledLimit,
		),
		For:    "5m",
		Labels: critical,
		Annotations: about(
			"A node on {{ $labels.instance }} has waited {{ $value | humanizeDuration }} for a change",
			"Changes stop reaching connected nodes: new devices, routes and "+
				"policy changes do not arrive. Update delay shows nothing "+
				"then, as nothing is delivered. Look for a stuck worker in "+
				"the goroutine dump at /debug/pprof/goroutine.",
		),
		Panel: "Update delay",
	},
	{
		Alert: "HeadscaleUpdatesSlow",
		Expr: "1 - " + share(
			rate(
				"job, instance",
				"headscale_node_update_delay_seconds_bucket",
				`le=~"`+num(updateDelayLimit)+`|`+num(updateDelayLimit)+`.0"`,
			),
			rate(
				"job, instance",
				"headscale_node_update_delay_seconds_bucket",
				`le="+Inf"`,
			),
		) + " > " + num(slowUpdateLimit),
		For:    "10m",
		Labels: warning,
		Annotations: about(
			"{{ $value | humanizePercentage }} of updates on {{ $labels.instance }} take over "+
				num(
					updateDelayLimit,
				)+"s",
			"New devices, routes and policy changes reach nodes late. All "+
				"nodes slow: look for a full CPU, a write backlog or a slow "+
				"map build. A few: clients on slow links draining their "+
				"streams.",
		),
		Panel: "Update delay",
	},
	{
		Alert: "HeadscaleServerErrors",
		Expr: apiErrors("job, instance") + " > " + num(serverErrorLimit) +
			" and " + sumBy("job, instance", "increase("+
			metric("http_requests_total", served, serverError)+"[10m])") + " >= 5",
		For:    "10m",
		Labels: warning,
		Annotations: about(
			"Headscale on {{ $labels.instance }} fails {{ $value | humanizePercentage }} of HTTP requests",
			"Requests are answered 5xx. Each one has an error line in the "+
				"log with its request ID; Errors by endpoint names the route.",
		),
		Panel: "API errors",
	},
	{
		Alert: "HeadscaleLoginErrors",
		Expr: loginErrors("job, instance") + " > " + num(serverErrorLimit) +
			" and " + sumBy("job, instance", "increase("+
			metric(
				"headscale_register_requests_total",
				`result="error"`,
			)+"[15m])") + " >= 3",
		For:    "10m",
		Labels: warning,
		Annotations: about(
			"Headscale on {{ $labels.instance }} fails {{ $value | humanizePercentage }} of logins",
			"Logins, auth keys or key refreshes fail inside Headscale, often "+
				"the database. The client sees an error; the log has the cause.",
		),
		Panel: "API errors",
	},
	{
		// The node only sees its login time out, so these are missing from
		// headscale_register_requests_total.
		Alert: "HeadscaleOIDCErrors",
		Expr: sumBy("job, instance", "increase("+
			metric(
				"http_requests_total",
				`endpoint="GET /oidc/callback"`,
				serverError,
			)+"[15m])") + " >= 3",
		For:    "10m",
		Labels: warning,
		Annotations: about(
			"OIDC logins fail on {{ $labels.instance }}",
			"Users come back from the OIDC provider, but Headscale cannot "+
				"finish their login: the provider does not answer or refuses "+
				"the client ID and secret, or the user cannot be saved. The "+
				"log has the cause.",
		),
		Panel: "Errors by endpoint",
	},
	{
		Alert:  "HeadscaleWritesSlow",
		Expr:   writeWait + " > " + num(writeWaitLimit),
		For:    "10m",
		Labels: warning,
		Annotations: about(
			"Node store writes on {{ $labels.instance }} wait {{ $value | humanizeDuration }}",
			"Logins and node changes wait for the in-memory node store, which "+
				"rebuilds its snapshot for each batch of writes. Look for a "+
				"full CPU or a slow snapshot build in Write path time; +Inf "+
				"is a store that applies nothing, so take the goroutine dump "+
				"at /debug/pprof/goroutine.",
		),
		Panel: "Write backlog",
	},
	{
		Alert:  "HeadscaleFileDescriptors",
		Expr:   fdShare + " > " + num(fdLimit),
		For:    "15m",
		Labels: warning,
		Annotations: about(
			"Headscale on {{ $labels.instance }} uses {{ $value | humanizePercentage }} of its file descriptors",
			"Every connected node holds a descriptor; at the limit new nodes cannot connect. Raise LimitNOFILE.",
		),
		Panel: "File descriptors",
	},
	{
		Alert:  "HeadscaleCPUSaturated",
		Expr:   cpuShare + " > " + num(cpuLimit),
		For:    "15m",
		Labels: warning,
		Annotations: about(
			"Headscale on {{ $labels.instance }} uses {{ $value | humanizePercentage }} of GOMAXPROCS",
			"Headscale is near the CPU it may use; updates and requests wait. "+
				"Give it more CPU.",
		),
		Panel: "CPU",
	},
}

func num(f float64) string {
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// Rules is the alerting rules for one scrape job. Every selector names
// the job: another job's series must not answer for this one. The rules
// are copies; changing one changes no other.
func Rules(job string) []Rule {
	out := make([]Rule, len(rules))
	for i, r := range rules {
		r.Labels = maps.Clone(r.Labels)
		r.Annotations = maps.Clone(r.Annotations)

		// The description names the panel, so the one paged knows where
		// to look.
		if r.Panel != "" {
			r.Annotations["description"] += ` Dashboard: "` + r.Panel + `".`
		}

		r.Expr = strings.NewReplacer(
			sel,
			"job="+strconv.Quote(job),
			rateWin,
			alertWin,
		).Replace(r.Expr)
		out[i] = r
	}

	return out
}

// ErrNoJob is a rule file asked for without a job: every selector would
// match nothing, and no rule could fire.
var ErrNoJob = errors.New("the scrape job must not be empty")

// RulesYAML is a Prometheus rule file with the rules for one scrape job.
func RulesYAML(job string) ([]byte, error) {
	if job == "" {
		return nil, ErrNoJob
	}

	type group struct {
		Name  string `yaml:"name"`
		Rules []Rule `yaml:"rules"`
	}

	// One line per expression, as written: a folded one is hard to read.
	b, err := yaml.Dump(
		map[string][]group{"groups": {{Name: "headscale", Rules: Rules(job)}}},
		yaml.WithIndent(2),
		yaml.WithLineWidth(-1),
	)
	if err != nil {
		return nil, fmt.Errorf("marshalling rules: %w", err)
	}

	return b, nil
}
