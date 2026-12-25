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
	// Seconds a node store write may take on average. Above
	// tuning.node_store_batch_timeout, which a healthy write waits.
	writeTimeLimit = 2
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
	// healthy delay. A client that stops draining is dropped in seconds; one
	// that drains slower than changes come is not.
	stalledLimit = 60
	// Share of requests or logins Headscale may fail.
	serverErrorLimit = 0.05
)

// alertWin replaces the dashboard's rate window: a rule has no step to
// follow.
const alertWin = "[5m]"

// errorWin is the window of the rules that count errors, for the share and
// the count alike. Long, so that a quiet server's rare failures add up. The
// rules have no hold: it would start over whenever the count drops.
const errorWin = "[30m]"

// errorCount is how many errors a counter saw in the window. increase guesses
// beyond the samples, by up to 1.1 of their mean distance at each end. With ten
// samples that is less than a quarter more, so four errors never read as five,
// nor two as three.
func errorCount(by, name string, matchers ...string) string {
	series := metric(name, matchers...) + rateWin

	return sumBy(
		by,
		"increase("+series+") and count_over_time("+series+") >= 10",
	)
}

// over is expr with win for its rate window.
func over(win, expr string) string {
	return strings.ReplaceAll(expr, rateWin, win)
}

const health = `endpoint="GET /health"`

var oldestWaiting = metric("headscale_node_update_oldest_waiting_seconds")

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
		// A target that is gone has no up to compare with 0. One that is up
		// without a metric of Headscale's is a wrong job, or a version these
		// rules do not know: every other rule would stay silent.
		Alert: "HeadscaleMissing",
		Expr: "absent(" + metric("up") + ") or " + metric("up") +
			" == 1 unless on (job, instance) " + oldestWaiting,
		For:    "5m",
		Labels: critical,
		Annotations: about(
			"Prometheus gets no Headscale metrics from {{ $labels.job }} {{ $labels.instance }}",
			"Every other Headscale alert is blind there. The scrape job is "+
				"gone or finds no target, or the rules were generated for "+
				"another --job or another version of Headscale.",
		),
	},
	{
		// up says nothing of the database: the metrics listener answers
		// without it.
		Alert: "HeadscaleUnhealthy",
		Expr: share(
			rate(
				"job, instance",
				"http_requests_total",
				health,
				answered,
				`status=~"5.."`,
			),
			rate("job, instance", "http_requests_total", health, answered),
		) + " > 0.5",
		For:    "5m",
		Labels: critical,
		Annotations: about(
			"Headscale on {{ $labels.instance }} fails its health check",
			"Headscale cannot reach its database: logins and changes fail. "+
				"Seen only when something probes /health.",
		),
		Panel: "Errors by endpoint",
	},
	{
		// Deliveries, not finished bundles: a node that takes changes slower
		// than they come may never finish one.
		Alert: "HeadscaleUpdatesStalled",
		Expr: oldestWaiting + " > " + num(stalledLimit) + " and on (job, instance) " +
			rate("job, instance", "headscale_mapresponse_delivered_total") + " == 0",
		For:    "5m",
		Labels: critical,
		Annotations: about(
			"No node on {{ $labels.instance }} gets changes; one has waited {{ $value | humanizeDuration }}",
			"New devices, routes and policy changes do not arrive. Look for a "+
				"stuck worker in the goroutine dump at /debug/pprof/goroutine.",
		),
		Panel: "Update delay",
	},
	{
		Alert:  "HeadscaleNodeWaiting",
		Expr:   oldestWaiting + " > " + num(stalledLimit),
		For:    "5m",
		Labels: warning,
		Annotations: about(
			"A node on {{ $labels.instance }} has waited {{ $value | humanizeDuration }} for a change",
			"At least one connected node is behind. Often its own link: it "+
				"takes changes slower than they come. If it stays, look for a "+
				"stuck worker in the goroutine dump at /debug/pprof/goroutine.",
		),
		Panel: "Update delay",
	},
	{
		// The fast share, so that without the bucket there is no answer, not
		// "all slow".
		Alert: "HeadscaleUpdatesSlow",
		Expr: rounded(rate(
			"job, instance",
			"headscale_node_update_delay_seconds_bucket",
			`le=~"`+num(updateDelayLimit)+`|`+num(updateDelayLimit)+`.0"`,
		)+" / "+rate(
			"job, instance",
			"headscale_node_update_delay_seconds_bucket",
			`le="+Inf"`,
		)) + " < " + num(1-slowUpdateLimit),
		For:    "10m",
		Labels: warning,
		Annotations: about(
			"Only {{ $value | humanizePercentage }} of updates on {{ $labels.instance }} arrive within "+
				num(
					updateDelayLimit,
				)+"s",
			"New devices, routes and policy changes reach nodes late. All "+
				"nodes slow: look for a full CPU, slow writes or a slow map "+
				"build. A few: clients on slow links draining their streams.",
		),
		Panel: "Update delay",
	},
	{
		Alert: "HeadscaleServerErrors",
		Expr: over(
			errorWin,
			rounded(apiErrors("job, instance"))+" > "+num(serverErrorLimit)+
				" and "+errorCount(
				"job, instance",
				"http_requests_total",
				served,
				answered,
				serverError,
			)+" >= 5",
		),
		Labels: warning,
		Annotations: about(
			"Headscale on {{ $labels.instance }} fails {{ $value | humanizePercentage }} of HTTP requests",
			"Requests are answered 5xx. Errors by endpoint names the route; "+
				"the request log, at level info, has path, status and request ID.",
		),
		Panel: "API errors",
	},
	{
		// Per kind: key refreshes, the bulk, would hide that every new
		// login fails.
		Alert: "HeadscaleLoginErrors",
		Expr: over(errorWin, rounded(loginErrors("job, instance, kind"))+" > "+
			num(serverErrorLimit)+" and "+errorCount(
			"job, instance, kind",
			"headscale_register_requests_total",
			`result="error"`,
		)+" >= 3"),
		Labels: warning,
		Annotations: about(
			"Headscale on {{ $labels.instance }} fails {{ $value | humanizePercentage }} of {{ $labels.kind }} requests",
			"Logins, auth keys or key refreshes fail inside Headscale, often "+
				"the database. The client sees an error; the log has the cause.",
		),
		Panel: "API errors",
	},
	{
		// The node only sees its login time out, so these are missing from
		// headscale_register_requests_total.
		Alert: "HeadscaleOIDCErrors",
		Expr: over(errorWin, errorCount(
			"job, instance",
			"headscale_oidc_login_errors_total",
		)+" >= 3"),
		Labels: warning,
		Annotations: about(
			"OIDC logins fail on {{ $labels.instance }}",
			"Headscale cannot finish logins in the browser: the provider does not answer, refuses "+
				"the client ID and secret or sends a bad token, or the user or "+
				"node cannot be saved. Or too many logins wait at once. The "+
				"log has the cause.",
		),
		Panel: "Logins",
	},
	{
		Alert: "HeadscaleWritesStuck",
		Expr: "min_over_time(" + metric("headscale_nodestore_queue_depth") + rateWin +
			") > 0 and rate(" + metric("headscale_nodestore_batch_size_count") +
			rateWin + ") == 0",
		For:    "5m",
		Labels: critical,
		Annotations: about(
			"The node store on {{ $labels.instance }} applies no writes",
			"Logins and node changes hang. Take the goroutine dump at "+
				"/debug/pprof/goroutine, then restart Headscale.",
		),
		Panel: "Queue and batch size",
	},
	{
		Alert:  "HeadscaleWritesSlow",
		Expr:   writeTime("job, instance") + " > " + num(writeTimeLimit),
		For:    "10m",
		Labels: warning,
		Annotations: about(
			"Node store writes on {{ $labels.instance }} take {{ $value | humanizeDuration }}",
			"Logins and node changes wait for the in-memory node store, which "+
				"rebuilds its snapshot for each batch of writes. Look for a "+
				"full CPU, or a slow snapshot build in Write path time. The "+
				"limit assumes the default tuning.node_store_batch_timeout.",
		),
		Panel: "Write time",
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

// rounded takes the float error off a share, which would fire a rule at its
// limit.
func rounded(share string) string {
	return "round(" + share + ", 0.000001)"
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
