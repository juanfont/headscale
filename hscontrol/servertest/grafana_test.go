package servertest_test

import (
	"encoding/json"
	"net/http"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/grafana"
	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

// A panel on a metric no server exports is empty forever, and an alert on
// one never fires, and nothing else notices: this is the check that the
// dashboard and the alert rules track the code.
func TestGrafanaDashboardMetricsExist(t *testing.T) {
	h := servertest.NewHarness(t, 2)
	h.WaitForMeshComplete(t, 10*time.Second)
	requireConnected(t, 2)
	h.Client(1).Disconnect(t)
	requireConnected(t, 1)

	// A map stream is counted only when it ends; this request ends at once.
	require.NoError(t, h.Client(0).Direct().SendUpdate(t.Context()))

	// Not configured here, but refused on the route a latency query leaves out.
	require.Error(t, h.Client(0).Direct().SetDNS(
		t.Context(),
		&tailcfg.SetDNSRequest{Name: "_acme-challenge.x", Type: "TXT", Value: "x"},
	))

	inMemory := &http.Client{
		Transport: &http.Transport{DialContext: h.Server.MemNet().Dial},
	}

	for _, probe := range []string{"/health", "/ready"} {
		req, err := http.NewRequestWithContext(
			t.Context(),
			http.MethodGet,
			h.Server.URL+probe,
			nil,
		)
		require.NoError(t, err)

		resp, err := inMemory.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
	}

	// Exported only after events this harness does not cause.
	eventOnly := map[string]string{
		"up":     "made by Prometheus, not exported",
		"ALERTS": "made by Prometheus from the alert rules",
		"headscale_mapresponse_sent_total": "first keepalive after " +
			"50 idle seconds",
		"headscale_ha_health_updates_total": "HA route health probes",
		"headscale_mapper_changes_dropped_total": "a change for a node " +
			"with no session, timing dependent",
		"headscale_mapresponse_endpoint_updates_total": "an endpoint " +
			"change on a lite map request",
	}

	b, err := grafana.JSON()
	require.NoError(t, err)

	rs := grafana.Rules("headscale")

	rules := make([]string, 0, len(rs))
	for _, r := range rs {
		rules = append(rules, r.Expr)
	}

	used := dashboardMetrics(t, b, rules...)
	require.NotEmpty(t, used)

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		families, err := prometheus.DefaultGatherer.Gather()
		require.NoError(c, err)

		exported := map[string]bool{}
		endpoints := map[string]bool{}
		bounds := map[float64]bool{}

		for _, f := range families {
			exported[f.GetName()] = true

			for _, m := range f.GetMetric() {
				for _, l := range m.GetLabel() {
					if f.GetName() == "http_requests_total" && l.GetName() == "endpoint" {
						endpoints[l.GetValue()] = true
					}
				}

				if f.GetName() == "headscale_node_update_delay_seconds" {
					for _, b := range m.GetHistogram().GetBucket() {
						bounds[b.GetUpperBound()] = true
					}
				}
			}
		}

		// A route or bucket renamed in the server leaves these selectors
		// without a match, which the metric names do not show.
		for _, e := range selectedEndpoints(t, b, rules...) {
			assert.Contains(c, endpoints, e, "a query selects a route nothing serves")
		}

		assert.Contains(c, bounds, 5.0, "HeadscaleUpdatesSlow reads this bucket")

		for name := range used {
			// The Host row reads node_exporter, a separate target. The
			// process collector exports all its metrics only on Linux.
			if _, ok := eventOnly[name]; ok || strings.HasPrefix(name, "node_") ||
				runtime.GOOS != "linux" && strings.HasPrefix(name, "process_") {
				continue
			}

			assert.True(
				c,
				exported[name] || exported[histogram(name)],
				"the dashboard or a rule queries %s, "+
					"which no server exports",
				name,
			)
		}
	}, 10*time.Second, 100*time.Millisecond)

	for name := range eventOnly {
		require.True(
			t,
			used[name],
			"%s is no longer on the dashboard or in a rule: "+
				"drop it from eventOnly",
			name,
		)
	}
}

func requireConnected(t *testing.T, want float64) {
	t.Helper()

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		families, err := prometheus.DefaultGatherer.Gather()
		require.NoError(c, err)

		for _, f := range families {
			if f.GetName() == "headscale_nodes_connected" {
				assert.InDelta(c, want, f.GetMetric()[0].GetGauge().GetValue(), 0)
			}
		}
	}, 10*time.Second, 50*time.Millisecond)
}

// selectedEndpoints is every route a query names in full. Left out are
// patterns, and the WebSocket upgrade of browser clients, which this harness
// has none of.
func selectedEndpoints(t *testing.T, b []byte, extra ...string) []string {
	t.Helper()

	selector := regexp.MustCompile(`endpoint(?:=|!=|=~|!~)"([^"]*)"`)

	var out []string

	for _, e := range expressions(t, b, extra...) {
		for _, m := range selector.FindAllStringSubmatch(e, -1) {
			for route := range strings.SplitSeq(m[1], "|") {
				if route != "GET /ts2021" && !strings.Contains(route, "*") {
					out = append(out, route)
				}
			}
		}
	}

	require.NotEmpty(t, out)

	return out
}

// histogram is the family of a histogram's series.
func histogram(series string) string {
	for _, suffix := range []string{"_bucket", "_sum", "_count"} {
		if family, ok := strings.CutSuffix(series, suffix); ok {
			return family
		}
	}

	return series
}

// expressions is every query of the dashboard b, those of its dropdowns
// included, and extra.
func expressions(t *testing.T, b []byte, extra ...string) []string {
	t.Helper()

	exprs := slices.Clone(extra)

	var walk func(any)

	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, e := range v {
				s, ok := e.(string)
				if ok &&
					(k == "expr" || k == "query" && strings.HasPrefix(s, "label_values(")) {
					exprs = append(exprs, s)
				}

				walk(e)
			}
		case []any:
			for _, e := range v {
				walk(e)
			}
		}
	}

	var d any
	require.NoError(t, json.Unmarshal(b, &d))
	walk(d)

	return exprs
}

// dashboardMetrics is every metric family a query of the dashboard, or
// one of the extra expressions, reads.
func dashboardMetrics(t *testing.T, b []byte, extra ...string) map[string]bool {
	t.Helper()

	// Every query in the generator writes its metric with a selector, or
	// picks several by __name__.
	name := regexp.MustCompile(`([a-zA-Z_:][a-zA-Z0-9_:]*)\{|__name__=~"([^"]*)"`)
	used := map[string]bool{}

	for _, e := range expressions(t, b, extra...) {
		for _, m := range name.FindAllStringSubmatch(e, -1) {
			for metric := range strings.SplitSeq(m[1]+m[2], "|") {
				used[metric] = true
			}
		}
	}

	return used
}
