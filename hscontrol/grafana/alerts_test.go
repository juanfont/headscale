package grafana

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var metricName = regexp.MustCompile(`([a-zA-Z_:][a-zA-Z0-9_:]*)\{`)

func metricsIn(expr string) []string {
	matches := metricName.FindAllStringSubmatch(expr, -1)

	names := make([]string, 0, len(matches))
	for _, m := range matches {
		names = append(names, m[1])
	}

	return names
}

type jsonPanel struct {
	Title   string                  `json:"title"`
	Targets []struct{ Expr string } `json:"targets"`
	Panels  []jsonPanel             `json:"panels"`
}

// chartedBy is the metrics every panel queries, by panel title.
func chartedBy(t *testing.T) map[string][]string {
	t.Helper()

	b, err := JSON()
	require.NoError(t, err)

	var d struct {
		Panels []jsonPanel `json:"panels"`
	}
	require.NoError(t, json.Unmarshal(b, &d))

	out := map[string][]string{}

	var walk func([]jsonPanel)

	walk = func(ps []jsonPanel) {
		for _, p := range ps {
			for _, tg := range p.Targets {
				out[p.Title] = append(out[p.Title], metricsIn(tg.Expr)...)
			}

			walk(p.Panels)
		}
	}
	walk(d.Panels)

	return out
}

// Whoever is paged opens the panel the alert names and sees what fired.
func TestAlertsNameAPanelThatChartsThem(t *testing.T) {
	charted := chartedBy(t)

	for _, r := range Rules("headscale") {
		if r.Panel == "" {
			continue
		}

		metrics, ok := charted[r.Panel]
		require.True(t, ok, "%s names panel %q, which does not exist", r.Alert, r.Panel)

		for _, m := range metricsIn(r.Expr) {
			require.Contains(
				t,
				metrics,
				m,
				"%s watches %s, which panel %q does not chart",
				r.Alert,
				m,
				r.Panel,
			)
		}
	}
}

// Unscoped, another job's series would answer for this one.
func TestAlertsSelectTheirJob(t *testing.T) {
	names := map[string]bool{}

	for _, r := range Rules("hs-beta") {
		require.NotContains(t, r.Expr, "$", r.Alert)
		require.True(
			t,
			strings.HasPrefix(r.Alert, "Headscale"),
			"%s: the Alerts panel finds rules by the Headscale prefix",
			r.Alert,
		)
		require.False(t, names[r.Alert], "%s twice", r.Alert)
		names[r.Alert] = true

		metrics := metricsIn(r.Expr)
		require.NotEmpty(t, metrics, r.Alert)
		require.Equal(
			t,
			len(metrics),
			strings.Count(r.Expr, `{job="hs-beta"`),
			"%s has a selector without its job: %s",
			r.Alert,
			r.Expr,
		)
	}
}

func TestRulesNeedAJob(t *testing.T) {
	_, err := RulesYAML("")
	require.ErrorIs(t, err, ErrNoJob)
}
