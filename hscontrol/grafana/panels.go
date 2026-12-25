package grafana

import (
	"strings"

	"github.com/grafana/grafana-foundation-sdk/go/common"
	"github.com/grafana/grafana-foundation-sdk/go/dashboard"
	"github.com/grafana/grafana-foundation-sdk/go/heatmap"
	"github.com/grafana/grafana-foundation-sdk/go/prometheus"
	"github.com/grafana/grafana-foundation-sdk/go/stat"
	"github.com/grafana/grafana-foundation-sdk/go/timeseries"
)

// Template variables. Panels read "${datasource}" and filter every series
// on job and instance, so one dashboard serves any number of servers.
const (
	datasourceVar = "datasource"
	jobVar        = "job"
	instanceVar   = "instance"
	nodeVar       = "node"
)

// sel is the matcher every query carries: one server, matched exactly. A
// regex would let "hs.prod:9090" match "hs-prod:9090" too, and miss
// "[::1]:9090".
const sel = `job="$` + jobVar + `", instance="$` + instanceVar + `"`

// rateWin follows Grafana's step: a fixed window under-samples a zoomed-out
// range, which is when an incident is reviewed.
const rateWin = "[$__rate_interval]"

// metric is name filtered to the selected servers, plus any extra matchers.
func metric(name string, matchers ...string) string {
	return name + "{" + strings.Join(append([]string{sel}, matchers...), ", ") + "}"
}

// rate is the per-second rate of a counter, summed by the given labels.
func rate(by, name string, matchers ...string) string {
	return sumBy(by, "rate("+metric(name, matchers...)+rateWin+")")
}

// increase is how much a counter grew in the window, summed by the given
// labels.
func increase(by, name string, matchers ...string) string {
	return sumBy(by, "increase("+metric(name, matchers...)+rateWin+")")
}

func sumBy(by, expr string) string {
	if by == "" {
		return "sum(" + expr + ")"
	}

	return "sum by (" + by + ") (" + expr + ")"
}

// quantile is the q-quantile of a histogram, kept apart by the given labels.
func quantile(q, by, name string, matchers ...string) string {
	if by != "" {
		by += ", "
	}

	return "histogram_quantile(" + q + ", " +
		rate(by+"le", name+"_bucket", matchers...) + ")"
}

// mean is a histogram's average observation over the rate window.
func mean(by, name string, matchers ...string) string {
	return rate(by, name+"_sum", matchers...) + " / " +
		rate(by, name+"_count", matchers...)
}

func promDS() common.DataSourceRef {
	return common.DataSourceRef{
		Type: new("prometheus"),
		Uid:  new("${" + datasourceVar + "}"),
	}
}

// query is a range target. The legend is never left out: Grafana's
// fallback is the full label set, which nobody can read.
func query(expr, legend string) *prometheus.DataqueryBuilder {
	return prometheus.NewDataqueryBuilder().Expr(expr).LegendFormat(legend).Range()
}

// instant is a target for the value now. A tile on a range would show the
// last value seen in it: an alert resolved hours ago, or the CPU of a
// server that is gone.
func instant(expr, legend string) *prometheus.DataqueryBuilder {
	return prometheus.NewDataqueryBuilder().Expr(expr).LegendFormat(legend).Instant()
}

func legend() *common.VizLegendOptionsBuilder {
	return common.NewVizLegendOptionsBuilder().
		ShowLegend(true).
		Placement(common.LegendPlacementBottom).
		DisplayMode(common.LegendDisplayModeTable).
		Calcs([]string{"lastNotNull", "max", "mean"})
}

// graph is a half-width time series panel; unit is a units package id.
func graph(
	title, desc, unit string,
	targets ...*prometheus.DataqueryBuilder,
) *timeseries.PanelBuilder {
	p := timeseries.NewPanelBuilder().
		Title(title).
		Description(desc).
		Unit(unit).
		Datasource(promDS()).
		Span(12).
		Height(10).
		FillOpacity(10).
		LineWidth(1).
		Legend(legend()).
		Tooltip(common.NewVizTooltipOptionsBuilder().
			Mode(common.TooltipDisplayModeMulti).
			Sort(common.SortOrderDescending))
	for _, t := range targets {
		p = p.WithTarget(t)
	}

	return p
}

// stacked is a graph whose series add up to a whole worth reading.
func stacked(
	title, desc, unit string,
	targets ...*prometheus.DataqueryBuilder,
) *timeseries.PanelBuilder {
	return graph(title, desc, unit, targets...).
		FillOpacity(40).
		Stacking(common.NewStackingConfigBuilder().Mode(common.StackingModeNormal))
}

// limited draws the thresholds as dashed lines, so how close a series runs
// to trouble is visible without reading the axis.
func limited(
	p *timeseries.PanelBuilder,
	t *dashboard.ThresholdsConfigBuilder,
) *timeseries.PanelBuilder {
	return p.Thresholds(t).ThresholdsStyle(
		common.NewGraphThresholdsStyleConfigBuilder().
			Mode(common.GraphThresholdsStyleModeDashed),
	)
}

// tile is a headline number for the current state. Instant, so a tile
// answers "now" while the graphs in the rows below answer "since when".
func tile(title, desc, unit, expr string) *stat.PanelBuilder {
	return stat.NewPanelBuilder().
		Title(title).
		Description(desc).
		Unit(unit).
		Datasource(promDS()).
		Span(4).
		Height(4).
		ColorMode(common.BigValueColorModeBackground).
		GraphMode(common.BigValueGraphModeNone).
		TextMode(common.BigValueTextModeValue).
		ReduceOptions(common.NewReduceDataOptionsBuilder().Calcs([]string{"lastNotNull"})).
		NoValue("No data").
		Thresholds(neutral()).
		WithTarget(instant(expr, title))
}

func latencyHeatmap(title, desc, expr string) *heatmap.PanelBuilder {
	return heatmap.NewPanelBuilder().
		Title(title).
		Description(desc).
		Datasource(promDS()).
		Span(12).
		Height(10).
		Calculate(false).
		CellGap(1).
		Color(heatmap.NewHeatmapColorOptionsBuilder().
			Mode(heatmap.HeatmapColorModeScheme).
			Scheme("Oranges").
			Scale(heatmap.HeatmapColorScaleExponential).
			Exponent(0.5).
			Steps(64)).
		YAxis(heatmap.NewYAxisConfigBuilder().Unit("s")).
		RowsFrame(heatmap.NewRowsHeatmapOptionsBuilder().Layout(common.HeatmapCellLayoutLe)).
		ShowLegend().
		WithTarget(prometheus.NewDataqueryBuilder().
			Expr(expr).
			LegendFormat("{{le}}").
			Format(prometheus.PromQueryFormatHeatmap).
			Range())
}

func steps(base string, s ...dashboard.Threshold) *dashboard.ThresholdsConfigBuilder {
	return dashboard.NewThresholdsConfigBuilder().
		Mode(dashboard.ThresholdsModeAbsolute).
		Steps(append([]dashboard.Threshold{{Color: base}}, s...))
}

// neutral colours a value that is neither good nor bad.
func neutral() *dashboard.ThresholdsConfigBuilder {
	return steps("blue")
}

// worseAbove turns amber at warn and red at crit.
func worseAbove(warn, crit float64) *dashboard.ThresholdsConfigBuilder {
	return steps(
		"green",
		dashboard.Threshold{Value: new(warn), Color: "orange"},
		dashboard.Threshold{Value: new(crit), Color: "red"},
	)
}

// text maps a value to a word and colour, as up's 0 and 1.
func text(value, word, color string) dashboard.ValueMapping {
	return dashboard.ValueMapping{ValueMap: &dashboard.ValueMap{
		Type: dashboard.MappingTypeValueToText,
		Options: map[string]dashboard.ValueMappingResult{
			value: {Text: new(word), Color: new(color)},
		},
	}}
}

// colored pins a series to a colour, so "error" is red on every panel.
func colored(name, color string) (string, []dashboard.DynamicConfigValue) {
	return name, []dashboard.DynamicConfigValue{{
		Id:    "color",
		Value: map[string]string{"mode": "fixed", "fixedColor": color},
	}}
}
