package hscontrol

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"tailscale.com/envknob"
)

var debugHighCardinalityMetrics = envknob.Bool("HEADSCALE_DEBUG_HIGH_CARDINALITY_METRICS")

var mapResponseLastSentSeconds *prometheus.GaugeVec

func init() {
	// Every pair starts at 0, so the first failure shows in rate().
	for _, k := range registerKinds {
		for _, r := range registerResults {
			registerRequests.WithLabelValues(k, r)
		}
	}

	if debugHighCardinalityMetrics {
		mapResponseLastSentSeconds = promauto.NewGaugeVec(
			prometheus.GaugeOpts{
				Namespace: prometheusNamespace,
				Name:      "mapresponse_last_sent_seconds",
				Help:      "last sent metric to node.id",
			},
			[]string{"type", "id"},
		)
	}
}

const prometheusNamespace = "headscale"

var (
	// registerRequests is the logins, logouts and key refreshes clients
	// ask for, by [registerKinds] and [registerResults].
	registerRequests = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: prometheusNamespace,
			Name:      "register_requests_total",
			Help:      "register requests by kind and result",
		},
		[]string{"kind", "result"},
	)
	// oidcLoginErrors has no labels, so it is 0 from the start and the first
	// failure shows in rate(); http_requests_total makes a series only on
	// its first request.
	oidcLoginErrors = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: prometheusNamespace,
		Name:      "oidc_login_errors_total",
		Help:      "OIDC logins that failed in the browser because of headscale or the provider",
	})
	mapResponseSent = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: prometheusNamespace,
			Name:      "mapresponse_sent_total",
			Help:      "total count of mapresponses sent to clients",
		},
		[]string{"status", "type"},
	)
	mapResponseEndpointUpdates = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: prometheusNamespace,
			Name:      "mapresponse_endpoint_updates_total",
			Help:      "total count of endpoint updates received",
		},
		[]string{"status"},
	)
	mapResponseEnded = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: prometheusNamespace,
			Name:      "mapresponse_ended_total",
			Help:      "total count of new mapsessions ended",
		},
		[]string{"reason"},
	)
)
