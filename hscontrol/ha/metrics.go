package ha

import (
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const prometheusNamespace = "headscale"

var (
	haIsLeader = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: prometheusNamespace,
		Name:      "ha_is_leader",
		Help:      "1 if this headscale replica is currently the active ready leader, 0 otherwise.",
	})

	haLeaseEpoch = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: prometheusNamespace,
		Name:      "ha_lease_epoch",
		Help:      "Current known monotonic lease epoch for the HA control plane.",
	})

	haTransitionsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: prometheusNamespace,
		Name:      "ha_transitions_total",
		Help:      "Total number of HA leadership role transitions.",
	}, []string{"to"})

	haLeaseRenewalsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: prometheusNamespace,
		Name:      "ha_lease_renewals_total",
		Help:      "Total number of HA leader lease renewal attempts by outcome.",
	}, []string{"result"})

	haFencedWritesTotal = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: prometheusNamespace,
		Name:      "ha_fenced_writes_total",
		Help:      "Total number of database writes rejected by HA lease fencing.",
	})
)

func init() {
	// Pre-initialize known label sets so metrics appear immediately on /metrics.
	haIsLeader.Set(0)
	haLeaseEpoch.Set(0)

	for _, to := range []string{"leader", "standby", "fenced"} {
		haTransitionsTotal.WithLabelValues(to)
	}

	for _, res := range []string{"ok", "lost", "error"} {
		haLeaseRenewalsTotal.WithLabelValues(res)
	}
}

var leaderMetricMu sync.Mutex

func setIsLeaderMetric(isLeader bool) {
	leaderMetricMu.Lock()
	defer leaderMetricMu.Unlock()

	if isLeader {
		haIsLeader.Set(1)
	} else {
		haIsLeader.Set(0)
	}
}

// setIsLeaderMetricForLease serializes updates to headscale_ha_is_leader with
// selfFence so a concurrent lease loss (0) always wins over a racing ready (1).
func setIsLeaderMetricForLease(isLeader bool, lease Lease) {
	leaderMetricMu.Lock()
	defer leaderMetricMu.Unlock()

	if isLeader && (lease == nil || !lease.Lost()) {
		haIsLeader.Set(1)
	} else {
		haIsLeader.Set(0)
	}
}

func setEpochMetric(epoch int64) {
	if epoch > 0 {
		haLeaseEpoch.Set(float64(epoch))
	}
}

func recordTransition(to string) {
	haTransitionsTotal.WithLabelValues(to).Inc()
}

func recordRenewal(result string) {
	haLeaseRenewalsTotal.WithLabelValues(result).Inc()
}

func recordFencedWrite() {
	haFencedWritesTotal.Inc()
}
