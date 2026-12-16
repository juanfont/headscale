package state

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

// TestProbeVerdictDroppedWhenSessionMovesBeforeWrite holds a timeout
// verdict to the session it judged: a reconnect that lands after the
// verdict is formed, but before the batch writes it, starts a session
// no probe has seen.
func TestProbeVerdictDroppedWhenSessionMovesBeforeWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		route := netip.MustParsePrefix("10.55.2.0/24")
		s, ids, _ := newAutoApproveTestState(t, func(nodes []*types.Node) {
			for _, n := range nodes[:2] {
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
				n.ApprovedRoutes = []netip.Prefix{route}
			}
		})
		s.Connect(ids[0])
		s.Connect(ids[1])

		// Both pings are lost. The second cycle's second dispatch is late,
		// so the late node's timeout fires after the first node's verdict
		// is formed, and its connectivity check is where the first node
		// reconnects.
		var (
			pings  atomic.Int32
			victim atomic.Uint64
			late   atomic.Uint64
			armed  atomic.Bool
		)

		prober := NewHAHealthProber(
			s,
			types.HARouteConfig{
				ProbeInterval: time.Minute,
				ProbeTimeout:  50 * time.Millisecond,
			},
			"http://unused",
			func(id types.NodeID) bool {
				if id.Uint64() == late.Load() && armed.CompareAndSwap(true, false) {
					s.Connect(types.NodeID(victim.Load()))
				}

				return true
			},
		)

		dispatch := func(cs ...change.Change) {
			for _, c := range cs {
				if c.PingRequest == nil {
					continue
				}

				switch pings.Add(1) {
				case 3:
					victim.Store(c.TargetNode.Uint64())
				case 4:
					<-time.After(10 * time.Millisecond)
					late.Store(c.TargetNode.Uint64())
					armed.Store(true)
				}
			}
		}

		// The first cycle sees fresh sessions and defers; the second
		// judges them stable.
		prober.ProbeOnce(t.Context(), dispatch)
		require.True(t, s.IsNodeHealthy(ids[0]))
		require.True(t, s.IsNodeHealthy(ids[1]))

		prober.ProbeOnce(t.Context(), dispatch)

		require.False(t, armed.Load(), "the first node reconnected during the probe")
		assert.False(
			t,
			s.IsNodeHealthy(types.NodeID(late.Load())),
			"a stable session that missed its probe is unhealthy",
		)
		assert.True(
			t,
			s.IsNodeHealthy(types.NodeID(victim.Load())),
			"a verdict on the replaced session must not mark the new one unhealthy",
		)
	})
}
