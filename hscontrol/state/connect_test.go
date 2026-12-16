package state

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

// runtimePeerComputationReasons returns the Reason of every change in cs that
// carries RequiresRuntimePeerComputation. Each such change makes the batcher
// rebuild a full netmap (packet filters, SSH policy, peer serialization) for
// every connected node, so it is the expensive fan-out the issue is about.
func runtimePeerComputationReasons(cs []change.Change) []string {
	var reasons []string

	for _, c := range cs {
		if c.RequiresRuntimePeerComputation {
			reasons = append(reasons, c.Reason)
		}
	}

	return reasons
}

// hasPeerPatch reports whether any change carries a lightweight PeerChange
// patch (e.g. the online/offline indicator). This is the cheap notification a
// reconnect should produce instead of a full runtime recompute.
func hasPeerPatch(cs []change.Change) bool {
	for _, c := range cs {
		if len(c.PeerPatches) > 0 {
			return true
		}
	}

	return false
}

// forcesPeerRecompute reports whether any change makes peers rebuild a full
// netmap, whether via a full update (subnet-router path) or a runtime peer
// computation (relay/via path).
func forcesPeerRecompute(cs []change.Change) bool {
	for _, c := range cs {
		if c.IsFull() || c.RequiresRuntimePeerComputation {
			return true
		}
	}

	return false
}

// TestConnectDisconnectOrdinaryNodeNoRuntimeRecompute asserts that an ordinary
// node coming online or going offline only sends the lightweight online/offline
// peer patch and does not trigger a runtime peer recompute.
//
// State.Connect and State.Disconnect gate change.PolicyChange() (which sets
// RequiresRuntimePeerComputation, forcing the batcher to rebuild a full netmap
// for every connected node) on NodeNeedsPeerRecompute. An ordinary node is
// neither a subnet router, a relay target, nor a via target, so the gate is
// false and no recompute is emitted.
//
// Emitting that recompute unconditionally turned each reconnect into O(N) full
// netmap rebuilds (and a reconnect storm into O(N^2)), which saturated CPU
// after the v0.28 -> v0.29 upgrade.
func TestConnectDisconnectOrdinaryNodeNoRuntimeRecompute(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	t.Run("connect", func(t *testing.T) {
		cs, epoch := s.Connect(nodeID)
		require.NotZero(t, epoch, "Connect should return a session epoch")

		assert.True(
			t,
			hasPeerPatch(cs),
			"Connect should still emit a lightweight online peer patch",
		)

		reasons := runtimePeerComputationReasons(cs)
		assert.Empty(
			t,
			reasons,
			"ordinary node connect must not trigger a runtime peer recompute; "+
				"got RequiresRuntimePeerComputation changes: %v",
			reasons,
		)
	})

	t.Run("disconnect", func(t *testing.T) {
		// Connect acquired a session in the connect subtest too; drain to the
		// last release, which is the one that marks the node offline.
		_, epoch := s.Connect(nodeID)
		cs := drainSessions(t, s, nodeID, epoch)

		assert.True(
			t,
			hasPeerPatch(cs),
			"Disconnect should still emit a lightweight offline peer patch",
		)

		reasons := runtimePeerComputationReasons(cs)
		assert.Empty(
			t,
			reasons,
			"ordinary node disconnect must not trigger a runtime peer recompute; "+
				"got RequiresRuntimePeerComputation changes: %v",
			reasons,
		)
	})
}

// TestConnectDisconnectRelayTargetTriggersRecompute locks the cap/relay case:
// a relay target is not a subnet router, so the only thing that makes its
// connect/disconnect emit a runtime peer recompute is the
// NodeNeedsPeerRecompute gate. Peers must still receive that recompute so they
// drop a stale PeerRelay allocation when the relay goes offline.
func TestConnectDisconnectRelayTargetTriggersRecompute(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	// A cap/relay grant whose destination resolves to the node's owning
	// user makes the node a relay target without making it a subnet router.
	relayPolicy := `{"grants":[{"src":["*"],"dst":["persist-user@"],"app":{"tailscale.com/cap/relay":[{}]}}]}`
	_, err := s.SetPolicy([]byte(relayPolicy))
	require.NoError(t, err)

	t.Run("connect", func(t *testing.T) {
		cs, epoch := s.Connect(nodeID)
		require.NotZero(t, epoch)

		assert.NotEmpty(
			t,
			runtimePeerComputationReasons(cs),
			"relay-target node connect must trigger a runtime peer recompute",
		)
	})

	t.Run("disconnect", func(t *testing.T) {
		_, epoch := s.Connect(nodeID)
		cs := drainSessions(t, s, nodeID, epoch)

		assert.NotEmpty(
			t,
			runtimePeerComputationReasons(cs),
			"relay-target node disconnect must trigger a runtime peer recompute",
		)
	})
}

// TestConnectDisconnectSubnetRouterForcesRecompute guards that a subnet router
// still forces peers to recompute on connect/disconnect (primary-route
// failover changes their AllowedIPs), so the gate does not over-suppress.
func TestConnectDisconnectSubnetRouterForcesRecompute(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	route := netip.MustParsePrefix("10.0.0.0/24")
	_, ok := s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
		n.ApprovedRoutes = []netip.Prefix{route}
	})
	require.True(t, ok)

	t.Run("connect", func(t *testing.T) {
		cs, epoch := s.Connect(nodeID)
		require.NotZero(t, epoch)

		assert.True(
			t,
			forcesPeerRecompute(cs),
			"subnet router connect must force a peer recompute",
		)
	})

	t.Run("disconnect", func(t *testing.T) {
		_, epoch := s.Connect(nodeID)
		cs := drainSessions(t, s, nodeID, epoch)

		assert.True(
			t,
			forcesPeerRecompute(cs),
			"subnet router disconnect must force a peer recompute",
		)
	})
}

// TestConnectDisconnectSubnetRouterEmitsPolicyChangeNotFull pins how a subnet
// router forces that recompute: through the gated change.PolicyChange() (a
// runtime peer recompute) and the lightweight online/offline peer patch, not a
// full update. policyChangeResponse is a strict subset of a full update yet
// still carries primary-route failover, so the heavier FullUpdate that the
// online/offline change once emitted for subnet routers is unnecessary.
func TestConnectDisconnectSubnetRouterEmitsPolicyChangeNotFull(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	route := netip.MustParsePrefix("10.0.0.0/24")
	_, ok := s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
		n.ApprovedRoutes = []netip.Prefix{route}
	})
	require.True(t, ok)

	assertRecomputeNotFull := func(t *testing.T, cs []change.Change) {
		t.Helper()

		assert.NotEmpty(
			t,
			runtimePeerComputationReasons(cs),
			"subnet router must still drive a runtime peer recompute",
		)

		for _, c := range cs {
			assert.Falsef(
				t,
				c.IsFull(),
				"subnet router recompute must be a PolicyChange, not a full update: %q",
				c.Reason,
			)
		}
	}

	t.Run("connect", func(t *testing.T) {
		cs, epoch := s.Connect(nodeID)
		require.NotZero(t, epoch)

		assertRecomputeNotFull(t, cs)
		assert.True(
			t,
			hasPeerPatch(cs),
			"subnet router should still emit the lightweight online patch",
		)
	})

	t.Run("disconnect", func(t *testing.T) {
		_, epoch := s.Connect(nodeID)
		cs := drainSessions(t, s, nodeID, epoch)

		assertRecomputeNotFull(t, cs)
		assert.False(
			t,
			hasPeerPatch(cs),
			"the recompute carries the offline state, so one frame moves the routes",
		)
	})
}

// TestReconnectWhileOnlineAnnouncesNothing pins that a stream which comes
// back while an earlier session still holds the node online, as in the
// reconnect grace, tells peers nothing and recomputes nothing, as on Tailscale
// SaaS; once the node went offline, the next connect announces it again.
func TestReconnectWhileOnlineAnnouncesNothing(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	route := netip.MustParsePrefix("10.0.0.0/24")
	_, ok := s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
		n.ApprovedRoutes = []netip.Prefix{route}
	})
	require.True(t, ok)

	cs, first := s.Connect(nodeID)
	require.True(t, forcesPeerRecompute(cs))

	cs, second := s.Connect(nodeID)
	assert.Empty(t, cs, "a reconnect while online must change nothing peers see")

	cs, err := s.Disconnect(nodeID, first)
	require.NoError(t, err)
	require.Empty(t, cs)

	cs, err = s.Disconnect(nodeID, second)
	require.NoError(t, err)
	require.True(t, forcesPeerRecompute(cs))

	cs, _ = s.Connect(nodeID)
	assert.True(t, hasPeerPatch(cs), "a node that went offline must be announced online")
	assert.True(t, forcesPeerRecompute(cs))
}

// drainSessions releases poll sessions on nodeID until the node goes
// offline, returning the changes from the final release (the one that
// emits the offline notifications). Fails the test if the node is
// still online after releasing as many sessions as Connect calls could
// plausibly have acquired.
func drainSessions(
	t *testing.T,
	s *State,
	nodeID types.NodeID,
	epoch uint64,
) []change.Change {
	t.Helper()

	// Arbitrary upper bound: comfortably above the number of Connect
	// calls any test here makes. It only guards against looping
	// forever when the node never goes offline.
	const maxSessions = 16

	for range maxSessions {
		cs, err := s.Disconnect(nodeID, epoch)
		require.NoError(t, err)

		if len(cs) > 0 {
			return cs
		}
	}

	t.Fatalf("node %d still online after releasing %d sessions", nodeID, maxSessions)

	return nil
}

// TestDisconnectOutOfOrderSessionsCannotStrandNodeOnline reproduces the
// server side of the relogin flake at the state level: a cancelled map
// request whose handler runs late acquires a session (and the newest
// epoch) after the real session's Connect, then releases without taking
// the node offline because the real session is still live. The real
// session's release — carrying the older epoch — must still take the
// node offline. Under the old epoch-equality gate it was rejected as
// stale and the node stayed online forever.
func TestDisconnectOutOfOrderSessionsCannotStrandNodeOnline(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, liveGen := s.Connect(nodeID)
	_, zombieGen := s.Connect(nodeID)
	require.Greater(t, zombieGen, liveGen, "late session must hold the newer epoch")

	// The zombie session dies first; another session is live, so the node
	// must stay online and no offline changes may be emitted.
	cs, err := s.Disconnect(nodeID, zombieGen)
	require.NoError(t, err)
	assert.Empty(t, cs, "release with another live session must not emit changes")

	nv, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	online, known := nv.IsOnline().GetOk()
	require.True(t, known)
	assert.True(t, online, "node must stay online while the real session lives")

	// The real session releases last, with the older epoch. This must take
	// the node offline.
	cs, err = s.Disconnect(nodeID, liveGen)
	require.NoError(t, err)
	assert.True(t, hasPeerPatch(cs), "final release must emit the offline peer patch")

	for _, c := range cs {
		assert.Empty(
			t,
			c.PeersChanged,
			"disconnect must not fan out a whole-peer update, got %+v",
			c,
		)
	}

	nv, ok = s.GetNodeByID(nodeID)
	require.True(t, ok)

	online, known = nv.IsOnline().GetOk()
	require.True(t, known)
	assert.False(t, online, "node must be offline after its last session is released")
}

func TestExpiredNodeSessionAccounting(t *testing.T) {
	for _, expiry := range []*time.Time{nil, new(time.Time{}), new(time.Now().Add(time.Hour))} {
		t.Run(fmt.Sprint(expiry), func(t *testing.T) {
			_, s, id := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			_, first := s.Connect(id)
			past := time.Now()
			node, _, err := s.SetNodeExpiry(id, &past)
			require.NoError(t, err)
			require.False(t, node.IsOnline().Get())
			require.Equal(t, 1, node.ActiveSessions())

			changes, second := s.Connect(id)
			require.Greater(t, second, first)

			for _, c := range changes {
				for _, patch := range c.PeerPatches {
					if patch.Online != nil {
						require.False(t, *patch.Online)
					}
				}
			}

			node, ok := s.GetNodeByID(id)
			require.True(t, ok)
			require.False(t, node.IsOnline().Get())
			require.Equal(t, 2, node.ActiveSessions())

			_, err = s.Disconnect(id, second)
			require.NoError(t, err)

			node, _, err = s.SetNodeExpiry(id, expiry)
			require.NoError(t, err)
			require.True(
				t,
				node.IsOnline().Get(),
				"restoring a key with a live session restores online state",
			)
			require.Equal(t, 1, node.ActiveSessions())

			_, err = s.Disconnect(id, first)
			require.NoError(t, err)
			node, _, err = s.SetNodeExpiry(id, expiry)
			require.NoError(t, err)
			require.False(
				t,
				node.IsOnline().Get(),
				"restoring expiry cannot connect a disconnected node",
			)
			require.Zero(t, node.ActiveSessions())
		})
	}
}

// TestBackfillNodeIPsKeepsLiveSessions guards the IP backfill against
// replacing NodeStore nodes with their database rows, which drops the
// runtime-only session count and strands a connected node offline.
func TestBackfillNodeIPsKeepsLiveSessions(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)
	require.NoError(t, s.Close())

	// Dropping the IPv6 prefix gives the backfill work to do.
	cfg := persistTestConfig(dbPath)
	cfg.Prefixes.V6 = nil

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	_, firstGen := s.Connect(nodeID)
	s.Connect(nodeID)

	// Connected nodes carry the Hostinfo of their first MapRequest.
	s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{Hostname: "persist-node"}
	})

	changes, _, err := s.BackfillNodeIPs()
	require.NoError(t, err)
	require.NotEmpty(t, changes, "precondition: backfill must change the node")

	nv, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Len(t, nv.IPs(), 1, "backfill must drop the IPv6 address")

	_, err = s.Disconnect(nodeID, firstGen)
	require.NoError(t, err)

	nv, ok = s.GetNodeByID(nodeID)
	require.True(t, ok)

	online, known := nv.IsOnline().GetOk()
	require.True(t, known)
	assert.True(t, online, "node must stay online while its second session lives")
}
