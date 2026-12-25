package servertest_test

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/types/netmap"
)

// TestEphemeralNodes tests the lifecycle of ephemeral nodes,
// which should be automatically cleaned up when they disconnect.
//
// TODO(kradalby): These tests wait for real-time grace periods and
// GC intervals (up to 60s). testing/synctest would allow instant
// fake-clock advancement, but two blockers prevent adoption
// as of Go 1.26:
//
//  1. database/sql internal goroutines: Uses [sync.RWMutex] which is not
//     durably blocking in synctest, causing hangs.
//     - https://github.com/golang/go/issues/77687 (mutex as durably blocking)
//
//  2. net/http server goroutines: I/O-blocked goroutines are not durably
//     blocking, preventing bubble termination.
//     - https://github.com/golang/go/issues/76608 (httptest synctest support)
func TestEphemeralNodes(t *testing.T) {
	t.Parallel()

	t.Run("ephemeral_connects_and_sees_peers", func(t *testing.T) {
		t.Parallel()

		srv := servertest.NewServer(t, servertest.WithEphemeralTimeout(5*time.Second))
		user := srv.CreateUser(t, "eph-user")

		regular := servertest.NewClient(
			t,
			srv,
			"eph-regular",
			servertest.WithUser(user),
		)
		ephemeral := servertest.NewClient(
			t,
			srv,
			"eph-ephemeral",
			servertest.WithUser(user),
			servertest.WithEphemeral(),
		)

		// Both should see each other.
		regular.WaitForPeers(t, 1, 10*time.Second)
		ephemeral.WaitForPeers(t, 1, 10*time.Second)

		_, found := regular.PeerByName("eph-ephemeral")
		assert.True(t, found, "regular should see ephemeral peer")

		_, found = ephemeral.PeerByName("eph-regular")
		assert.True(t, found, "ephemeral should see regular peer")
	})

	t.Run("ephemeral_cleanup_after_disconnect", func(t *testing.T) {
		t.Parallel()

		// Use a short ephemeral timeout so the test doesn't take long.
		srv := servertest.NewServer(t, servertest.WithEphemeralTimeout(3*time.Second))
		user := srv.CreateUser(t, "eph-cleanup-user")

		regular := servertest.NewClient(
			t,
			srv,
			"eph-cleanup-regular",
			servertest.WithUser(user),
		)
		ephemeral := servertest.NewClient(
			t,
			srv,
			"eph-cleanup-ephemeral",
			servertest.WithUser(user),
			servertest.WithEphemeral(),
		)

		regular.WaitForPeers(t, 1, 10*time.Second)

		// Verify ephemeral peer is present before disconnect.
		_, found := regular.PeerByName("eph-cleanup-ephemeral")
		require.True(t, found, "ephemeral peer should be visible before disconnect")

		// Ensure the ephemeral node's long-poll session is fully
		// established on the server before disconnecting. Without
		// this, the [TestClient.Disconnect] may cancel a [controlclient.Direct.PollNetMap] that hasn't
		// yet reached serveLongPoll, so no grace period would ever
		// start.
		ephemeral.WaitForPeers(t, 1, 10*time.Second)

		// Disconnect the ephemeral node.
		ephemeral.Disconnect(t)

		// After the grace period (15s) + ephemeral timeout (3s),
		// the ephemeral node should be deleted from the server and
		// disappear from the regular node's peer list entirely.
		// Unlike non-ephemeral nodes which go offline but stay in
		// the peer list, ephemeral nodes should be garbage collected.
		regular.WaitForCondition(t, "ephemeral peer removed from peer list",
			60*time.Second,
			func(nm *netmap.NetworkMap) bool {
				for _, p := range nm.Peers {
					hi := p.Hostinfo()
					if hi.Valid() && hi.Hostname() == "eph-cleanup-ephemeral" {
						return false // still present
					}
				}

				return true // gone
			})
	})

	t.Run("ephemeral_and_regular_mixed", func(t *testing.T) {
		t.Parallel()

		srv := servertest.NewServer(t, servertest.WithEphemeralTimeout(5*time.Second))
		user := srv.CreateUser(t, "mix-user")

		r1 := servertest.NewClient(
			t,
			srv,
			"mix-regular-1",
			servertest.WithUser(user),
		)
		r2 := servertest.NewClient(
			t,
			srv,
			"mix-regular-2",
			servertest.WithUser(user),
		)
		e1 := servertest.NewClient(
			t,
			srv,
			"mix-eph-1",
			servertest.WithUser(user),
			servertest.WithEphemeral(),
		)

		// All three should see each other.
		r1.WaitForPeers(t, 2, 15*time.Second)
		r2.WaitForPeers(t, 2, 15*time.Second)
		e1.WaitForPeers(t, 2, 15*time.Second)

		servertest.AssertMeshComplete(t, []*servertest.TestClient{r1, r2, e1})
	})

	t.Run("ephemeral_outlives_timeout_while_polling", func(t *testing.T) {
		t.Parallel()

		srv := servertest.NewServer(t, servertest.WithEphemeralTimeout(3*time.Second))
		user := srv.CreateUser(t, "eph-polling-user")

		regular := servertest.NewClient(
			t,
			srv,
			"eph-polling-regular",
			servertest.WithUser(user),
		)
		ephemeral := servertest.NewClient(
			t,
			srv,
			"eph-polling-ephemeral",
			servertest.WithUser(user),
			servertest.WithEphemeral(),
		)

		regular.WaitForPeers(t, 1, 10*time.Second)
		ephemeral.WaitForPeers(t, 1, 10*time.Second)

		// Registration armed a timer; the session must outlast it.
		assert.Never(t, func() bool {
			_, found := regular.PeerByName("eph-polling-ephemeral")

			return !found
		}, 6*time.Second, 100*time.Millisecond,
			"a polling ephemeral node must not be deleted")
	})

	t.Run("ephemeral_reconnect_prevents_cleanup", func(t *testing.T) {
		t.Parallel()

		srv := servertest.NewServer(t, servertest.WithEphemeralTimeout(5*time.Second))
		user := srv.CreateUser(t, "eph-recon-user")

		regular := servertest.NewClient(
			t,
			srv,
			"eph-recon-regular",
			servertest.WithUser(user),
		)
		ephemeral := servertest.NewClient(
			t,
			srv,
			"eph-recon-ephemeral",
			servertest.WithUser(user),
			servertest.WithEphemeral(),
		)

		regular.WaitForPeers(t, 1, 10*time.Second)

		// Ensure the ephemeral node's long-poll is established.
		ephemeral.WaitForPeers(t, 1, 10*time.Second)

		// Disconnect and quickly reconnect.
		ephemeral.Disconnect(t)
		ephemeral.Reconnect(t)

		// After reconnecting, the ephemeral node should still be visible.
		regular.WaitForPeers(t, 1, 15*time.Second)

		_, found := regular.PeerByName("eph-recon-ephemeral")
		assert.True(
			t,
			found,
			"ephemeral node should still be visible after quick reconnect",
		)
	})
}

// TestEphemeralNodesGoAsOnTailscale holds what an ephemeral device does on
// Tailscale: one that left goes a timeout after it was last seen, coming back
// starts that time anew, and an admin's tags keep it ephemeral.
func TestEphemeralNodesGoAsOnTailscale(t *testing.T) {
	t.Parallel()

	// As long as a client's login and its wait for a first map may take: the
	// timeout runs from registration.
	const timeout = 20 * time.Second

	srv := servertest.NewServer(t, servertest.WithEphemeralTimeout(timeout))
	user := srv.CreateUser(t, "eph-user")

	changed, err := srv.State().SetPolicy([]byte(`{
		"tagOwners": {"tag:client": ["eph-user@"]},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`))
	require.NoError(t, err)
	require.True(t, changed)

	join := func(name string) (*servertest.TestClient, types.NodeID) {
		c := servertest.NewClient(
			t,
			srv,
			name,
			servertest.WithUser(user),
			servertest.WithEphemeral(),
		)

		return c, findNodeID(t, srv, name)
	}

	online := func(id types.NodeID) bool {
		n, ok := srv.State().GetNodeByID(id)

		return ok && n.IsOnline().Valid() && n.IsOnline().Get()
	}
	// lastSeen is when each node went offline, stayed how long it was still
	// there after that. A node gone while it read online has neither. watch
	// reports whether all of ids are gone.
	lastSeen := map[types.NodeID]time.Time{}
	stayed := map[types.NodeID]time.Duration{}
	watch := func(ids ...types.NodeID) bool {
		there := 0

		for _, id := range ids {
			n, ok := srv.State().GetNodeByID(id)
			if ok {
				there++
			}

			switch {
			case ok && !n.IsOnline().Get():
				lastSeen[id] = n.LastSeen().Get()
			case !ok && !lastSeen[id].IsZero() && stayed[id] == 0:
				stayed[id] = time.Since(lastSeen[id])
			}
		}

		return there == 0
	}
	eventually := func(what string, cond func() bool) {
		t.Helper()
		require.Eventually(t, cond, time.Minute, 50*time.Millisecond, what)
	}

	left, leftID := join("eph-left")
	tagged, taggedID := join("eph-tagged")
	back, backID := join("eph-back")
	_, stayID := join("eph-stay")
	stayTagged, stayTaggedID := join("eph-stay-tagged")
	all := []types.NodeID{leftID, taggedID, backID, stayID, stayTaggedID}

	for _, id := range all {
		eventually("online", func() bool { return online(id) })
	}

	for id, c := range map[types.NodeID]*servertest.TestClient{
		taggedID: tagged, stayTaggedID: stayTagged,
	} {
		_, change, err := srv.State().SetNodeTags(id, []string{"tag:client"})
		require.NoError(t, err)
		srv.App.Change(change)
		requireDeviceTags(t, srv, c, id, "tag:client")
	}

	for _, c := range []*servertest.TestClient{left, tagged, back} {
		c.Disconnect(t)
	}

	eventually("away for a part of the timeout", func() bool {
		watch(leftID, taggedID, backID)

		return !lastSeen[backID].IsZero() &&
			time.Since(lastSeen[backID]) > timeout/4
	})

	back.Reconnect(t)
	eventually("back", func() bool {
		watch(leftID, taggedID)

		return online(backID)
	})
	delete(lastSeen, backID)
	back.Disconnect(t)

	leaving := map[string]types.NodeID{
		"left": leftID, "tagged": taggedID, "came back": backID,
	}

	eventually("all gone", func() bool {
		return watch(leftID, taggedID, backID)
	})

	for name, id := range leaving {
		assert.GreaterOrEqual(
			t,
			stayed[id],
			timeout,
			"%s: gone before a timeout after it was last seen",
			name,
		)
	}

	for name, id := range map[string]types.NodeID{"stay": stayID, "stay-tagged": stayTaggedID} {
		n, ok := srv.State().GetNodeByID(id)
		if assert.True(t, ok, "%s: a node that is there must stay", name) {
			assert.True(t, n.IsEphemeral(), "%s: stays ephemeral", name)
		}
	}
}

// TestEphemeralNodeGoneWhileServerRestarts: a node that is off when the
// server starts again has no session whose end starts its timeout.
//
//nolint:tparallel // the subtest closes the first server before the next starts
func TestEphemeralNodeGoneWhileServerRestarts(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	var regular, off types.NodeID

	t.Run("before", func(t *testing.T) { //nolint:paralleltest // see above
		srv := servertest.NewServer(
			t,
			servertest.WithDir(dir),
			servertest.WithEphemeralTimeout(time.Hour),
		)
		user := srv.CreateUser(t, "eph-user")

		servertest.NewClient(
			t,
			srv,
			"eph-regular",
			servertest.WithUser(user),
		)
		servertest.NewClient(
			t,
			srv,
			"eph-off",
			servertest.WithUser(user),
			servertest.WithEphemeral(),
		)

		regular = findNodeID(t, srv, "eph-regular")
		off = findNodeID(t, srv, "eph-off")

		n, ok := srv.State().GetNodeByID(off)
		require.True(t, ok)
		require.True(t, n.IsEphemeral())
	})

	if off == 0 {
		t.Skip("-run left out the subtest that fills the directory")
	}

	const timeout = 5 * time.Second

	srv := servertest.NewServer(
		t,
		servertest.WithDir(dir),
		servertest.WithEphemeralTimeout(timeout),
	)
	require.Eventually(t, func() bool {
		_, ok := srv.State().GetNodeByID(off)

		return !ok
	}, 30*time.Second, 50*time.Millisecond, "an ephemeral node that never comes back must go")
	assert.GreaterOrEqual(
		t,
		time.Since(srv.EphemeralGCStarted),
		timeout,
		"gone before it had a timeout to come back",
	)

	_, ok := srv.State().GetNodeByID(regular)
	assert.True(t, ok, "a node that is not ephemeral stays")
}
