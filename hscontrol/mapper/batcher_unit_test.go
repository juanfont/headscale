package mapper

// Unit tests for batcher components: connectionEntry, multiChannelNodeConn,
// computePeerDiff, updateSentPeers, generateMapResponse branching and
// handleNodeChange.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/puzpuzpuz/xsync/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

// ============================================================================
// Mock Infrastructure
// ============================================================================

// mockNodeConnection implements nodeConnection for isolated unit testing
// of generateMapResponse and handleNodeChange without a real database.
type mockNodeConnection struct {
	id  types.NodeID
	ver tailcfg.CapabilityVersion

	// sendFn allows injecting custom send behavior.
	// If nil, sends are recorded and succeed.
	sendFn func(*tailcfg.MapResponse) error

	// sent records all successful sends for assertion.
	sent []*tailcfg.MapResponse
	mu   sync.Mutex

	// Peer tracking
	peers *xsync.Map[tailcfg.NodeID, struct{}]
}

func newMockNodeConnection(id types.NodeID) *mockNodeConnection {
	return &mockNodeConnection{
		id:    id,
		ver:   tailcfg.CapabilityVersion(100),
		peers: xsync.NewMap[tailcfg.NodeID, struct{}](),
	}
}

// withSendError configures the mock to return the given error on send.
func (m *mockNodeConnection) withSendError(err error) *mockNodeConnection {
	m.sendFn = func(_ *tailcfg.MapResponse) error { return err }
	return m
}

func (m *mockNodeConnection) nodeID() types.NodeID               { return m.id }
func (m *mockNodeConnection) version() tailcfg.CapabilityVersion { return m.ver }

func (m *mockNodeConnection) send(data *tailcfg.MapResponse) error {
	if m.sendFn != nil {
		return m.sendFn(data)
	}

	m.mu.Lock()
	m.sent = append(m.sent, data)
	m.mu.Unlock()

	return nil
}

func (m *mockNodeConnection) computePeerDiff(
	currentPeers []tailcfg.NodeID,
) []tailcfg.NodeID {
	currentSet := make(map[tailcfg.NodeID]struct{}, len(currentPeers))
	for _, id := range currentPeers {
		currentSet[id] = struct{}{}
	}

	var removed []tailcfg.NodeID

	m.peers.Range(func(id tailcfg.NodeID, _ struct{}) bool {
		if _, exists := currentSet[id]; !exists {
			removed = append(removed, id)
		}

		return true
	})

	return removed
}

func (m *mockNodeConnection) updateSentPeers(resp *tailcfg.MapResponse) {
	if resp == nil {
		return
	}

	if resp.Peers != nil {
		m.peers.Clear()

		for _, peer := range resp.Peers {
			m.peers.Store(peer.ID, struct{}{})
		}
	}

	for _, peer := range resp.PeersChanged {
		m.peers.Store(peer.ID, struct{}{})
	}

	for _, id := range resp.PeersRemoved {
		m.peers.Delete(id)
	}
}

// getSent returns a thread-safe copy of all sent responses.
func (m *mockNodeConnection) getSent() []*tailcfg.MapResponse {
	m.mu.Lock()
	defer m.mu.Unlock()

	return append([]*tailcfg.MapResponse{}, m.sent...)
}

// ============================================================================
// Test Helpers
// ============================================================================

// testMapResponse creates a minimal valid MapResponse for testing.
func testMapResponse() *tailcfg.MapResponse {
	now := time.Now()

	return &tailcfg.MapResponse{
		ControlTime: &now,
	}
}

// testMapResponseWithPeers creates a MapResponse with the given peer IDs.
func testMapResponseWithPeers(peerIDs ...tailcfg.NodeID) *tailcfg.MapResponse {
	resp := testMapResponse()

	resp.Peers = make([]*tailcfg.Node, len(peerIDs))
	for i, id := range peerIDs {
		resp.Peers[i] = &tailcfg.Node{ID: id}
	}

	return resp
}

// ids is a convenience for creating a slice of tailcfg.NodeID.
func ids(nodeIDs ...tailcfg.NodeID) []tailcfg.NodeID {
	return nodeIDs
}

// expectReceive asserts that a message arrives on the channel within 100ms.
func expectReceive(
	t *testing.T,
	ch <-chan *tailcfg.MapResponse,
	msg string,
) *tailcfg.MapResponse {
	t.Helper()

	const timeout = 100 * time.Millisecond

	select {
	case data := <-ch:
		return data
	case <-time.After(timeout):
		t.Fatalf("expected to receive on channel within %v: %s", timeout, msg)
		return nil
	}
}

// expectNoReceive asserts that no message arrives within timeout.
func expectNoReceive(
	t *testing.T,
	ch <-chan *tailcfg.MapResponse,
	timeout time.Duration,
	msg string,
) {
	t.Helper()

	select {
	case data := <-ch:
		t.Fatalf("expected no receive but got %+v: %s", data, msg)
	case <-time.After(timeout):
		// Expected
	}
}

// makeConnectionEntry creates a connectionEntry with the given channel.
func makeConnectionEntry(id string, ch chan<- *tailcfg.MapResponse) *connectionEntry {
	entry := &connectionEntry{
		done:    make(chan struct{}),
		id:      id,
		c:       ch,
		version: tailcfg.CapabilityVersion(100),
		created: time.Now(),
	}
	entry.lastUsed.Store(time.Now().Unix())

	return entry
}

// ============================================================================
// connectionEntry.send() Tests
// ============================================================================

func TestConnectionEntry_SendSuccess(t *testing.T) {
	ch := make(chan *tailcfg.MapResponse, 1)
	entry := makeConnectionEntry("test-conn", ch)
	data := testMapResponse()
	stalled := time.Now().Add(-connectionStallTimeout)
	entry.blockedSince.Store(&stalled)

	beforeSend := time.Now().Unix()
	err := entry.send(data)

	require.NoError(t, err)
	assert.GreaterOrEqual(
		t,
		entry.lastUsed.Load(),
		beforeSend,
		"lastUsed should be updated after successful send",
	)
	require.ErrorIs(
		t,
		entry.send(data),
		errConnectionBackpressure,
		"progress must reset the stall deadline before the next full queue",
	)

	// Verify data was actually sent
	received := expectReceive(t, ch, "data should be on channel")
	assert.Equal(t, data, received)
}

func TestConnectionEntry_SendNilData(t *testing.T) {
	ch := make(chan *tailcfg.MapResponse, 1)
	entry := makeConnectionEntry("test-conn", ch)

	err := entry.send(nil)

	require.NoError(t, err, "nil data should return nil error")
	expectNoReceive(t, ch, 10*time.Millisecond, "nil data should not be sent to channel")
}

func TestConnectionEntry_SendTimeout(t *testing.T) {
	// Fake time keeps the bound independent of scheduler load.
	synctest.Test(t, func(t *testing.T) {
		// Unbuffered channel with no reader = always blocks
		ch := make(chan *tailcfg.MapResponse)
		entry := makeConnectionEntry("test-conn", ch)
		stalled := time.Now().Add(-connectionStallTimeout)
		entry.blockedSince.Store(&stalled)

		start := time.Now()
		err := entry.send(testMapResponse())

		require.ErrorIs(t, err, ErrConnectionSendTimeout)
		assert.Less(
			t,
			time.Since(start),
			100*time.Millisecond,
			"stale detection must not block the worker",
		)
	})
}

func TestConnectionEntry_SendClosed(t *testing.T) {
	ch := make(chan *tailcfg.MapResponse, 1)
	entry := makeConnectionEntry("test-conn", ch)

	// Mark as closed before sending
	entry.closed.Store(true)

	err := entry.send(testMapResponse())

	require.ErrorIs(t, err, errConnectionClosed)
	expectNoReceive(
		t,
		ch,
		10*time.Millisecond,
		"closed entry should not send data to channel",
	)
}

func TestConnectionEntry_SendUpdatesLastUsed(t *testing.T) {
	ch := make(chan *tailcfg.MapResponse, 1)
	entry := makeConnectionEntry("test-conn", ch)

	// Set lastUsed to a past time
	pastTime := time.Now().Add(-1 * time.Hour).Unix()
	entry.lastUsed.Store(pastTime)

	err := entry.send(testMapResponse())
	require.NoError(t, err)

	assert.Greater(
		t,
		entry.lastUsed.Load(),
		pastTime,
		"lastUsed should be updated to current time after send",
	)
}

func TestConnectionEntry_CloseInterruptsWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mc := newMultiChannelNodeConn(1, nil)
		entry := makeConnectionEntry("blocked", make(chan *tailcfg.MapResponse))
		mc.addConnection(entry)

		result := make(chan error, 1)
		go func() { result <- entry.send(testMapResponse()) }()

		synctest.Wait()
		mc.close()
		synctest.Wait()

		select {
		case err := <-result:
			require.ErrorIs(t, err, errConnectionClosed)
		default:
			t.Fatal("closing a connection must interrupt its send wait")
		}
	})
}

func TestConnectionEntry_WaitsForDrainingConsumer(t *testing.T) {
	// Fake time: the drain always lands inside the send window.
	synctest.Test(t, func(t *testing.T) {
		ch := make(chan *tailcfg.MapResponse, 1)
		ch <- testMapResponse()

		entry := makeConnectionEntry("draining", ch)
		data := testMapResponse()

		drained := make(chan struct{})
		go func() {
			defer close(drained)

			<-time.After(10 * time.Millisecond)
			<-ch
		}()

		err := entry.send(data)

		// Join the drainer first: fake time stops once the test body returns.
		<-drained
		require.NoError(
			t,
			err,
			"space freed within the send window must not cost another batch tick",
		)
		require.Same(t, data, expectReceive(t, ch, "send must use the freed slot"))
	})
}

func TestBatcherRetryUsesCurrentPolicyAfterReconnect(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(t, NewBatcherAndMapper, 1, 2, 1)
	defer cleanup()

	_, err := testData.State.SetPolicy([]byte(`{
		"acls": [{"action":"accept","src":["*"],"dst":["*:*"]}],
		"ssh": [{"action":"accept","src":["autogroup:member"],
			"dst":["autogroup:self"],"users":["root"]}]
	}`))
	require.NoError(t, err)

	b := NewBatcher(time.Hour, 1, testData.Batcher.mapper)

	b.Start()
	defer b.Close()

	id := testData.Nodes[0].n.ID
	slow := make(chan *tailcfg.MapResponse, 1)
	require.NoError(t, b.AddNode(id, slow, tailcfg.CurrentCapabilityVersion, nil))
	initial := expectReceive(t, slow, "permissive initial map")
	require.NotEmpty(t, initial.PacketFilters["base"])
	require.NotEmpty(t, initial.SSHPolicy.Rules)

	slow <- testMapResponse()

	nc, ok := b.nodes.Load(id)
	require.True(t, ok)
	b.AddWork(change.PolicyOnly())
	b.processBatchedChanges()
	require.Eventually(
		t,
		func() bool { return !nc.inFlight.Load() },
		time.Second,
		time.Millisecond,
	)

	_, err = testData.State.SetPolicy([]byte(`{"acls":[],"ssh":[]}`))
	require.NoError(t, err)

	fresh := make(chan *tailcfg.MapResponse, 10)
	require.NoError(t, b.AddNode(id, fresh, tailcfg.CurrentCapabilityVersion, nil))
	restrictive := expectReceive(t, fresh, "restrictive initial map")
	require.Empty(t, restrictive.PacketFilters["base"])
	require.Empty(t, restrictive.SSHPolicy.Rules)
	require.True(t, b.RemoveNode(id, slow))

	b.processBatchedChanges()
	require.Eventually(
		t,
		func() bool { return !nc.inFlight.Load() },
		time.Second,
		time.Millisecond,
	)
	require.NotEmpty(t, fresh, "the blocked change must be retried")

	for len(fresh) > 0 {
		resp := <-fresh
		require.Empty(
			t,
			resp.PacketFilters["base"],
			"retry must never restore revoked packet access",
		)

		if resp.SSHPolicy != nil {
			require.Empty(
				t,
				resp.SSHPolicy.Rules,
				"retry must never restore revoked SSH access",
			)
		}
	}

	require.Zero(t, b.workErrors.Load())
}

func TestBatcherUnreadyRetryRegeneratesRemovals(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(t, NewBatcherAndMapper, 2, 1, 1)
	defer cleanup()

	b := NewBatcher(time.Hour, 1, testData.Batcher.mapper)

	b.Start()
	defer b.Close()

	id := testData.Nodes[0].n.ID
	nc := newMultiChannelNodeConn(id, b.mapper)
	ch := make(chan *tailcfg.MapResponse, 10)
	entry := makeConnectionEntry("initial-in-flight", ch)
	entry.pendingInitial.Store(true)
	nc.addConnection(entry)
	b.nodes.Store(id, nc)

	initial, err := b.MapResponseFromChange(id, change.FullSelf(id))
	require.NoError(t, err)
	require.Len(t, initial.Peers, 1)
	peerID := initial.Peers[0].ID

	_, err = testData.State.SetPolicy([]byte(`{"acls":[]}`))
	require.NoError(t, err)
	b.AddWork(change.FullUpdate())
	b.processBatchedChanges()
	require.Eventually(
		t,
		func() bool { return !nc.inFlight.Load() },
		time.Second,
		time.Millisecond,
	)
	require.Empty(t, ch, "broadcast must wait for initial delivery")

	// Finish the initial delivery after the worker saw empty sent-peer tracking.
	nc.workMu.Lock()
	ch <- initial

	nc.updateSentPeers(initial)
	entry.pendingInitial.Store(false)
	nc.workMu.Unlock()
	require.Same(t, initial, expectReceive(t, ch, "initial delivery"))
	b.processBatchedChanges()
	require.Eventually(
		t,
		func() bool { return !nc.inFlight.Load() },
		time.Second,
		time.Millisecond,
	)
	require.Equal(
		t,
		[]tailcfg.NodeID{peerID},
		expectReceive(t, ch, "regenerated removal").PeersRemoved,
	)
	require.Zero(t, b.workErrors.Load())
}

func TestPendingBacklogCollapsesToCurrentState(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(t, NewBatcherAndMapper, 1, 1, 1)
	defer cleanup()

	b := NewBatcher(time.Hour, 1, testData.Batcher.mapper)

	b.Start()
	defer b.Close()

	id := testData.Nodes[0].n.ID
	nc := newMultiChannelNodeConn(id, b.mapper)
	ch := make(chan *tailcfg.MapResponse, 10)
	nc.addConnection(makeConnectionEntry("slow", ch))
	nc.lastSentPeers.Store(999, struct{}{})
	b.nodes.Store(id, nc)

	for i := range 3 {
		nc.appendPending(
			change.PingNode(
				id,
				&tailcfg.PingRequest{URL: fmt.Sprintf("https://ping/%d", i)},
			),
		)
	}

	for range 2000 {
		nc.appendPending(change.NodeOnline(id))
	}

	pending := nc.drainPending()
	require.LessOrEqual(
		t,
		len(pending),
		256,
		"state backlog must collapse while preserving pings",
	)
	require.True(t, pending[0].IsFull(), "the cap must collapse the backlog by itself")

	// A retry must also collapse against a newer full update and keep older pings first.
	nc.collapsePendingToFull(
		[]change.Change{change.PingNode(id, &tailcfg.PingRequest{URL: "https://new"})},
	)
	nc.finishBundle(time.Now(), pending...)
	pending = nc.drainPending()
	require.Len(t, pending, 5)
	require.True(t, pending[0].IsFull())
	nc.finishBundle(time.Now(), pending...)
	b.processBatchedChanges()
	require.Eventually(
		t,
		func() bool { return !nc.inFlight.Load() },
		time.Second,
		time.Millisecond,
	)
	require.Equal(
		t,
		[]tailcfg.NodeID{999},
		expectReceive(t, ch, "full must retain needed removals").PeersRemoved,
	)
	require.NotNil(t, expectReceive(t, ch, "collapsed state must be a full map").Node)

	for _, url := range []string{"https://ping/0", "https://ping/1", "https://ping/2", "https://new"} {
		require.Equal(
			t,
			url,
			expectReceive(t, ch, "pings must survive in order").PingRequest.URL,
		)
	}

	require.Empty(t, ch)
	require.Zero(t, b.workErrors.Load())
}

func TestBatcherSlowConsumerRetriesInOrder(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(t, NewBatcherAndMapper, 1, 2, 1)
	defer cleanup()

	b := NewBatcher(time.Hour, 1, testData.Batcher.mapper)

	b.Start()
	defer b.Close()

	id := testData.Nodes[0].n.ID
	nc := newMultiChannelNodeConn(id, b.mapper)

	slow := make(chan *tailcfg.MapResponse, 1)
	slow <- testMapResponse()

	fast := make(chan *tailcfg.MapResponse, 100)

	nc.addConnection(makeConnectionEntry("fast", fast))
	nc.addConnection(makeConnectionEntry("slow", slow))
	nc.lastSentPeers.Store(999, struct{}{})
	b.nodes.Store(id, nc)

	otherID := testData.Nodes[1].n.ID
	other := newMultiChannelNodeConn(otherID, b.mapper)
	otherCh := make(chan *tailcfg.MapResponse, 1)
	other.addConnection(makeConnectionEntry("other", otherCh))
	b.nodes.Store(otherID, other)

	removal := change.PeersRemoved(999)
	removal.TargetNode = id
	b.AddWork(removal)

	for i := range 8 {
		b.AddWork(
			change.PingNode(
				id,
				&tailcfg.PingRequest{URL: fmt.Sprintf("https://ping/%d", i)},
			),
		)
	}

	b.AddWork(change.PingNode(otherID, &tailcfg.PingRequest{URL: "https://other"}))

	queued := nc.waitingSince()
	require.False(t, queued.IsZero())
	b.processBatchedChanges()

	// Requeuing at the first blocked change costs one send window; waiting on
	// each of the nine changes would take nine.
	require.Eventually(
		t,
		func() bool { return !nc.inFlight.Load() && !other.inFlight.Load() },
		250*time.Millisecond,
		time.Millisecond,
	)
	require.Equal(
		t,
		2,
		nc.getActiveConnectionCount(),
		"a full queue is not a dead session",
	)
	_, tracked := nc.lastSentPeers.Load(999)
	require.True(t, tracked, "partial delivery must not commit shared peer tracking")
	require.Equal(
		t,
		"https://other",
		expectReceive(t, otherCh, "other node must progress").PingRequest.URL,
	)
	<-slow

	delays, waited := exported(t, updateDelayName)

	for i := range 9 {
		// Drain slower than the old send timeout, including between retries.
		<-time.After(70 * time.Millisecond)
		b.processBatchedChanges()
		require.Eventually(
			t,
			func() bool { return !nc.inFlight.Load() },
			time.Second,
			time.Millisecond,
		)
		require.Equal(t, 2, nc.getActiveConnectionCount())

		resp := expectReceive(t, slow, "every queued change must reach the slow session")
		if i < 8 {
			require.True(
				t,
				queued.Equal(nc.waitingSince()),
				"a partly delivered bundle keeps its start",
			)
			require.GreaterOrEqual(
				t,
				oldestWaiting(b, queued.Add(time.Minute)),
				time.Minute,
			)

			_, oldest := exported(t, "headscale_node_update_oldest_waiting_seconds")
			require.InDelta(
				t,
				time.Since(queued).Seconds(),
				oldest,
				1,
				"the gauge reads this batcher",
			)

			n, _ := exported(t, updateDelayName)
			require.Equal(t, delays, n, "a partly delivered bundle is no update yet")
		}

		if i == 0 {
			require.Equal(t, []tailcfg.NodeID{999}, resp.PeersRemoved)
		} else {
			require.NotNil(t, resp.PingRequest)
			require.Equal(t, fmt.Sprintf("https://ping/%d", i-1), resp.PingRequest.URL)
		}
	}

	n, sum := exported(t, updateDelayName)
	require.Equal(t, delays+1, n, "the whole bundle is one update")
	require.GreaterOrEqual(
		t,
		sum-waited,
		(9 * 70 * time.Millisecond).Seconds(),
		"its delay counts from the first change queued",
	)

	_, tracked = nc.lastSentPeers.Load(999)
	require.False(t, tracked, "delivered removal must update peer tracking")
	require.True(t, nc.waitingSince().IsZero(), "nothing waits once all is delivered")
	require.Zero(t, oldestWaiting(b, time.Now()))
	require.Empty(t, nc.drainPending())
	require.Zero(t, b.workErrors.Load())
}

func TestBatcherStalledConsumerEvicted(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(t, NewBatcherAndMapper, 1, 1, 1)
	defer cleanup()

	b := NewBatcher(5*time.Millisecond, 1, testData.Batcher.mapper)
	id := testData.Nodes[0].n.ID
	nc := newMultiChannelNodeConn(id, b.mapper)

	ch := make(chan *tailcfg.MapResponse, 1)
	ch <- testMapResponse()

	stopped := make(chan struct{})
	entry := makeConnectionEntry("stalled", ch)
	entry.stop = func() { close(stopped) }
	nc.addConnection(entry)
	b.nodes.Store(id, nc)

	b.Start()
	defer b.Close()

	b.AddWork(change.PingNode(id, &tailcfg.PingRequest{URL: "https://ping"}))

	select {
	case <-stopped:
		t.Fatal("transient backpressure evicted the session")
	case <-time.After(100 * time.Millisecond):
	}

	select {
	case <-stopped:
	case <-time.After(6 * time.Second):
		t.Fatal("a session that never drains must be stopped")
	}

	require.Eventually(
		t,
		func() bool { return nc.getActiveConnectionCount() == 0 },
		time.Second,
		time.Millisecond,
	)
}

func TestBatcherCloseWithBlockedConsumers(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(t, NewBatcherAndMapper, 1, 1, 1)
	defer cleanup()

	b := NewBatcher(time.Hour, 1, testData.Batcher.mapper)

	b.Start()
	defer b.Close()

	id := testData.Nodes[0].n.ID

	var stopped atomic.Int64

	for range 20 {
		ch := make(chan *tailcfg.MapResponse, 1)
		require.NoError(
			t,
			b.AddNode(
				id,
				ch,
				tailcfg.CurrentCapabilityVersion,
				func() { stopped.Add(1) },
			),
		)
	}

	nc, ok := b.nodes.Load(id)
	require.True(t, ok)

	first := nc.connections[0]

	b.AddWork(change.PingNode(id, &tailcfg.PingRequest{URL: "https://ping"}))
	b.processBatchedChanges()
	require.Eventually(
		t,
		func() bool { return first.blockedSince.Load() != nil && nc.inFlight.Load() },
		time.Second,
		time.Millisecond,
	)

	done := make(chan struct{})

	go func() {
		b.Close()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("blocked consumers held up batcher shutdown")
	}

	require.Equal(t, int64(20), stopped.Load())
}

func TestBatcherAlternatingDrainsRevokePolicy(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(t, NewBatcherAndMapper, 1, 1, 1)
	defer cleanup()

	b := NewBatcher(time.Hour, 1, testData.Batcher.mapper)

	b.Start()
	defer b.Close()

	id := testData.Nodes[0].n.ID

	channels := []chan *tailcfg.MapResponse{
		make(chan *tailcfg.MapResponse, 1),
		make(chan *tailcfg.MapResponse, 1),
	}
	for _, ch := range channels {
		require.NoError(t, b.AddNode(id, ch, tailcfg.CurrentCapabilityVersion, nil))
		require.NotEmpty(
			t,
			expectReceive(t, ch, "permissive initial map").PacketFilters["base"],
		)

		ch <- testMapResponse()
	}

	nc, ok := b.nodes.Load(id)
	require.True(t, ok)

	older := nc.connections[0]
	_, err := testData.State.SetPolicy([]byte(`{"acls":[]}`))
	require.NoError(t, err)
	b.AddWork(
		change.PingNode(id, &tailcfg.PingRequest{URL: "https://ping"}),
		change.PolicyOnly(),
	)

	revoked := [2]bool{}

	for tick := range 8 {
		side := tick % 2
		select {
		case resp := <-channels[side]:
			if resp.PacketFilters != nil {
				require.Empty(
					t,
					resp.PacketFilters["base"],
					"revocation must deny access",
				)

				revoked[side] = true
			}
		default:
		}

		b.processBatchedChanges()
		require.Eventually(
			t,
			func() bool { return !nc.inFlight.Load() },
			time.Second,
			time.Millisecond,
		)

		if (revoked[0] || older.closed.Load()) && revoked[1] {
			break
		}
	}

	require.True(
		t,
		revoked[0] || older.closed.Load(),
		"older stream must be revoked or evicted",
	)
	require.True(
		t,
		revoked[1],
		"alternating progress must not strand revocation behind the ping",
	)
	require.Zero(t, b.workErrors.Load())
}

func TestPendingFullAbsorbsRetriedPingPrefix(t *testing.T) {
	nc := newMultiChannelNodeConn(1, nil)
	nc.collapsePendingToFull(
		[]change.Change{change.PingNode(1, &tailcfg.PingRequest{URL: "https://new"})},
	)
	nc.finishBundle(
		time.Now(),
		change.PingNode(1, &tailcfg.PingRequest{URL: "https://old"}),
	)
	nc.appendPending(change.NodeOnline(2))

	pending := nc.drainPending()
	require.Len(t, pending, 3)
	require.True(t, pending[0].IsFull(), "a newer full must absorb older retried state")
	require.Equal(t, "https://old", pending[1].PingRequest.URL)
	require.Equal(t, "https://new", pending[2].PingRequest.URL)
}

// ============================================================================
// multiChannelNodeConn.send() Tests
// ============================================================================

func TestMultiChannelSend_AllSuccess(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)

	// Create 3 buffered channels (all will succeed)
	channels := make([]chan *tailcfg.MapResponse, 3)
	for i := range channels {
		channels[i] = make(chan *tailcfg.MapResponse, 1)
		mc.addConnection(makeConnectionEntry(fmt.Sprintf("conn-%d", i), channels[i]))
	}

	data := testMapResponse()
	err := mc.send(data)

	require.NoError(t, err)
	assert.Equal(
		t,
		3,
		mc.getActiveConnectionCount(),
		"all connections should remain active after success",
	)

	// Verify all channels received the data
	for i, ch := range channels {
		received := expectReceive(t, ch, fmt.Sprintf("channel %d should receive data", i))
		assert.Equal(t, data, received)
	}
}

func TestMultiChannelSend_PartialFailure(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)

	// 2 buffered channels (will succeed) + 1 unbuffered (will timeout)
	goodCh1 := make(chan *tailcfg.MapResponse, 1)
	goodCh2 := make(chan *tailcfg.MapResponse, 1)
	badCh := make(chan *tailcfg.MapResponse) // unbuffered, no reader

	mc.addConnection(makeConnectionEntry("good-1", goodCh1))
	bad := makeConnectionEntry("bad", badCh)
	stalled := time.Now().Add(-connectionStallTimeout)
	bad.blockedSince.Store(&stalled)
	mc.addConnection(bad)
	mc.addConnection(makeConnectionEntry("good-2", goodCh2))

	err := mc.send(testMapResponse())

	require.NoError(t, err, "should succeed if at least one connection works")
	assert.Equal(
		t,
		2,
		mc.getActiveConnectionCount(),
		"failed connection should be removed",
	)

	// Good channels should have received data
	expectReceive(t, goodCh1, "good-1 should receive")
	expectReceive(t, goodCh2, "good-2 should receive")
}

func TestMultiChannelSend_AllFail(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)

	// All unbuffered channels with no readers
	for i := range 3 {
		ch := make(chan *tailcfg.MapResponse) // unbuffered
		entry := makeConnectionEntry(fmt.Sprintf("bad-%d", i), ch)
		stalled := time.Now().Add(-connectionStallTimeout)
		entry.blockedSince.Store(&stalled)
		mc.addConnection(entry)
	}

	err := mc.send(testMapResponse())

	require.Error(t, err, "should return error when all connections fail")
	assert.Equal(
		t,
		0,
		mc.getActiveConnectionCount(),
		"all failed connections should be removed",
	)
}

func TestMultiChannelSend_ZeroConnections(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)

	err := mc.send(testMapResponse())

	require.ErrorIs(
		t,
		err,
		errNoActiveConnections,
		"sending to node with 0 connections should return errNoActiveConnections "+
			"so callers skip updateSentPeers (prevents phantom peer state)",
	)
}

func TestMultiChannelSend_NilData(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)
	ch := make(chan *tailcfg.MapResponse, 1)
	mc.addConnection(makeConnectionEntry("conn", ch))

	err := mc.send(nil)

	require.NoError(t, err, "nil data should return nil immediately")
	expectNoReceive(t, ch, 10*time.Millisecond, "nil data should not be sent")
}

func TestMultiChannelSend_FailedConnectionRemoved(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)

	goodCh := make(chan *tailcfg.MapResponse, 10) // large buffer
	badCh := make(chan *tailcfg.MapResponse)      // unbuffered, will timeout

	mc.addConnection(makeConnectionEntry("good", goodCh))
	bad := makeConnectionEntry("bad", badCh)
	stalled := time.Now().Add(-connectionStallTimeout)
	bad.blockedSince.Store(&stalled)
	mc.addConnection(bad)

	assert.Equal(t, 2, mc.getActiveConnectionCount())

	// First send: bad connection removed
	err := mc.send(testMapResponse())
	require.NoError(t, err)
	assert.Equal(t, 1, mc.getActiveConnectionCount())

	// Second send: only good connection remains, should succeed
	err = mc.send(testMapResponse())
	require.NoError(t, err)
	assert.Equal(t, 1, mc.getActiveConnectionCount())
}

func TestMultiChannelSend_UpdateCount(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)
	ch := make(chan *tailcfg.MapResponse, 10)
	mc.addConnection(makeConnectionEntry("conn", ch))

	assert.Equal(t, int64(0), mc.updateCount.Load())

	_ = mc.send(testMapResponse())
	assert.Equal(t, int64(1), mc.updateCount.Load())

	_ = mc.send(testMapResponse())
	assert.Equal(t, int64(2), mc.updateCount.Load())
}

// ============================================================================
// multiChannelNodeConn.close() Tests
// ============================================================================

func TestMultiChannelClose_MarksEntriesClosed(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)

	entries := make([]*connectionEntry, 3)
	for i := range entries {
		ch := make(chan *tailcfg.MapResponse, 1)
		entries[i] = makeConnectionEntry(fmt.Sprintf("conn-%d", i), ch)
		mc.addConnection(entries[i])
	}

	mc.close()

	for i, entry := range entries {
		assert.True(t, entry.closed.Load(), "entry %d should be marked as closed", i)
	}
}

func TestMultiChannelClose_PreventsSendPanic(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)
	ch := make(chan *tailcfg.MapResponse, 1)
	entry := makeConnectionEntry("conn", ch)
	mc.addConnection(entry)

	mc.close()

	// After close, connectionEntry.send should return errConnectionClosed
	// (not panic on send to closed channel)
	err := entry.send(testMapResponse())
	require.ErrorIs(
		t,
		err,
		errConnectionClosed,
		"send after close should return errConnectionClosed, not panic",
	)
}

func TestAddToBatch_NodeRemovedStopsSession(t *testing.T) {
	lb := setupLightweightBatcher(t, 1, 1)
	defer lb.cleanup()

	mc, ok := lb.b.nodes.Load(1)
	require.True(t, ok)

	stopped := make(chan struct{})

	mc.mutex.Lock()
	mc.connections[0].stop = func() { close(stopped) }
	mc.mutex.Unlock()

	lb.b.AddWork(change.NodeRemoved(1)...)

	// addToBatch runs synchronously, so the session must already be stopped.
	select {
	case <-stopped:
	default:
		t.Fatal(
			"deleting a node must stop its map session, otherwise the long poll is orphaned",
		)
	}

	_, stillTracked := lb.b.nodes.Load(1)
	assert.False(
		t,
		stillTracked,
		"deleted node should no longer be tracked by the batcher",
	)
	assert.Equal(t, int64(0), lb.b.totalNodes.Load())
}

func TestAddToBatch_PeersRemovedKeepsSession(t *testing.T) {
	lb := setupLightweightBatcher(t, 1, 1)
	defer lb.cleanup()

	mc, ok := lb.b.nodes.Load(1)
	require.True(t, ok)

	stopped := make(chan struct{})

	mc.mutex.Lock()
	mc.connections[0].stop = func() { close(stopped) }
	mc.mutex.Unlock()

	lb.b.AddWork(change.PeersRemoved(1))

	select {
	case <-stopped:
		t.Fatal("a peer visibility delta must not stop the peer's own map session")
	default:
	}

	_, stillTracked := lb.b.nodes.Load(1)
	assert.True(
		t,
		stillTracked,
		"a visible peer removal must remain tracked by the batcher",
	)
	assert.Equal(t, int64(1), lb.b.totalNodes.Load())
}

// ============================================================================
// multiChannelNodeConn connection management Tests
// ============================================================================

func TestMultiChannelNodeConn_AddRemoveConnections(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)

	ch1 := make(chan *tailcfg.MapResponse, 1)
	ch2 := make(chan *tailcfg.MapResponse, 1)
	ch3 := make(chan *tailcfg.MapResponse, 1)

	// Add connections
	mc.addConnection(makeConnectionEntry("c1", ch1))
	assert.Equal(t, 1, mc.getActiveConnectionCount())
	assert.True(t, mc.hasActiveConnections())

	mc.addConnection(makeConnectionEntry("c2", ch2))
	mc.addConnection(makeConnectionEntry("c3", ch3))
	assert.Equal(t, 3, mc.getActiveConnectionCount())

	// Remove by channel pointer
	assert.True(t, mc.removeConnectionByChannel(ch2))
	assert.Equal(t, 2, mc.getActiveConnectionCount())

	// Remove non-existent channel
	nonExistentCh := make(chan *tailcfg.MapResponse)
	assert.False(t, mc.removeConnectionByChannel(nonExistentCh))
	assert.Equal(t, 2, mc.getActiveConnectionCount())

	// Remove remaining
	assert.True(t, mc.removeConnectionByChannel(ch1))
	assert.True(t, mc.removeConnectionByChannel(ch3))
	assert.Equal(t, 0, mc.getActiveConnectionCount())
	assert.False(t, mc.hasActiveConnections())
}

func TestMultiChannelNodeConn_Version(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)

	// No connections - version should be 0
	assert.Equal(t, tailcfg.CapabilityVersion(0), mc.version())

	// Add connection with version 100
	ch := make(chan *tailcfg.MapResponse, 1)
	entry := makeConnectionEntry("conn", ch)
	entry.version = tailcfg.CapabilityVersion(100)
	mc.addConnection(entry)

	assert.Equal(t, tailcfg.CapabilityVersion(100), mc.version())
}

// ============================================================================
// computePeerDiff Tests
// ============================================================================

func TestComputePeerDiff(t *testing.T) {
	tests := []struct {
		name        string
		tracked     []tailcfg.NodeID // peers previously sent to client
		current     []tailcfg.NodeID // peers visible now
		wantRemoved []tailcfg.NodeID // expected removed peers
	}{
		{
			name:        "no_changes",
			tracked:     ids(1, 2, 3),
			current:     ids(1, 2, 3),
			wantRemoved: nil,
		},
		{
			name:        "one_removed",
			tracked:     ids(1, 2, 3),
			current:     ids(1, 3),
			wantRemoved: ids(2),
		},
		{
			name:        "multiple_removed",
			tracked:     ids(1, 2, 3, 4, 5),
			current:     ids(2, 4),
			wantRemoved: ids(1, 3, 5),
		},
		{
			name:        "all_removed",
			tracked:     ids(1, 2, 3),
			current:     nil,
			wantRemoved: ids(1, 2, 3),
		},
		{
			name:        "peers_added_no_removal",
			tracked:     ids(1),
			current:     ids(1, 2, 3),
			wantRemoved: nil,
		},
		{
			name:        "empty_tracked",
			tracked:     nil,
			current:     ids(1, 2, 3),
			wantRemoved: nil,
		},
		{
			name:        "both_empty",
			tracked:     nil,
			current:     nil,
			wantRemoved: nil,
		},
		{
			name:        "disjoint_sets",
			tracked:     ids(1, 2, 3),
			current:     ids(4, 5, 6),
			wantRemoved: ids(1, 2, 3),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mc := newMultiChannelNodeConn(1, nil)

			// Populate tracked peers
			for _, id := range tt.tracked {
				mc.lastSentPeers.Store(id, struct{}{})
			}

			got := mc.computePeerDiff(tt.current)

			assert.ElementsMatch(
				t,
				tt.wantRemoved,
				got,
				"removed peers should match expected",
			)
		})
	}
}

// ============================================================================
// updateSentPeers Tests
// ============================================================================

func TestUpdateSentPeers(t *testing.T) {
	t.Run("full_peer_list_replaces_all", func(t *testing.T) {
		mc := newMultiChannelNodeConn(1, nil)
		// Pre-populate with old peers
		mc.lastSentPeers.Store(tailcfg.NodeID(100), struct{}{})
		mc.lastSentPeers.Store(tailcfg.NodeID(200), struct{}{})

		// Send full peer list
		mc.updateSentPeers(testMapResponseWithPeers(1, 2, 3))

		// Old peers should be gone
		_, exists := mc.lastSentPeers.Load(tailcfg.NodeID(100))
		assert.False(t, exists, "old peer 100 should be cleared")

		// New peers should be tracked
		for _, id := range ids(1, 2, 3) {
			_, exists := mc.lastSentPeers.Load(id)
			assert.True(t, exists, "peer %d should be tracked", id)
		}
	})

	t.Run("incremental_add_via_PeersChanged", func(t *testing.T) {
		mc := newMultiChannelNodeConn(1, nil)
		mc.lastSentPeers.Store(tailcfg.NodeID(1), struct{}{})

		resp := testMapResponse()
		resp.PeersChanged = []*tailcfg.Node{{ID: 2}, {ID: 3}}
		mc.updateSentPeers(resp)

		// All three should be tracked
		for _, id := range ids(1, 2, 3) {
			_, exists := mc.lastSentPeers.Load(id)
			assert.True(t, exists, "peer %d should be tracked", id)
		}
	})

	t.Run("incremental_remove_via_PeersRemoved", func(t *testing.T) {
		mc := newMultiChannelNodeConn(1, nil)
		mc.lastSentPeers.Store(tailcfg.NodeID(1), struct{}{})
		mc.lastSentPeers.Store(tailcfg.NodeID(2), struct{}{})
		mc.lastSentPeers.Store(tailcfg.NodeID(3), struct{}{})

		resp := testMapResponse()
		resp.PeersRemoved = ids(2)
		mc.updateSentPeers(resp)

		_, exists1 := mc.lastSentPeers.Load(tailcfg.NodeID(1))
		_, exists2 := mc.lastSentPeers.Load(tailcfg.NodeID(2))
		_, exists3 := mc.lastSentPeers.Load(tailcfg.NodeID(3))

		assert.True(t, exists1, "peer 1 should remain")
		assert.False(t, exists2, "peer 2 should be removed")
		assert.True(t, exists3, "peer 3 should remain")
	})

	t.Run("nil_response_is_noop", func(t *testing.T) {
		mc := newMultiChannelNodeConn(1, nil)
		mc.lastSentPeers.Store(tailcfg.NodeID(1), struct{}{})

		mc.updateSentPeers(nil)

		_, exists := mc.lastSentPeers.Load(tailcfg.NodeID(1))
		assert.True(t, exists, "nil response should not change tracked peers")
	})

	t.Run("full_then_incremental_sequence", func(t *testing.T) {
		mc := newMultiChannelNodeConn(1, nil)

		// Step 1: Full peer list
		mc.updateSentPeers(testMapResponseWithPeers(1, 2, 3))

		// Step 2: Add peer 4
		resp := testMapResponse()
		resp.PeersChanged = []*tailcfg.Node{{ID: 4}}
		mc.updateSentPeers(resp)

		// Step 3: Remove peer 2
		resp2 := testMapResponse()
		resp2.PeersRemoved = ids(2)
		mc.updateSentPeers(resp2)

		// Should have 1, 3, 4
		for _, id := range ids(1, 3, 4) {
			_, exists := mc.lastSentPeers.Load(id)
			assert.True(t, exists, "peer %d should be tracked", id)
		}

		_, exists := mc.lastSentPeers.Load(tailcfg.NodeID(2))
		assert.False(t, exists, "peer 2 should have been removed")
	})

	t.Run("empty_full_peer_list_clears_all", func(t *testing.T) {
		mc := newMultiChannelNodeConn(1, nil)
		mc.lastSentPeers.Store(tailcfg.NodeID(1), struct{}{})
		mc.lastSentPeers.Store(tailcfg.NodeID(2), struct{}{})

		// Empty Peers slice (not nil) means "no peers"
		resp := testMapResponse()
		resp.Peers = []*tailcfg.Node{} // empty, not nil
		mc.updateSentPeers(resp)

		count := 0

		mc.lastSentPeers.Range(func(_ tailcfg.NodeID, _ struct{}) bool {
			count++
			return true
		})
		assert.Equal(t, 0, count, "empty peer list should clear all tracking")
	})
}

// ============================================================================
// generateMapResponse Tests (branching logic only, no DB needed)
// ============================================================================

func TestGenerateMapResponse_EmptyChange(t *testing.T) {
	mc := newMockNodeConnection(1)

	resp, err := generateMapResponse(mc, nil, change.Change{})

	require.NoError(t, err)
	assert.Nil(t, resp, "empty change should return nil response")
}

func TestGenerateMapResponse_InvalidNodeID(t *testing.T) {
	mc := newMockNodeConnection(0) // Invalid ID

	resp, err := generateMapResponse(mc, &mapper{}, change.DERPMap())

	require.ErrorIs(t, err, ErrInvalidNodeID)
	assert.Nil(t, resp)
}

func TestGenerateMapResponse_NilMapper(t *testing.T) {
	mc := newMockNodeConnection(1)

	resp, err := generateMapResponse(mc, nil, change.DERPMap())

	require.ErrorIs(t, err, ErrMapperNil)
	assert.Nil(t, resp)
}

func TestGenerateMapResponse_SelfOnlyOtherNode(t *testing.T) {
	mc := newMockNodeConnection(1)

	// SelfUpdate targeted at node 99 should be skipped for node 1
	ch := change.SelfUpdate(99)
	resp, err := generateMapResponse(mc, &mapper{}, ch)

	require.NoError(t, err)
	assert.Nil(t, resp, "self-only change targeted at different node should return nil")
}

func TestGenerateMapResponse_SelfOnlySameNode(t *testing.T) {
	// SelfUpdate targeted at node 1: IsSelfOnly()=true and TargetNode==nodeID
	// This should NOT be short-circuited - it should attempt to generate.
	// We verify the routing logic by checking that the change is not empty
	// and not filtered out (unlike SelfOnlyOtherNode above).
	ch := change.SelfUpdate(1)
	assert.False(t, ch.IsEmpty(), "SelfUpdate should not be empty")
	assert.True(t, ch.IsSelfOnly(), "SelfUpdate should be self-only")
	assert.True(t, ch.ShouldSendToNode(1), "should be sent to target node")
	assert.False(t, ch.ShouldSendToNode(2), "should NOT be sent to other nodes")
}

// ============================================================================
// handleNodeChange Tests
// ============================================================================

func TestHandleNodeChange_NilConnection(t *testing.T) {
	err := handleNodeChange(nil, nil, change.DERPMap())

	assert.ErrorIs(t, err, ErrNodeConnectionNil)
}

func TestHandleNodeChange_EmptyChange(t *testing.T) {
	mc := newMockNodeConnection(1)

	err := handleNodeChange(mc, nil, change.Change{})

	require.NoError(t, err, "empty change should not send anything")
	assert.Empty(t, mc.getSent(), "no data should be sent for empty change")
}

var errConnectionBroken = errors.New("connection broken")

func TestHandleNodeChange_SendError(t *testing.T) {
	mc := newMockNodeConnection(1).withSendError(errConnectionBroken)

	// Need a real mapper for this test - we can't easily mock it.
	// Instead, test that when generateMapResponse returns nil data,
	// no send occurs. The send error path requires a valid MapResponse
	// which requires a mapper with state.
	// So we test the nil-data path here.
	err := handleNodeChange(mc, nil, change.Change{})
	assert.NoError(t, err, "empty change produces nil data, no send needed")
}

func TestHandleNodeChange_NilDataNoSend(t *testing.T) {
	mc := newMockNodeConnection(1)

	// SelfUpdate targeted at different node produces nil data
	ch := change.SelfUpdate(99)
	err := handleNodeChange(mc, &mapper{}, ch)

	require.NoError(t, err, "nil data should not cause error")
	assert.Empty(t, mc.getSent(), "nil data should not trigger send")
}

// ============================================================================
// connectionEntry concurrent safety Tests
// ============================================================================

func TestConnectionEntry_ConcurrentSends(t *testing.T) {
	ch := make(chan *tailcfg.MapResponse, 100)
	entry := makeConnectionEntry("concurrent", ch)

	var (
		wg           sync.WaitGroup
		successCount atomic.Int64
	)

	// 50 goroutines sending concurrently

	for range 50 {
		wg.Go(func() {
			err := entry.send(testMapResponse())
			if err == nil {
				successCount.Add(1)
			}
		})
	}

	wg.Wait()

	assert.Equal(
		t,
		int64(50),
		successCount.Load(),
		"all sends to buffered channel should succeed",
	)

	// Drain and count
	count := 0

	for range len(ch) {
		<-ch

		count++
	}

	assert.Equal(t, 50, count, "all 50 messages should be on channel")
}

func TestConnectionEntry_ConcurrentSendAndClose(t *testing.T) {
	ch := make(chan *tailcfg.MapResponse, 100)
	entry := makeConnectionEntry("race", ch)

	var (
		wg       sync.WaitGroup
		panicked atomic.Bool
	)

	// Goroutines sending rapidly

	for range 20 {
		wg.Go(func() {
			defer func() {
				if r := recover(); r != nil {
					panicked.Store(true)
				}
			}()

			for range 10 {
				_ = entry.send(testMapResponse())
			}
		})
	}

	// Close midway through

	wg.Go(func() {
		//nolint:forbidigo // concurrency test coordination
		time.Sleep(1 * time.Millisecond)
		entry.closed.Store(true)
	})

	wg.Wait()

	assert.False(t, panicked.Load(), "concurrent send and close should not panic")
}

// ============================================================================
// multiChannelNodeConn concurrent Tests
// ============================================================================

func TestMultiChannelSend_ConcurrentAddAndSend(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)

	// Start with one connection
	ch1 := make(chan *tailcfg.MapResponse, 100)
	mc.addConnection(makeConnectionEntry("initial", ch1))

	var (
		wg       sync.WaitGroup
		panicked atomic.Bool
	)

	// Goroutine adding connections

	wg.Go(func() {
		defer func() {
			if r := recover(); r != nil {
				panicked.Store(true)
			}
		}()

		for i := range 10 {
			ch := make(chan *tailcfg.MapResponse, 100)
			mc.addConnection(makeConnectionEntry(fmt.Sprintf("added-%d", i), ch))
		}
	})

	// Goroutine sending data

	wg.Go(func() {
		defer func() {
			if r := recover(); r != nil {
				panicked.Store(true)
			}
		}()

		for range 20 {
			_ = mc.send(testMapResponse())
		}
	})

	wg.Wait()

	assert.False(
		t,
		panicked.Load(),
		"concurrent add and send should not panic (mutex protects both)",
	)
}

func TestMultiChannelSend_ConcurrentRemoveAndSend(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)

	channels := make([]chan *tailcfg.MapResponse, 10)
	for i := range channels {
		channels[i] = make(chan *tailcfg.MapResponse, 100)
		mc.addConnection(makeConnectionEntry(fmt.Sprintf("conn-%d", i), channels[i]))
	}

	var (
		wg       sync.WaitGroup
		panicked atomic.Bool
	)

	// Goroutine removing connections

	wg.Go(func() {
		defer func() {
			if r := recover(); r != nil {
				panicked.Store(true)
			}
		}()

		for _, ch := range channels {
			mc.removeConnectionByChannel(ch)
		}
	})

	// Goroutine sending data concurrently

	wg.Go(func() {
		defer func() {
			if r := recover(); r != nil {
				panicked.Store(true)
			}
		}()

		for range 20 {
			_ = mc.send(testMapResponse())
		}
	})

	wg.Wait()

	assert.False(t, panicked.Load(), "concurrent remove and send should not panic")
}

// ============================================================================
// Regression test for H3 (lifecycle)
// ============================================================================

// TestBatcher_CloseWaitsForWorkers is a regression guard for H3.
// Before the fix, Close() would tear down node connections while workers
// were potentially still running, risking sends on closed channels.
// The fix added sync.WaitGroup tracking so Close() blocks until all
// worker goroutines exit.
func TestBatcher_CloseWaitsForWorkers(t *testing.T) {
	b := NewBatcher(50*time.Millisecond, 4, nil)

	startLabelled(b, t.Name())

	// 1 doWork + 4 workers.
	require.Eventually(t, func() bool {
		return batcherGoroutines(t.Name()) == 5
	}, time.Second, 5*time.Millisecond, "expected doWork + 4 workers to be running")

	// Close should block until all workers have exited.
	b.Close()

	assert.Zero(
		t,
		batcherGoroutines(t.Name()),
		"batcher goroutines still running after Close()",
	)
}

// TestBatcher_CloseThenStartIsNoop verifies the lifecycle contract:
// once a Batcher has been started, calling Start() again is a no-op
// (the started flag prevents double-start).
func TestBatcher_CloseThenStartIsNoop(t *testing.T) {
	b := NewBatcher(50*time.Millisecond, 2, nil)

	startLabelled(b, t.Name())
	b.Close()

	// Second Start should be a no-op because started is already true.
	startLabelled(b, t.Name())

	// Allow a moment for any hypothetical goroutine to appear.
	<-time.After(10 * time.Millisecond) //nolint:forbidigo // test timing

	assert.Zero(
		t,
		batcherGoroutines(t.Name()),
		"Start() after Close() should not spawn new goroutines",
	)
}

// startLabelled starts b under a pprof label that its goroutines inherit, so
// batcherGoroutines counts them and nothing else.
func startLabelled(b *Batcher, label string) {
	pprof.Do(context.Background(), pprof.Labels("batcher", label), func(context.Context) {
		b.Start()
	})
}

// batcherGoroutines counts goroutines in Batcher code started by startLabelled
// with label. A runtime.NumGoroutine delta also moves when goroutines other
// tests left behind exit.
func batcherGoroutines(label string) int {
	var buf bytes.Buffer

	_ = pprof.Lookup("goroutine").WriteTo(&buf, 1)

	want := fmt.Sprintf(`"batcher":%q`, label)
	total := 0

	for group := range strings.SplitSeq(buf.String(), "\n\n") {
		if !strings.Contains(group, want) || !strings.Contains(group, ".(*Batcher).") {
			continue
		}

		for line := range strings.Lines(group) {
			if n, _, ok := strings.Cut(line, " @ "); ok {
				c, _ := strconv.Atoi(n)
				total += c
			}
		}
	}

	return total
}

// TestBatcher_CloseStopsTicker verifies that Close() stops the internal
// ticker, preventing resource leaks.
func TestBatcher_CloseStopsTicker(t *testing.T) {
	b := NewBatcher(10*time.Millisecond, 1, nil)

	b.Start()
	b.Close()

	// After Close, the ticker should be stopped. Reading from a stopped
	// ticker's channel should not deliver any values.
	select {
	case <-b.tick.C:
		t.Fatal("ticker fired after Close(); ticker.Stop() was not called")
	case <-time.After(50 * time.Millisecond): //nolint:forbidigo // test timing
		// Expected: no tick received.
	}
}

// ============================================================================
// Regression tests for M1, M3, M7
// ============================================================================

// TestBatcher_CloseBeforeStart_DoesNotHang is a regression guard for M1.
// Before the fix, done was nil until Start() was called. queueWork and
// MapResponseFromChange select on done, so a nil channel would block
// forever when workCh was full. With done initialized in NewBatcher,
// Close() can be called safely before Start().
func TestBatcher_CloseBeforeStart_DoesNotHang(t *testing.T) {
	b := NewBatcher(50*time.Millisecond, 2, nil)

	// Close without Start must not panic or hang.
	done := make(chan struct{})

	go func() {
		b.Close()
		close(done)
	}()

	select {
	case <-done:
		// Success: Close returned promptly.
	case <-time.After(2 * time.Second): //nolint:forbidigo // test timing
		t.Fatal("Close() before Start() hung; done channel was likely nil")
	}
}

// TestBatcher_QueueWorkAfterClose_DoesNotHang verifies that queueWork
// returns immediately via the done channel when the batcher is closed,
// even without Start() having been called.
func TestBatcher_QueueWorkAfterClose_DoesNotHang(t *testing.T) {
	b := NewBatcher(50*time.Millisecond, 1, nil)
	b.Close()

	done := make(chan struct{})

	go func() {
		// queueWork selects on done; with done closed this must return.
		b.queueWork(work{})
		close(done)
	}()

	select {
	case <-done:
		// Success
	case <-time.After(2 * time.Second): //nolint:forbidigo // test timing
		t.Fatal("queueWork hung after Close(); done channel select not working")
	}
}

// TestIsConnected_FalseAfterAddNodeFailure is a regression guard for M3.
// Before the fix, AddNode error paths removed the connection but did not
// mark the node as disconnected. IsConnected would return true for a
// node with zero active connections.
func TestIsConnected_FalseAfterAddNodeFailure(t *testing.T) {
	b := NewBatcher(50*time.Millisecond, 2, nil)
	b.Start()

	defer b.Close()

	id := types.NodeID(42)

	// Pre-create the node entry so AddNode reuses it, and set up a
	// multiChannelNodeConn with no mapper so MapResponseFromChange will fail.
	// markConnected() simulates a previous session leaving it connected.
	nc := newMultiChannelNodeConn(id, nil)
	nc.markConnected()
	b.nodes.Store(id, nc)

	ch := make(chan *tailcfg.MapResponse, 1)

	err := b.AddNode(id, ch, 100, func() {})
	require.Error(t, err, "AddNode should fail with nil mapper")

	// After failure, the node should NOT be reported as connected.
	assert.False(
		t,
		b.IsConnected(id),
		"IsConnected should return false after AddNode failure with no remaining connections",
	)
}

// TestRemoveConnectionAtIndex_NilsTrailingSlot is a regression guard for M7.
// Before the fix, removeConnectionAtIndexLocked used append(s[:i], s[i+1:]...)
// which left a stale pointer in the backing array's last slot. The fix
// uses copy + explicit nil of the trailing element.
func TestRemoveConnectionAtIndex_NilsTrailingSlot(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)

	// Manually add three entries under the lock.
	entries := make([]*connectionEntry, 3)
	for i := range entries {
		entries[i] = &connectionEntry{
			done: make(chan struct{}),
			id:   fmt.Sprintf("conn-%d", i),
			c:    make(chan<- *tailcfg.MapResponse),
		}
	}

	mc.mutex.Lock()
	mc.connections = append(mc.connections, entries...)

	// Remove the middle entry (index 1).
	removed := mc.removeConnectionAtIndexLocked(1, false)
	require.Equal(t, entries[1], removed)

	// After removal, len should be 2 and the backing array slot at
	// index 2 (the old len-1) should be nil.
	require.Len(t, mc.connections, 2)
	assert.Equal(t, entries[0], mc.connections[0])
	assert.Equal(t, entries[2], mc.connections[1])

	// Check the backing array directly: the slot just past the new
	// length must be nil to avoid retaining the pointer.
	backing := mc.connections[:3]
	assert.Nil(
		t,
		backing[2],
		"trailing slot in backing array should be nil after removal",
	)

	mc.mutex.Unlock()
}

// A node chooses how many map streams it opens and each pins a session, so
// past the limit a new connection replaces the oldest.
func TestAddConnectionWithLimit_StopsOldest(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)

	var stopped []int

	for i := range maxConcurrentMapSessionsPerNode + 3 {
		entry := makeConnectionEntry(
			fmt.Sprintf("conn-%d", i),
			make(chan *tailcfg.MapResponse, 1),
		)
		entry.stop = func() { stopped = append(stopped, i) }
		mc.addConnectionWithLimit(entry, maxConcurrentMapSessionsPerNode)
	}

	assert.Equal(
		t,
		maxConcurrentMapSessionsPerNode,
		mc.getActiveConnectionCount(),
	)
	assert.Equal(
		t,
		[]int{0, 1, 2},
		stopped,
		"the oldest connections should be stopped, each once",
	)

	// The newest connections are the ones kept, in arrival order.
	mc.mutex.RLock()
	assert.Equal(
		t,
		"conn-3",
		mc.connections[0].id,
	)
	assert.Equal(
		t,
		fmt.Sprintf("conn-%d", maxConcurrentMapSessionsPerNode+2),
		mc.connections[len(mc.connections)-1].id,
	)
	mc.mutex.RUnlock()
}

// ============================================================================
// SSHPolicy delta Tests
// ============================================================================

func sshPolicyForUser(user string) *tailcfg.SSHPolicy {
	return &tailcfg.SSHPolicy{Rules: []*tailcfg.SSHRule{{
		Principals: []*tailcfg.SSHPrincipal{{NodeIP: "100.64.0.1"}},
		SSHUsers:   map[string]string{user: user},
		Action:     &tailcfg.SSHAction{Accept: true},
	}}}
}

func emptySSHPolicy() *tailcfg.SSHPolicy {
	return &tailcfg.SSHPolicy{Rules: []*tailcfg.SSHRule{}}
}

func TestMultiChannelSend_SSHPolicyOnlyWhenChanged(t *testing.T) {
	tests := []struct {
		name       string
		last, next *tailcfg.SSHPolicy
		wantSent   bool
	}{
		{"unchanged empty", emptySSHPolicy(), emptySSHPolicy(), false},
		{"unchanged rules", sshPolicyForUser("root"), sshPolicyForUser("root"), false},
		{"rules removed", sshPolicyForUser("root"), emptySSHPolicy(), true},
		{"rules changed", sshPolicyForUser("root"), sshPolicyForUser("alice"), true},
		{"none delivered yet", nil, emptySSHPolicy(), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mc := newMultiChannelNodeConn(1, nil)
			ch := make(chan *tailcfg.MapResponse, 1)
			entry := makeConnectionEntry("conn", ch)
			entry.lastSSHPolicy.Store(tt.last)
			mc.addConnection(entry)

			data := testMapResponse()
			data.PacketFilters = map[string][]tailcfg.FilterRule{"base": nil}
			data.SSHPolicy = tt.next

			require.NoError(t, mc.send(data))

			got := expectReceive(t, ch, "connection should receive the response")
			assert.Equal(
				t,
				data.PacketFilters,
				got.PacketFilters,
				"other fields must be kept",
			)

			if tt.wantSent {
				assert.Same(t, tt.next, got.SSHPolicy)
			} else {
				assert.Nil(t, got.SSHPolicy)
			}

			assert.Same(
				t,
				tt.next,
				entry.lastSSHPolicy.Load(),
				"latest copy must be stored",
			)
			assert.Same(
				t,
				tt.next,
				data.SSHPolicy,
				"shared response must not be modified",
			)
		})
	}
}

// TestMultiChannelSend_SSHPolicyPerConnection pins per-connection tracking:
// connections of one node can hold different policies, e.g. one that missed
// deltas while its initial map was in flight.
func TestMultiChannelSend_SSHPolicyPerConnection(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)

	chA := make(chan *tailcfg.MapResponse, 1)
	chB := make(chan *tailcfg.MapResponse, 1)
	a := makeConnectionEntry("a", chA)
	b := makeConnectionEntry("b", chB)

	a.lastSSHPolicy.Store(sshPolicyForUser("alice"))
	b.lastSSHPolicy.Store(sshPolicyForUser("root"))
	mc.addConnection(a)
	mc.addConnection(b)

	data := testMapResponse()
	data.Domain = "example.com"
	data.SSHPolicy = sshPolicyForUser("alice")

	require.NoError(t, mc.send(data))

	assert.Nil(t, expectReceive(t, chA, "a").SSHPolicy, "a already holds this policy")
	assert.Same(
		t,
		data.SSHPolicy,
		expectReceive(t, chB, "b").SSHPolicy,
		"b holds an older policy",
	)
}

func TestPartialPeerAdditionThenRevocation(t *testing.T) {
	td, cleanup := setupBatcherWithTestData(t, NewBatcherAndMapper, 2, 1, 1)
	defer cleanup()

	_, err := td.State.SetPolicy([]byte(`{"acls":[]}`))
	require.NoError(t, err)

	b := NewBatcher(time.Hour, 1, td.Batcher.mapper)

	b.Start()
	defer b.Close()

	id := td.Nodes[0].n.ID
	fast := make(chan *tailcfg.MapResponse, 10)
	slow := make(chan *tailcfg.MapResponse, 1)

	require.NoError(t, b.AddNode(id, fast, tailcfg.CurrentCapabilityVersion, nil))
	require.NoError(t, b.AddNode(id, slow, tailcfg.CurrentCapabilityVersion, nil))
	require.Empty(t, (<-fast).Peers)
	require.Empty(t, (<-slow).Peers)

	slow <- testMapResponse()

	nc, _ := b.nodes.Load(id)
	_, err = td.State.SetPolicy(
		[]byte(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`),
	)
	require.NoError(t, err)
	b.AddWork(change.PolicyChange())
	b.processBatchedChanges()
	require.Eventually(
		t,
		func() bool { return !nc.inFlight.Load() },
		time.Second,
		time.Millisecond,
	)
	accepted := expectReceive(t, fast, "partial addition")
	require.Len(t, accepted.PeersChanged, 1)
	peer := accepted.PeersChanged[0].ID
	_, committed := nc.lastSentPeers.Load(peer)
	require.False(t, committed, "backpressure must not advance confirmed peer tracking")

	_, err = td.State.SetPolicy([]byte(`{"acls":[]}`))
	require.NoError(t, err)
	<-slow
	b.AddWork(change.FullUpdate())
	b.processBatchedChanges()
	require.Eventually(
		t,
		func() bool { return !nc.inFlight.Load() },
		time.Second,
		time.Millisecond,
	)
	require.Equal(
		t,
		[]tailcfg.NodeID{peer},
		expectReceive(
			t,
			fast,
			"revocation must remove partially delivered peer",
		).PeersRemoved,
	)
}

// TestSendSkipsResponseLeftEmptyByStripping: a stream that holds this Node and
// SSHPolicy already has nothing to read, so it gets no frame.
func TestSendSkipsResponseLeftEmptyByStripping(t *testing.T) {
	mc := newMultiChannelNodeConn(1, nil)
	ch := make(chan *tailcfg.MapResponse, 2)
	mc.addConnection(makeConnectionEntry("stream", ch))

	now := time.Now()
	self := &tailcfg.Node{ID: 1}
	ssh := &tailcfg.SSHPolicy{}
	frame := &tailcfg.MapResponse{ControlTime: &now, Node: self, SSHPolicy: ssh}

	require.NoError(t, mc.send(frame))
	require.Len(t, ch, 1)
	<-ch

	require.NoError(t, mc.send(frame))
	require.Empty(t, ch, "nothing new for this stream")
}

func TestEmptyMapResponse(t *testing.T) {
	now := time.Now()

	tests := []struct {
		name string
		resp tailcfg.MapResponse
		want bool
	}{
		{
			"zero",
			tailcfg.MapResponse{},
			true,
		},
		{
			"control_time_only",
			tailcfg.MapResponse{ControlTime: &now},
			true,
		},
		{
			"self",
			tailcfg.MapResponse{Node: &tailcfg.Node{}},
			false,
		},
		{
			"peers_changed",
			tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{{}}},
			false,
		},
		{
			"empty_slice_counts",
			tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{}},
			false,
		},
		{
			"peers_removed",
			tailcfg.MapResponse{PeersRemoved: ids(1)},
			false,
		},
		{
			"patch",
			tailcfg.MapResponse{PeersChangedPatch: []*tailcfg.PeerChange{{}}},
			false,
		},
		{
			"packet_filters",
			tailcfg.MapResponse{
				PacketFilters: map[string][]tailcfg.FilterRule{"base": nil},
			},
			false,
		},
		{
			"ping",
			tailcfg.MapResponse{PingRequest: &tailcfg.PingRequest{}},
			false,
		},
		{
			"keepalive",
			tailcfg.MapResponse{KeepAlive: true},
			false,
		},
		{
			"debug",
			tailcfg.MapResponse{Debug: &tailcfg.Debug{}},
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, emptyMapResponse(&tt.resp))
		})
	}
}

// The update delay clock starts at the oldest change not yet delivered,
// pending or in flight: it never restarts while that change waits.
func TestWaitingSinceIsOldestUndelivered(t *testing.T) {
	nc := newMultiChannelNodeConn(1, nil)
	nc.addConnection(makeConnectionEntry("c", make(chan *tailcfg.MapResponse, 1)))

	ping := change.PingNode(1, &tailcfg.PingRequest{URL: "https://x"})

	require.True(t, nc.waitingSince().IsZero(), "nothing waits")

	nc.appendPending(ping)

	queued := nc.waitingSince()
	require.False(t, queued.IsZero())

	p, since := nc.takePending()
	require.Len(t, p, 1)
	require.Equal(t, queued, since)
	require.Equal(t, queued, nc.waitingSince(), "in flight, it still waits")

	nc.appendPending(ping)
	require.Equal(t, queued, nc.waitingSince(), "a newer change does not hide it")

	nc.finishBundle(since, p...)
	require.Equal(t, queued, nc.waitingSince(), "a retry keeps its start")

	_, since = nc.takePending()
	require.Equal(t, queued, since)
	nc.finishBundle(since)
	require.True(t, nc.waitingSince().IsZero(), "delivered, nothing waits")
}

// A bundle is one update when any of it reached the node, whichever attempt
// that was, and none when it rendered nothing for the node.
func TestUpdateDelayCountsDeliveredBundles(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(t, NewBatcherAndMapper, 1, 2, 10)
	defer cleanup()

	b := NewBatcher(time.Hour, 1, testData.Batcher.mapper)

	b.Start()
	defer b.Close()

	id := testData.Nodes[0].n.ID
	nc := newMultiChannelNodeConn(id, b.mapper)
	ch := make(chan *tailcfg.MapResponse, 10)
	nc.addConnection(makeConnectionEntry("c", ch))
	b.nodes.Store(id, nc)

	// A patch for a peer the node cannot see renders nothing.
	nothing := change.NodeOnline(999)
	ping := change.PingNode(id, &tailcfg.PingRequest{URL: "https://x"})

	process := func(changes ...change.Change) {
		t.Helper()

		if len(changes) > 0 {
			nc.appendPending(changes...)
		}

		b.processBatchedChanges()
		require.Eventually(
			t,
			func() bool { return !nc.inFlight.Load() },
			time.Second,
			time.Millisecond,
		)
	}

	n0, _ := exported(t, updateDelayName)

	process(nothing)

	n, _ := exported(t, updateDelayName)
	require.Equal(t, n0, n, "nothing reached the node")

	process(ping, nothing)

	n, _ = exported(t, updateDelayName)
	require.Equal(t, n0+1, n, "the ping did")

	// An older stream uses up the send budget, so what follows the ping is
	// retried; the retry renders nothing.
	stuck := make(chan *tailcfg.MapResponse, 1)
	stuck <- testMapResponse()

	nc.mutex.Lock()
	nc.connections = append(
		[]*connectionEntry{makeConnectionEntry("stuck", stuck)},
		nc.connections...,
	)
	nc.mutex.Unlock()

	_, sum := exported(t, updateDelayName)
	_, taken := exported(t, deliveredName)

	process(ping, nothing)
	require.False(t, nc.waitingSince().IsZero(), "the rest is retried")

	_, progress := exported(t, deliveredName)
	require.InDelta(t, taken+1, progress, 0, "a part that arrived is progress")

	n, _ = exported(t, updateDelayName)
	require.Equal(t, n0+1, n, "no update while a part waits")

	const wait = 500 * time.Millisecond
	<-time.After(wait)
	process()

	n, after := exported(t, updateDelayName)
	require.Equal(t, n0+2, n, "the first attempt reached the node")
	require.Less(t, after-sum, wait.Seconds(), "and stopped the clock")

	_, progress = exported(t, deliveredName)
	require.InDelta(t, taken+1, progress, 0, "the retry rendered nothing")

	// A delivery of a bundle whose retry was dropped is not this bundle's.
	nc.lastDelivery.Store(1)
	process(nothing)

	n, _ = exported(t, updateDelayName)
	require.Equal(t, n0+2, n)
	require.Zero(t, b.workErrors.Load())
}

const (
	updateDelayName = "headscale_node_update_delay_seconds"
	deliveredName   = "headscale_mapresponse_delivered_total"
)

// exported is the sample count and sum of a histogram as a scrape sees it,
// or 0 and the value of a gauge or counter.
func exported(t *testing.T, name string) (uint64, float64) {
	t.Helper()

	families, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)

	for _, f := range families {
		if f.GetName() != name {
			continue
		}

		m := f.GetMetric()[0]
		if h := m.GetHistogram(); h != nil {
			return h.GetSampleCount(), h.GetSampleSum()
		}

		return 0, m.GetGauge().GetValue() + m.GetCounter().GetValue()
	}

	t.Fatalf("%s is not exported", name)

	return 0, 0
}
