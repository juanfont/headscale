package mapper

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/derp"
	"github.com/juanfont/headscale/hscontrol/policy"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
)

var errNodeNotFoundAfterAdd = errors.New("node not found after adding to batcher")

type batcherFunc func(cfg *types.Config, state *state.State) *Batcher

// batcherTestCase defines a batcher function with a descriptive name for testing.
type batcherTestCase struct {
	name string
	fn   batcherFunc
}

// testBatcherWrapper wraps a real batcher to add online/offline notifications
// that would normally be sent by poll.go in production.
type testBatcherWrapper struct {
	*Batcher

	state *state.State

	// connectGens tracks per-node connect generations so RemoveNode can pass
	// the correct generation to State.Disconnect(), matching production behavior.
	connectGens sync.Map // types.NodeID → uint64
}

func (t *testBatcherWrapper) AddNode(
	id types.NodeID,
	c chan<- *tailcfg.MapResponse,
	version tailcfg.CapabilityVersion,
	stop func(),
) error {
	// Mark node as online in state before AddNode to match production behavior
	// This ensures the NodeStore has correct online status for change processing
	if t.state != nil {
		// Use Connect to properly mark node online in NodeStore and track the
		// generation so RemoveNode can pass it to Disconnect().
		_, gen := t.state.Connect(id)
		t.connectGens.Store(id, gen)
	}

	// First add the node to the real batcher
	err := t.Batcher.AddNode(id, c, version, stop)
	if err != nil {
		return err
	}

	// Send the online notification that poll.go would normally send
	// This ensures other nodes get notified about this node coming online
	node, ok := t.state.GetNodeByID(id)
	if !ok {
		return fmt.Errorf("%w: %d", errNodeNotFoundAfterAdd, id)
	}

	t.AddWork(change.NodeOnline(node.ID()))

	return nil
}

func (t *testBatcherWrapper) RemoveNode(
	id types.NodeID,
	c chan<- *tailcfg.MapResponse,
) bool {
	// Mark node as offline in state BEFORE removing from batcher
	// This ensures the NodeStore has correct offline status when the change is processed
	if t.state != nil {
		var gen uint64

		if v, ok := t.connectGens.LoadAndDelete(id); ok {
			if g, ok := v.(uint64); ok {
				gen = g
			}
		}

		_, _ = t.state.Disconnect(id, gen)
	}

	// Send the offline notification that poll.go would normally send
	// Do this BEFORE removing from batcher so the change can be processed
	node, ok := t.state.GetNodeByID(id)
	if ok {
		t.AddWork(change.NodeOffline(node.ID(), time.Time{}))
	}

	// Finally remove from the real batcher
	return t.Batcher.RemoveNode(id, c)
}

// wrapBatcherForTest wraps a batcher with test-specific behavior.
func wrapBatcherForTest(b *Batcher, state *state.State) *testBatcherWrapper {
	return &testBatcherWrapper{Batcher: b, state: state}
}

// allBatcherFunctions contains all batcher implementations to test.
var allBatcherFunctions = []batcherTestCase{
	{"Default", NewBatcherAndMapper},
}

// Test configuration constants.
const (
	// Test data configuration.
	testUserCount    = 3
	testNodesPerUser = 2

	// Timing configuration.
	testTimeout     = 120 * time.Second // Increased for more intensive tests
	updateTimeout   = 5 * time.Second
	deadlockTimeout = 30 * time.Second

	// Channel configuration.
	normalBufferSize = 50
	smallBufferSize  = 3
	tinyBufferSize   = 1 // For maximum contention
	largeBufferSize  = 200
)

// TestData contains all test entities created for a test scenario.
type TestData struct {
	Database *db.HSDatabase
	Users    []*types.User
	Nodes    []node
	State    *state.State
	Config   *types.Config
	Batcher  *testBatcherWrapper
}

type node struct {
	n  *types.Node
	ch chan *tailcfg.MapResponse

	// Update tracking (all accessed atomically for thread safety)
	updateCount   atomic.Int64
	patchCount    atomic.Int64
	fullCount     atomic.Int64
	maxPeersCount atomic.Int64
	lastPeerCount atomic.Int64
	stop          chan struct{}
	stopped       chan struct{}
}

// setupBatcherWithTestData creates a comprehensive test environment with real
// database test data including users and registered nodes.
//
// This helper creates a database, populates it with test data, then creates
// a state and batcher using the SAME database for testing. This provides real
// node data for testing full map responses and comprehensive update scenarios.
//
// Returns TestData struct containing all created entities and a cleanup function.
// Each before is called with the name of a part just before it is made.
func setupBatcherWithTestData(
	tb testing.TB,
	bf batcherFunc,
	userCount, nodesPerUser, bufferSize int,
	before ...func(part string),
) (*TestData, func()) {
	tb.Helper()

	making := func(part string) {
		for _, f := range before {
			f(part)
		}
	}

	// Create database and populate with test data first
	tmpDir := tb.TempDir()
	dbPath := tmpDir + "/headscale_test.db"

	prefixV4 := netip.MustParsePrefix("100.64.0.0/10")
	prefixV6 := netip.MustParsePrefix("fd7a:115c:a1e0::/48")

	cfg := &types.Config{
		Database: types.DatabaseConfig{
			Type: types.DatabaseSqlite,
			Sqlite: types.SqliteConfig{
				Path: dbPath,
				// WAL as in production: a commit then needs no fsync.
				WriteAheadLog: true,
			},
		},
		Prefixes: types.PrefixesConfig{
			V4:         &prefixV4,
			V6:         &prefixV6,
			Allocation: types.IPAllocationStrategySequential,
		},
		DNSConfig: types.DNSConfig{BaseDomain: "headscale.test"},
		Policy: types.PolicyConfig{
			Mode: types.PolicyModeDB,
		},
		DERP: types.DERPConfig{
			Server: types.DERPServerConfig{Enabled: false},
			DERPMap: &tailcfg.DERPMap{
				Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
					999: {
						RegionID: 999,
					},
				},
			},
		},
		Tuning: types.Tuning{
			BatchChangeDelay:      10 * time.Millisecond,
			NodeStoreBatchSize:    state.TestBatchSize,
			NodeStoreBatchTimeout: state.TestBatchTimeout,
		},
	}

	// Create database and populate it with test data
	// Each part's close is registered as it is made, so a setup that stops
	// half-way leaves nothing open and the parts close in reverse.
	making("database")

	database, err := db.NewHeadscaleDatabaseShared(tb.Context(), cfg)
	if err != nil {
		tb.Fatalf("setting up database: %s", err)
	}

	tb.Cleanup(func() { _ = database.Close() })

	// Create test users and nodes in the database
	users := database.CreateUsersForTest(userCount, "testuser")

	allNodes := make([]node, 0, userCount*nodesPerUser)
	for _, user := range users {
		dbNodes := database.CreateRegisteredNodesForTest(user, nodesPerUser, "node")
		for i := range dbNodes {
			allNodes = append(allNodes, node{
				n:  dbNodes[i],
				ch: make(chan *tailcfg.MapResponse, bufferSize),
			})
		}
	}

	// Now create state using the same database
	making("state")

	state, err := state.NewState(tb.Context(), cfg)
	if err != nil {
		tb.Fatalf("Failed to create state: %v", err)
	}

	tb.Cleanup(func() { _ = state.Close() })

	derpMap, err := derp.GetDERPMap(tb.Context(), cfg.DERP, cfg.DNSConfig.BaseDomain)
	require.NoError(tb, err)
	require.NotNil(tb, derpMap)

	state.SetDERPMap(derpMap)

	// Set up a permissive policy that allows all communication for testing
	allowAllPolicy := `{
		"acls": [
			{
				"action": "accept",
				"src": ["*"],
				"dst": ["*:*"]
			}
		]
	}`

	_, err = state.SetPolicy([]byte(allowAllPolicy))
	if err != nil {
		tb.Fatalf("Failed to set allow-all policy: %v", err)
	}

	// Create batcher with the state and wrap it for testing
	making("batcher")

	batcher := wrapBatcherForTest(bf(cfg, state), state)
	batcher.Start()
	tb.Cleanup(batcher.Close)

	testData := &TestData{
		Database: database,
		Users:    users,
		Nodes:    allNodes,
		State:    state,
		Config:   cfg,
		Batcher:  batcher,
	}

	// For a test that closes early; each close is safe to repeat.
	cleanup := func() {
		batcher.Close()
		state.Close()
		database.Close()
	}

	return testData, cleanup
}

// stopAtTB is the test object of a setup that [stopEach] stops: it keeps
// the cleanups to run them itself as the test's end would, and records each
// failure the setup reports.
type stopAtTB struct {
	testing.TB

	cleanups []func()
	failure  []string
}

func (s *stopAtTB) Helper()          {}
func (s *stopAtTB) Cleanup(f func()) { s.cleanups = append(s.cleanups, f) }

func (s *stopAtTB) Errorf(format string, args ...any) {
	s.failure = append(s.failure, fmt.Sprintf(format, args...))
}

func (s *stopAtTB) Fatalf(format string, args ...any) {
	s.Errorf(format, args...)
	runtime.Goexit()
}

func (s *stopAtTB) FailNow() {
	if len(s.failure) == 0 {
		s.failure = append(s.failure, "FailNow")
	}

	runtime.Goexit()
}

// errSetupNeverDone: the setup made more parts than [stopMarks].
var errSetupNeverDone = errors.New("the setup did not finish")

// stopMarks bounds the walk over a setup's parts; the batcher setup has
// three.
const stopMarks = 50

// stopEach runs setup once stopped just before each part it makes, and once
// in full. The stop comes from the making of a part, not from where the
// setup registers a close, so a close registered late leaves its part open
// at the next stop. After each run it runs the registered cleanups; a
// failure the setup reported ends the walk with its own message, and
// otherwise nothing started by the setup may still be running.
func stopEach(t *testing.T, setup func(tb testing.TB, before func(part string))) error {
	t.Helper()

	for n := 1; n <= stopMarks; n++ {
		tb := &stopAtTB{TB: t}

		var (
			gid      string
			parts    int
			finished bool
			done     = make(chan struct{})
		)

		go func() {
			defer close(done)

			buf := make([]byte, 64)
			gid = strings.Fields(string(buf[:runtime.Stack(buf, false)]))[1]

			setup(tb, func(string) {
				parts++
				if parts == n {
					runtime.Goexit()
				}
			})

			finished = true
		}()

		<-done

		for _, f := range slices.Backward(tb.cleanups) {
			f()
		}

		if len(tb.failure) > 0 {
			//nolint:err113
			return fmt.Errorf("the setup failed: %s", strings.Join(tb.failure, "; "))
		}

		left := func() []string {
			var buf strings.Builder

			require.NoError(t, pprof.Lookup("goroutine").WriteTo(&buf, 2))

			var left []string

			for g := range strings.SplitSeq(buf.String(), "\n\n") {
				if strings.Contains(g, " in goroutine "+gid+"\n") {
					left = append(left, g)
				}
			}

			return left
		}

		if !assert.Eventually(
			t,
			func() bool { return len(left()) == 0 },
			5*time.Second,
			10*time.Millisecond,
			"stopped before part %d: still running: %v",
			n,
			left(),
		) {
			return nil
		}

		if finished {
			return nil
		}
	}

	return fmt.Errorf("%w within %d parts", errSetupNeverDone, stopMarks)
}

// TestSetupBatcherStoppedHalfWay: a setup that stops before any of its parts
// is made leaves nothing running once its cleanups have run: no node store
// writer, batcher or database pool.
func TestSetupBatcherStoppedHalfWay(t *testing.T) {
	made := map[string]bool{}

	require.NoError(t, stopEach(t, func(tb testing.TB, before func(string)) {
		tb.Helper()

		//nolint:testifylint
		setupBatcherWithTestData(tb, NewBatcherAndMapper, 1, 2, 4, func(part string) {
			made[part] = true

			before(part)
		})
	}))
	assert.Equal(
		t,
		map[string]bool{"database": true, "state": true, "batcher": true},
		made,
		"the walk stopped before each part",
	)
}

// TestStopEachReportsTheSetup: a setup that fails for a reason of its own,
// once or every time, fatally or not, ends the walk at once with that
// reason, after the cleanups it registered have run; one that never
// finishes ends it at the bound.
func TestStopEachReportsTheSetup(t *testing.T) {
	// openDB opens a database, at a path that is a directory when fail says
	// so for this open, so SQLite really refuses it.
	var opens int

	openDB := func(tb testing.TB, fail func(open int) bool) error {
		tb.Helper()

		opens++

		path := tb.TempDir()
		if !fail(opens) {
			path += "/headscale.db"
		}

		database, err := db.NewHeadscaleDatabaseShared(t.Context(), &types.Config{
			Database: types.DatabaseConfig{
				Type:   types.DatabaseSqlite,
				Sqlite: types.SqliteConfig{Path: path, WriteAheadLog: true},
			},
		})
		if err != nil {
			return err
		}

		tb.Cleanup(func() { _ = database.Close() })

		return nil
	}

	for _, tt := range []struct {
		name  string
		fails func(open int) bool
		check func(tb testing.TB, err error)
		want  string
	}{
		{
			name:  "the first open fails",
			fails: func(open int) bool { return open == 1 },
			check: func(tb testing.TB, err error) {
				tb.Helper()

				if err != nil {
					tb.Fatalf("setting up database: %s", err)
				}
			},
			want: "the setup failed: setting up database: unable to open database file",
		},
		{
			name:  "every open fails",
			fails: func(int) bool { return true },
			check: func(tb testing.TB, err error) {
				tb.Helper()

				if err != nil {
					tb.Fatalf("setting up database: %s", err)
				}
			},
			want: "the setup failed: setting up database: unable to open database file",
		},
		{
			name:  "a require fails",
			fails: func(int) bool { return true },
			check: func(tb testing.TB, err error) {
				tb.Helper()

				require.NoError(tb, err, "opening the database")
			},
			want: "opening the database",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var registered, cleaned int

			opens = 0

			err := stopEach(t, func(tb testing.TB, before func(string)) {
				tb.Helper()

				registered++

				tb.Cleanup(func() { cleaned++ })
				before("database")
				tt.check(tb, openDB(tb, tt.fails))
			})
			require.ErrorContains(t, err, tt.want)
			assert.Equal(
				t,
				registered,
				cleaned,
				"every run's cleanups ran, the failed one's too",
			)
		})
	}

	t.Run("a check that fails, then a stop", func(t *testing.T) {
		var cleaned int

		err := stopEach(t, func(tb testing.TB, before func(string)) {
			tb.Helper()

			tb.Cleanup(func() { cleaned++ })
			tb.Errorf("a check that failed")
			before("state")
		})
		require.EqualError(t, err, "the setup failed: a check that failed")
		assert.Equal(t, 1, cleaned, "one run, and its cleanup ran")
	})

	t.Run("a setup that never finishes", func(t *testing.T) {
		err := stopEach(t, func(tb testing.TB, before func(string)) {
			tb.Helper()

			for {
				before("part")
			}
		})
		require.ErrorIs(t, err, errSetupNeverDone)
	})
}

type UpdateStats struct {
	TotalUpdates int
	UpdateSizes  []int
	LastUpdate   time.Time
}

// updateTracker provides thread-safe tracking of updates per node.
type updateTracker struct {
	mu    sync.RWMutex
	stats map[types.NodeID]*UpdateStats
}

// newUpdateTracker creates a new update tracker.
func newUpdateTracker() *updateTracker {
	return &updateTracker{
		stats: make(map[types.NodeID]*UpdateStats),
	}
}

// recordUpdate records an update for a specific node.
func (ut *updateTracker) recordUpdate(nodeID types.NodeID, updateSize int) {
	ut.mu.Lock()
	defer ut.mu.Unlock()

	if ut.stats[nodeID] == nil {
		ut.stats[nodeID] = &UpdateStats{}
	}

	stats := ut.stats[nodeID]
	stats.TotalUpdates++
	stats.UpdateSizes = append(stats.UpdateSizes, updateSize)
	stats.LastUpdate = time.Now()
}

// getStats returns a copy of the statistics for a node.
//
//nolint:unused
func (ut *updateTracker) getStats(nodeID types.NodeID) UpdateStats {
	ut.mu.RLock()
	defer ut.mu.RUnlock()

	if stats, exists := ut.stats[nodeID]; exists {
		// Return a copy to avoid race conditions
		return UpdateStats{
			TotalUpdates: stats.TotalUpdates,
			UpdateSizes:  append([]int{}, stats.UpdateSizes...),
			LastUpdate:   stats.LastUpdate,
		}
	}

	return UpdateStats{}
}

// getAllStats returns a copy of all statistics.
func (ut *updateTracker) getAllStats() map[types.NodeID]UpdateStats {
	ut.mu.RLock()
	defer ut.mu.RUnlock()

	result := make(map[types.NodeID]UpdateStats)
	for nodeID, stats := range ut.stats {
		result[nodeID] = UpdateStats{
			TotalUpdates: stats.TotalUpdates,
			UpdateSizes:  append([]int{}, stats.UpdateSizes...),
			LastUpdate:   stats.LastUpdate,
		}
	}

	return result
}

func assertDERPMapResponse(t *testing.T, resp *tailcfg.MapResponse) {
	t.Helper()

	assert.NotNil(t, resp.DERPMap, "DERPMap should not be nil in response")
	assert.Len(t, resp.DERPMap.Regions, 1, "Expected exactly one DERP region in response")
	assert.Equal(
		t,
		tailcfg.DERPRegionID(999),
		resp.DERPMap.Regions[999].RegionID,
		"Expected DERP region ID to be 999",
	)
}

func assertOnlineMapResponse(t *testing.T, resp *tailcfg.MapResponse, expected bool) {
	t.Helper()

	// Check for peer changes patch (new online/offline notifications use patches)
	if len(resp.PeersChangedPatch) > 0 {
		require.Len(t, resp.PeersChangedPatch, 1)
		assert.Equal(t, expected, *resp.PeersChangedPatch[0].Online)

		return
	}

	// Fallback to old format for backwards compatibility
	require.Len(t, resp.Peers, 1)
	assert.Equal(t, expected, resp.Peers[0].Online)
}

// UpdateInfo contains parsed information about an update.
type UpdateInfo struct {
	IsFull     bool
	IsPatch    bool
	IsDERP     bool
	PeerCount  int
	PatchCount int
}

// parseUpdateAndAnalyze parses an update and returns detailed information.
func parseUpdateAndAnalyze(resp *tailcfg.MapResponse) UpdateInfo {
	return UpdateInfo{
		PeerCount:  len(resp.Peers),
		PatchCount: len(resp.PeersChangedPatch),
		IsFull:     len(resp.Peers) > 0,
		IsPatch:    len(resp.PeersChangedPatch) > 0,
		IsDERP:     resp.DERPMap != nil,
	}
}

// start begins consuming updates from the node's channel and tracking stats.
func (n *node) start() {
	// Prevent multiple starts on the same node
	if n.stop != nil {
		return // Already started
	}

	n.stop = make(chan struct{})
	n.stopped = make(chan struct{})

	go func() {
		defer close(n.stopped)

		for {
			select {
			case data := <-n.ch:
				n.updateCount.Add(1)

				// Parse update and track detailed stats
				info := parseUpdateAndAnalyze(data)
				{
					// Track update types
					if info.IsFull {
						n.fullCount.Add(1)
						n.lastPeerCount.Store(int64(info.PeerCount))
						// Update max peers seen using compare-and-swap for thread safety
						for {
							current := n.maxPeersCount.Load()
							if int64(info.PeerCount) <= current {
								break
							}

							if n.maxPeersCount.CompareAndSwap(
								current,
								int64(info.PeerCount),
							) {
								break
							}
						}
					}

					if info.IsPatch {
						n.patchCount.Add(1)
						// For patches, we track how many patch items using compare-and-swap
						for {
							current := n.maxPeersCount.Load()
							if int64(info.PatchCount) <= current {
								break
							}

							if n.maxPeersCount.CompareAndSwap(
								current,
								int64(info.PatchCount),
							) {
								break
							}
						}
					}
				}

			case <-n.stop:
				return
			}
		}
	}()
}

// NodeStats contains final statistics for a node.
type NodeStats struct {
	TotalUpdates  int64
	PatchUpdates  int64
	FullUpdates   int64
	MaxPeersSeen  int
	LastPeerCount int
}

// cleanup stops the update consumer and returns final stats.
func (n *node) cleanup() NodeStats {
	if n.stop != nil {
		close(n.stop)
		<-n.stopped // Wait for goroutine to finish
	}

	return NodeStats{
		TotalUpdates:  n.updateCount.Load(),
		PatchUpdates:  n.patchCount.Load(),
		FullUpdates:   n.fullCount.Load(),
		MaxPeersSeen:  int(n.maxPeersCount.Load()),
		LastPeerCount: int(n.lastPeerCount.Load()),
	}
}

// validateUpdateContent validates that the update data contains a proper MapResponse.
func validateUpdateContent(resp *tailcfg.MapResponse) (bool, string) {
	if resp == nil {
		return false, "nil MapResponse"
	}

	// Simple validation - just check if it's a valid MapResponse
	return true, "valid"
}

// TestEnhancedNodeTracking verifies that the enhanced node tracking works correctly.
func TestEnhancedNodeTracking(t *testing.T) {
	// Create a simple test node
	testNode := node{
		n:  &types.Node{ID: 1},
		ch: make(chan *tailcfg.MapResponse, 10),
	}

	// Start the enhanced tracking
	testNode.start()

	// Create a simple MapResponse that should be parsed correctly
	resp := tailcfg.MapResponse{
		KeepAlive: false,
		Peers: []*tailcfg.Node{
			{ID: 2},
			{ID: 3},
		},
	}

	// Send the data to the node's channel
	testNode.ch <- &resp

	// Wait for tracking goroutine to process the update
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.GreaterOrEqual(
			c,
			testNode.updateCount.Load(),
			int64(1),
			"should have processed the update",
		)
	}, time.Second, 10*time.Millisecond, "waiting for update to be processed")

	// Check stats
	stats := testNode.cleanup()
	t.Logf(
		"Enhanced tracking stats: Total=%d, Full=%d, Patch=%d, MaxPeers=%d",
		stats.TotalUpdates,
		stats.FullUpdates,
		stats.PatchUpdates,
		stats.MaxPeersSeen,
	)

	require.Equal(t, int64(1), stats.TotalUpdates, "Expected 1 total update")
	require.Equal(t, int64(1), stats.FullUpdates, "Expected 1 full update")
	require.Equal(t, 2, stats.MaxPeersSeen, "Expected 2 max peers seen")
}

// TestEnhancedTrackingWithBatcher verifies enhanced tracking works with a real batcher.
func TestEnhancedTrackingWithBatcher(t *testing.T) {
	for _, batcherFunc := range allBatcherFunctions {
		t.Run(batcherFunc.name, func(t *testing.T) {
			// Create test environment with 1 node
			testData, cleanup := setupBatcherWithTestData(t, batcherFunc.fn, 1, 1, 10)
			defer cleanup()

			batcher := testData.Batcher
			testNode := &testData.Nodes[0]

			t.Logf("Testing enhanced tracking with node ID %d", testNode.n.ID)

			// Start enhanced tracking for the node
			testNode.start()

			// Connect the node to the batcher
			_ = batcher.AddNode(
				testNode.n.ID,
				testNode.ch,
				tailcfg.CapabilityVersion(100),
				nil,
			)

			// Wait for connection to be established
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				assert.True(
					c,
					batcher.IsConnected(testNode.n.ID),
					"node should be connected",
				)
			}, time.Second, 10*time.Millisecond, "waiting for node connection")

			// Generate work and wait for updates to be processed
			batcher.AddWork(change.FullUpdate())
			batcher.AddWork(change.PolicyChange())
			batcher.AddWork(change.DERPMap())

			// Wait for updates to be processed (at least 1 update received)
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				assert.GreaterOrEqual(
					c,
					testNode.updateCount.Load(),
					int64(1),
					"should have received updates",
				)
			}, time.Second, 10*time.Millisecond, "waiting for updates to be processed")

			// Check stats
			stats := testNode.cleanup()
			t.Logf(
				"Enhanced tracking with batcher: Total=%d, Full=%d, Patch=%d, MaxPeers=%d",
				stats.TotalUpdates,
				stats.FullUpdates,
				stats.PatchUpdates,
				stats.MaxPeersSeen,
			)

			if stats.TotalUpdates == 0 {
				t.Error(
					"Enhanced tracking with batcher received 0 updates - batcher may not be working",
				)
			}
		})
	}
}

// TestBatcherScalabilityAllToAll tests the batcher's ability to handle rapid node joins
// and ensure all nodes can see all other nodes. This is a critical test for mesh network
// functionality where every node must be able to communicate with every other node.
func TestBatcherScalabilityAllToAll(t *testing.T) {
	// Test cases: different node counts to stress test the all-to-all connectivity
	testCases := []struct {
		name      string
		nodeCount int
	}{
		{"10_nodes", 10},   // Quick baseline test
		{"100_nodes", 100}, // Full scalability test ~2 minutes
		// Large-scale tests commented out - uncomment for scalability testing
		// {"1000_nodes", 1000},  // ~12 minutes
		// {"2000_nodes", 2000},  // ~60+ minutes
		// {"5000_nodes", 5000},  // Not recommended - database bottleneck
	}

	for _, batcherFunc := range allBatcherFunctions {
		t.Run(batcherFunc.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					t.Logf(
						"ALL-TO-ALL TEST: %d nodes with %s batcher",
						tc.nodeCount,
						batcherFunc.name,
					)

					// Create test environment - all nodes from same user so they can be peers
					// We need enough users to support the node count (max 1000 nodes per user)
					usersNeeded := max(1, (tc.nodeCount+999)/1000)
					nodesPerUser := (tc.nodeCount + usersNeeded - 1) / usersNeeded

					// Use large buffer to avoid blocking during rapid joins
					// Buffer needs to handle nodeCount * average_updates_per_node
					// Estimate: each node receives ~2*nodeCount updates during all-to-all
					// For very large tests (>1000 nodes), limit buffer to avoid excessive memory
					bufferSize := max(1000, min(tc.nodeCount*2, 10000))

					testData, cleanup := setupBatcherWithTestData(
						t,
						batcherFunc.fn,
						usersNeeded,
						nodesPerUser,
						bufferSize,
					)
					defer cleanup()

					batcher := testData.Batcher
					allNodes := testData.Nodes[:tc.nodeCount] // Limit to requested count

					t.Logf(
						"Created %d nodes across %d users, buffer size: %d",
						len(allNodes),
						usersNeeded,
						bufferSize,
					)

					// Start enhanced tracking for all nodes
					for i := range allNodes {
						allNodes[i].start()
					}

					// Yield to allow tracking goroutines to start
					runtime.Gosched()

					startTime := time.Now()

					// Join all nodes as fast as possible
					t.Logf("Joining %d nodes as fast as possible...", len(allNodes))

					for i := range allNodes {
						node := &allNodes[i]
						_ = batcher.AddNode(
							node.n.ID,
							node.ch,
							tailcfg.CapabilityVersion(100),
							nil,
						)

						// Issue full update after each join to ensure connectivity
						batcher.AddWork(change.FullUpdate())

						// Yield to scheduler for large node counts to prevent overwhelming the work queue
						if tc.nodeCount > 100 && i%50 == 49 {
							runtime.Gosched()
						}
					}

					joinTime := time.Since(startTime)
					t.Logf(
						"All nodes joined in %v, waiting for full connectivity...",
						joinTime,
					)

					// Wait for all updates to propagate until all nodes achieve connectivity
					expectedPeers := tc.nodeCount - 1 // Each node should see all others except itself

					assert.EventuallyWithT(t, func(c *assert.CollectT) {
						connectedCount := 0

						for i := range allNodes {
							node := &allNodes[i]

							currentMaxPeers := int(node.maxPeersCount.Load())
							if currentMaxPeers >= expectedPeers {
								connectedCount++
							}
						}

						progress := float64(connectedCount) / float64(len(allNodes)) * 100
						t.Logf(
							"Progress: %d/%d nodes (%.1f%%) have seen %d+ peers",
							connectedCount,
							len(allNodes),
							progress,
							expectedPeers,
						)

						assert.Equal(
							c,
							len(allNodes),
							connectedCount,
							"all nodes should achieve full connectivity",
						)
					}, 5*time.Minute, 5*time.Second, "waiting for full connectivity")

					t.Logf("All nodes achieved full connectivity")

					totalTime := time.Since(startTime)

					// Disconnect all nodes
					for i := range allNodes {
						node := &allNodes[i]
						batcher.RemoveNode(node.n.ID, node.ch)
					}

					// Wait for all nodes to be disconnected
					assert.EventuallyWithT(t, func(c *assert.CollectT) {
						for i := range allNodes {
							assert.False(
								c,
								batcher.IsConnected(allNodes[i].n.ID),
								"node should be disconnected",
							)
						}
					}, 5*time.Second, 50*time.Millisecond, "waiting for nodes to disconnect")

					// Collect final statistics
					totalUpdates := int64(0)
					totalFull := int64(0)
					maxPeersGlobal := 0
					minPeersSeen := tc.nodeCount
					successfulNodes := 0

					nodeDetails := make([]string, 0, min(10, len(allNodes)))

					for i := range allNodes {
						node := &allNodes[i]
						stats := node.cleanup()

						totalUpdates += stats.TotalUpdates
						totalFull += stats.FullUpdates

						if stats.MaxPeersSeen > maxPeersGlobal {
							maxPeersGlobal = stats.MaxPeersSeen
						}

						if stats.MaxPeersSeen < minPeersSeen {
							minPeersSeen = stats.MaxPeersSeen
						}

						if stats.MaxPeersSeen >= expectedPeers {
							successfulNodes++
						}

						// Collect details for first few nodes or failing nodes
						if len(nodeDetails) < 10 || stats.MaxPeersSeen < expectedPeers {
							nodeDetails = append(
								nodeDetails,
								fmt.Sprintf(
									"Node %d: %d updates (%d full), max %d peers",
									node.n.ID,
									stats.TotalUpdates,
									stats.FullUpdates,
									stats.MaxPeersSeen,
								),
							)
						}
					}

					// Final results
					t.Logf(
						"ALL-TO-ALL RESULTS: %d nodes, %d total updates (%d full)",
						len(allNodes),
						totalUpdates,
						totalFull,
					)
					t.Logf(
						"  Connectivity: %d/%d nodes successful (%.1f%%)",
						successfulNodes,
						len(allNodes),
						float64(successfulNodes)/float64(len(allNodes))*100,
					)
					t.Logf(
						"  Peers seen: min=%d, max=%d, expected=%d",
						minPeersSeen,
						maxPeersGlobal,
						expectedPeers,
					)
					t.Logf(
						"  Timing: join=%v, total=%v",
						joinTime,
						totalTime,
					)

					// Show sample of node details
					if len(nodeDetails) > 0 {
						t.Logf("  Node sample:")

						for _, detail := range nodeDetails[:min(5, len(nodeDetails))] {
							t.Logf("    %s", detail)
						}

						if len(nodeDetails) > 5 {
							t.Logf("    ... (%d more nodes)", len(nodeDetails)-5)
						}
					}

					// Final verification: Since we waited until all nodes achieved connectivity,
					// this should always pass, but we verify the final state for completeness
					if successfulNodes == len(allNodes) {
						t.Logf(
							"PASS: All-to-all connectivity achieved for %d nodes",
							len(allNodes),
						)
					} else {
						// This should not happen since we loop until success, but handle it just in case
						failedNodes := len(allNodes) - successfulNodes
						t.Errorf(
							"UNEXPECTED: %d/%d nodes still failed after waiting for connectivity (expected %d, some saw %d-%d)",
							failedNodes,
							len(allNodes),
							expectedPeers,
							minPeersSeen,
							maxPeersGlobal,
						)

						// Show details of failed nodes for debugging
						if len(nodeDetails) > 5 {
							t.Logf("Failed nodes details:")

							for _, detail := range nodeDetails[5:] {
								if !strings.Contains(
									detail,
									fmt.Sprintf("max %d peers", expectedPeers),
								) {
									t.Logf("  %s", detail)
								}
							}
						}
					}
				})
			}
		})
	}
}

// TestBatcherBasicOperations verifies core batcher functionality by testing
// the basic lifecycle of adding nodes, processing updates, and removing nodes.
//
// Enhanced with real database test data, this test creates a registered node
// and tests both DERP updates and full node updates. It validates the fundamental
// add/remove operations and basic work processing pipeline with actual update
// content validation instead of just byte count checks.
func TestBatcherBasicOperations(t *testing.T) {
	for _, batcherFunc := range allBatcherFunctions {
		t.Run(batcherFunc.name, func(t *testing.T) {
			// Create test environment with real database and nodes
			testData, cleanup := setupBatcherWithTestData(t, batcherFunc.fn, 1, 2, 8)
			defer cleanup()

			batcher := testData.Batcher
			tn := &testData.Nodes[0]
			tn2 := &testData.Nodes[1]

			// Test AddNode with real node ID
			_ = batcher.AddNode(tn.n.ID, tn.ch, 100, nil)

			if !batcher.IsConnected(tn.n.ID) {
				t.Error("Node should be connected after AddNode")
			}

			// Test work processing with DERP change
			batcher.AddWork(change.DERPMap())

			// Wait for update and validate content
			select {
			case data := <-tn.ch:
				assertDERPMapResponse(t, data)
			case <-time.After(200 * time.Millisecond):
				t.Error("Did not receive expected DERP update")
			}

			// Drain any initial messages from first node
			drainChannelTimeout(tn.ch, 100*time.Millisecond)

			// Add the second node and verify update message
			_ = batcher.AddNode(tn2.n.ID, tn2.ch, 100, nil)
			assert.True(t, batcher.IsConnected(tn2.n.ID))

			// First node should get an update that second node has connected.
			select {
			case data := <-tn.ch:
				assertOnlineMapResponse(t, data, true)
			case <-time.After(500 * time.Millisecond):
				t.Error("Did not receive expected Online response update")
			}

			// Second node should receive its initial full map
			select {
			case data := <-tn2.ch:
				// Verify it's a full map response
				assert.NotNil(t, data)
				assert.True(
					t,
					len(data.Peers) >= 1 || data.Node != nil,
					"Should receive initial full map",
				)
			case <-time.After(500 * time.Millisecond):
				t.Error("Second node should receive its initial full map")
			}

			// Disconnect the second node
			batcher.RemoveNode(tn2.n.ID, tn2.ch)
			// Note: IsConnected may return true during grace period for DNS resolution

			// First node should get update that second has disconnected.
			select {
			case data := <-tn.ch:
				assertOnlineMapResponse(t, data, false)
			case <-time.After(500 * time.Millisecond):
				t.Error("Did not receive expected Online response update")
			}

			// // Test node-specific update with real node data
			// batcher.AddWork(change.NodeKeyChanged(tn.n.ID))

			// // Wait for node update (may be empty for certain node changes)
			// select {
			// case data := <-tn.ch:
			// 	t.Logf("Received node update: %d bytes", len(data))
			// 	if len(data) == 0 {
			// 		t.Logf("Empty node update (expected for some node changes in test environment)")
			// 	} else {
			// 		if valid, updateType := validateUpdateContent(data); !valid {
			// 			t.Errorf("Invalid node update content: %s", updateType)
			// 		} else {
			// 			t.Logf("Valid node update type: %s", updateType)
			// 		}
			// 	}
			// case <-time.After(200 * time.Millisecond):
			// 	// Node changes might not always generate updates in test environment
			// 	t.Logf("No node update received (may be expected in test environment)")
			// }

			// Test RemoveNode
			batcher.RemoveNode(tn.n.ID, tn.ch)
			// Note: IsConnected may return true during grace period for DNS resolution
			// The node is actually removed from active connections but grace period allows DNS lookups
		})
	}
}

func drainChannelTimeout(ch <-chan *tailcfg.MapResponse, timeout time.Duration) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		select {
		case <-ch:
			// Drain message
		case <-timer.C:
			return
		}
	}
}

// TestBatcherUpdateTypes tests different types of updates and verifies
// that the batcher correctly processes them based on their content.
//
// Enhanced with real database test data, this test creates registered nodes
// and tests various update types including DERP changes, node-specific changes,
// and full updates. This validates the change classification logic and ensures
// different update types are handled appropriately with actual node data.
// func TestBatcherUpdateTypes(t *testing.T) {
// 	for _, batcherFunc := range allBatcherFunctions {
// 		t.Run(batcherFunc.name, func(t *testing.T) {
// 			// Create test environment with real database and nodes
// 			testData, cleanup := setupBatcherWithTestData(t, batcherFunc.fn, 1, 2, 8)
// 			defer cleanup()

// 			batcher := testData.Batcher
// 			testNodes := testData.Nodes

// 			ch := make(chan *tailcfg.MapResponse, 10)
// 			// Use real node ID from test data
// 			batcher.AddNode(testNodes[0].n.ID, ch, false, "zstd", tailcfg.CapabilityVersion(100))

// 			tests := []struct {
// 				name        string
// 				changeSet   change.ChangeSet
// 				expectData  bool // whether we expect to receive data
// 				description string
// 			}{
// 				{
// 					name:        "DERP change",
// 					changeSet:   change.DERPMapResponse(),
// 					expectData:  true,
// 					description: "DERP changes should generate map updates",
// 				},
// 				{
// 					name:        "Node key expiry",
// 					changeSet:   change.KeyExpiryFor(testNodes[1].n.ID),
// 					expectData:  true,
// 					description: "Node key expiry with real node data",
// 				},
// 				{
// 					name:        "Node new registration",
// 					changeSet:   change.NodeAddedResponse(testNodes[1].n.ID),
// 					expectData:  true,
// 					description: "New node registration with real data",
// 				},
// 				{
// 					name:        "Full update",
// 					changeSet:   change.FullUpdateResponse(),
// 					expectData:  true,
// 					description: "Full updates with real node data",
// 				},
// 				{
// 					name:        "Policy change",
// 					changeSet:   change.PolicyChangeResponse(),
// 					expectData:  true,
// 					description: "Policy updates with real node data",
// 				},
// 			}

// 			for _, tt := range tests {
// 				t.Run(tt.name, func(t *testing.T) {
// 					t.Logf("Testing: %s", tt.description)

// 					// Clear any existing updates
// 					select {
// 					case <-ch:
// 					default:
// 					}

// 					batcher.AddWork(tt.changeSet)

// 					select {
// 					case data := <-ch:
// 						if !tt.expectData {
// 							t.Errorf("Unexpected update for %s: %d bytes", tt.name, len(data))
// 						} else {
// 							t.Logf("%s: received %d bytes", tt.name, len(data))

// 							// Validate update content when we have data
// 							if len(data) > 0 {
// 								if valid, updateType := validateUpdateContent(data); !valid {
// 									t.Errorf("Invalid update content for %s: %s", tt.name, updateType)
// 								} else {
// 									t.Logf("%s: valid update type: %s", tt.name, updateType)
// 								}
// 							} else {
// 								t.Logf("%s: empty update (may be expected for some node changes)", tt.name)
// 							}
// 						}
// 					case <-time.After(100 * time.Millisecond):
// 						if tt.expectData {
// 							t.Errorf("Expected update for %s (%s) but none received", tt.name, tt.description)
// 						} else {
// 							t.Logf("%s: no update (expected)", tt.name)
// 						}
// 					}
// 				})
// 			}
// 		})
// 	}
// }

// TestBatcherWorkQueueBatching tests that multiple changes get batched
// together and sent as a single update to reduce network overhead.
//
// Enhanced with real database test data, this test creates registered nodes
// and rapidly submits multiple types of changes including DERP updates and
// node changes. Due to the batching mechanism with BatchChangeDelay, these
// should be combined into fewer updates. This validates that the batching
// system works correctly with real node data and mixed change types.
func TestBatcherWorkQueueBatching(t *testing.T) {
	for _, batcherFunc := range allBatcherFunctions {
		t.Run(batcherFunc.name, func(t *testing.T) {
			// Create test environment with real database and nodes
			testData, cleanup := setupBatcherWithTestData(t, batcherFunc.fn, 1, 2, 8)
			defer cleanup()

			batcher := testData.Batcher
			testNodes := testData.Nodes

			ch := make(chan *tailcfg.MapResponse, 10)
			_ = batcher.AddNode(
				testNodes[0].n.ID,
				ch,
				tailcfg.CapabilityVersion(100),
				nil,
			)

			// Track update content for validation
			var receivedUpdates []*tailcfg.MapResponse

			// Add multiple changes rapidly to test batching
			batcher.AddWork(change.DERPMap())
			// Use a valid expiry time for testing since test nodes don't have expiry set
			testExpiry := time.Now().Add(24 * time.Hour)
			batcher.AddWork(change.KeyExpiryFor(testNodes[1].n.ID, testExpiry))
			batcher.AddWork(change.DERPMap())
			batcher.AddWork(change.NodeAdded(testNodes[1].n.ID))
			batcher.AddWork(change.DERPMap())

			// Collect updates with timeout
			updateCount := 0
			timeout := time.After(200 * time.Millisecond)

			for {
				select {
				case data := <-ch:
					updateCount++

					receivedUpdates = append(receivedUpdates, data)

					// Validate update content
					if data != nil {
						if valid, reason := validateUpdateContent(data); valid {
							t.Logf("Update %d: valid", updateCount)
						} else {
							t.Logf("Update %d: invalid: %s", updateCount, reason)
						}
					} else {
						t.Logf("Update %d: nil update", updateCount)
					}
				case <-timeout:
					// Expected: 5 explicit changes + 1 initial from AddNode = 6 updates.
					// The wrapper's NodeOnline is about this node itself, which is
					// not among its peers, so it leaves nothing to send.
					expectedUpdates := 6
					t.Logf(
						"Received %d updates from %d changes (expected %d)",
						updateCount,
						5,
						expectedUpdates,
					)

					if updateCount != expectedUpdates {
						t.Errorf(
							"Expected %d updates but received %d",
							expectedUpdates,
							updateCount,
						)
					}

					// Validate that all updates have valid content
					validUpdates := 0

					for _, data := range receivedUpdates {
						if data != nil {
							if valid, _ := validateUpdateContent(data); valid {
								validUpdates++
							}
						}
					}

					if validUpdates != updateCount {
						t.Errorf(
							"Expected all %d updates to be valid, but only %d were valid",
							updateCount,
							validUpdates,
						)
					}

					return
				}
			}
		})
	}
}

// TestBatcherCoalescesPolicyRecomputesPerTick proves that many identical
// broadcast policy changes arriving in a single batcher tick collapse to one
// runtime peer recompute per node. Without coalescing, each PolicyChange drives
// a separate full netmap rebuild for every connected node (the reconnect-storm
// fan-out); with it, a node sees at most one recompute per tick.
func TestBatcherCoalescesPolicyRecomputesPerTick(t *testing.T) {
	for _, bf := range allBatcherFunctions {
		t.Run(bf.name, func(t *testing.T) {
			const (
				nodesPerUser         = 4
				policyChangesPerTick = 8
			)

			testData, cleanup := setupBatcherWithTestData(t, bf.fn, 1, nodesPerUser, 100)
			defer cleanup()

			batcher := testData.Batcher
			for i := range testData.Nodes {
				n := &testData.Nodes[i]
				require.NoError(
					t,
					batcher.AddNode(n.n.ID, n.ch, tailcfg.CapabilityVersion(100), nil),
				)
			}

			// Separate AddWork calls can straddle a tick and legitimately produce two responses.
			var changes []change.Change

			for i := range policyChangesPerTick {
				c := change.PolicyChange()

				// Every other one carries an origin, as a tag write's
				// recompute does (State.SetNodeTags). The mapper renders it
				// like any other recompute, so it must coalesce like one.
				if i%2 == 1 {
					c.OriginNode = testData.Nodes[0].n.ID
				}

				changes = append(changes, c)
			}

			batcher.AddWork(append(changes, change.DERPMap())...)

			for i := range testData.Nodes {
				id := testData.Nodes[i].n.ID
				ch := testData.Nodes[i].ch

				policyResponses := 0
				deadline := time.After(2 * time.Second)

			drain:
				for {
					select {
					case resp := <-ch:
						switch {
						case resp.DERPMap != nil && len(resp.Peers) == 0:
							// Sentinel: every policy recompute for this tick has
							// already been delivered to this node.
							break drain
						case len(resp.PacketFilters) > 0 && len(resp.Peers) == 0:
							// A runtime peer recompute (policyChangeResponse):
							// packet filters and incremental peers, no full list.
							policyResponses++
						}
					case <-deadline:
						t.Fatalf("node %d never received the DERP sentinel", id)
					}
				}

				assert.LessOrEqualf(
					t,
					policyResponses,
					1,
					"node %d received %d policy recomputes in one tick; identical recomputes must coalesce to one",
					id,
					policyResponses,
				)
			}
		})
	}
}

// TestBatcherCoalescesPeerDeltasPerTick lands a join storm, every other node
// added and coming online, in one tick. Rendered one frame per change, a
// storm outgrows the session channel within a single tick and the rest backs
// off to later ticks; the run must reach the node as one frame.
func TestBatcherCoalescesPeerDeltasPerTick(t *testing.T) {
	for _, bf := range allBatcherFunctions {
		t.Run(bf.name, func(t *testing.T) {
			testData, cleanup := setupBatcherWithTestData(t, bf.fn, 1, 8, 100)
			defer cleanup()

			recv := &testData.Nodes[0]
			require.NoError(
				t,
				testData.Batcher.Batcher.AddNode(
					recv.n.ID,
					recv.ch,
					tailcfg.CapabilityVersion(100),
					nil,
				),
			)

			initial := <-recv.ch
			require.NotNil(t, initial.Node, "test sanity: initial map first")

			var storm []change.Change

			for i := 1; i < len(testData.Nodes); i++ {
				id := testData.Nodes[i].n.ID
				storm = append(storm, change.NodeAdded(id), change.NodeOnline(id))
			}

			// One AddWork lands in one tick; the DERP map change ends it.
			testData.Batcher.AddWork(append(storm, change.DERPMap())...)

			var frames []*tailcfg.MapResponse

			deadline := time.After(5 * time.Second)

			for {
				select {
				case resp := <-recv.ch:
					if resp.DERPMap != nil {
						require.Len(
							t,
							frames,
							1,
							"a tick of peer deltas must render as one frame",
						)
						assert.Len(
							t,
							frames[0].PeersChanged,
							len(storm)/2,
							"every added peer in the frame",
						)

						return
					}

					frames = append(frames, resp)
				case <-deadline:
					t.Fatal("never received the DERP map change")
				}
			}
		})
	}
}

// TestBatcherPingSurvivesFullUpdate queues a ping and a full in one AddWork
// call against real connections: the target renders the full and then a
// ping-only frame, and no other node sees the ping.
func TestBatcherPingSurvivesFullUpdate(t *testing.T) {
	for _, bf := range allBatcherFunctions {
		t.Run(bf.name, func(t *testing.T) {
			testData, cleanup := setupBatcherWithTestData(
				t,
				bf.fn,
				1,
				2,
				normalBufferSize,
			)
			defer cleanup()

			batcher := testData.Batcher
			target, other := &testData.Nodes[0], &testData.Nodes[1]

			for _, n := range []*node{target, other} {
				require.NoError(
					t,
					batcher.AddNode(n.n.ID, n.ch, tailcfg.CapabilityVersion(100), nil),
				)
			}

			// Settle initial maps and online patches so only this call's
			// frames remain.
			drainChannelTimeout(target.ch, 300*time.Millisecond)
			drainChannelTimeout(other.ch, 300*time.Millisecond)

			pr := &tailcfg.PingRequest{URL: "https://example.com/ping", Log: true}
			batcher.AddWork(change.PingNode(target.n.ID, pr), change.UserRemoved())

			collect := func(ch <-chan *tailcfg.MapResponse) []*tailcfg.MapResponse {
				var frames []*tailcfg.MapResponse

				deadline := time.After(updateTimeout)
				quiet := time.NewTimer(time.Hour)

				defer quiet.Stop()

				for {
					select {
					case resp := <-ch:
						frames = append(frames, resp)

						quiet.Reset(300 * time.Millisecond)
					case <-quiet.C:
						return frames
					case <-deadline:
						return frames
					}
				}
			}

			isFull := func(r *tailcfg.MapResponse) bool {
				// An unchanged self may be omitted for this connection, while
				// the full peer list and DERP map still distinguish the full.
				return r.DERPMap != nil && len(r.Peers) > 0
			}

			frames := collect(target.ch)
			require.Len(t, frames, 2, "target: full then ping")
			assert.True(t, isFull(frames[0]), "target: first frame is the full")
			assert.Nil(t, frames[0].PingRequest, "target: the full carries no ping")

			ping := frames[1]
			assert.Equal(t, pr, ping.PingRequest)
			assert.Nil(t, ping.Node, "ping frame is ping-only")
			assert.Nil(t, ping.DERPMap, "ping frame is ping-only")
			assert.Empty(t, ping.Peers, "ping frame is ping-only")
			assert.Empty(t, ping.PeersChangedPatch, "ping frame is ping-only")

			frames = collect(other.ch)
			require.Len(t, frames, 1, "other: only the full")
			assert.True(t, isFull(frames[0]), "other: frame is the full")
			assert.Nil(t, frames[0].PingRequest, "other: no ping")
		})
	}
}

// TestBatcherWorkerChannelSafety tests that worker goroutines handle closed
// channels safely without panicking when processing work items.
//
// Enhanced with real database test data, this test creates rapid connect/disconnect
// cycles using registered nodes while simultaneously queuing real work items.
// This creates a race where workers might try to send to channels that have been
// closed by node removal. The test validates that the safeSend() method properly
// handles closed channels with real update workloads.
func TestBatcherWorkerChannelSafety(t *testing.T) {
	for _, batcherFunc := range allBatcherFunctions {
		t.Run(batcherFunc.name, func(t *testing.T) {
			// Create test environment with real database and nodes
			testData, cleanup := setupBatcherWithTestData(t, batcherFunc.fn, 1, 1, 8)
			defer cleanup()

			batcher := testData.Batcher
			testNode := &testData.Nodes[0]

			var (
				panics        int
				channelErrors int
				invalidData   int
				mutex         sync.Mutex
			)

			// Test rapid connect/disconnect with work generation

			for i := range 50 {
				func() {
					defer func() {
						if r := recover(); r != nil {
							mutex.Lock()

							panics++

							mutex.Unlock()
							t.Logf("Panic caught: %v", r)
						}
					}()

					ch := make(chan *tailcfg.MapResponse, 5)

					// Add node and immediately queue real work
					_ = batcher.AddNode(
						testNode.n.ID,
						ch,
						tailcfg.CapabilityVersion(100),
						nil,
					)
					batcher.AddWork(change.DERPMap())

					// Consumer goroutine to validate data and detect channel issues
					go func() {
						defer func() {
							if r := recover(); r != nil {
								mutex.Lock()

								channelErrors++

								mutex.Unlock()
								t.Logf("Channel consumer panic: %v", r)
							}
						}()

						for {
							select {
							case data, ok := <-ch:
								if !ok {
									// Channel was closed, which is expected
									return
								}
								// Validate the data we received
								if valid, reason := validateUpdateContent(data); !valid {
									mutex.Lock()

									invalidData++

									mutex.Unlock()
									t.Logf("Invalid data received: %s", reason)
								}
							case <-time.After(10 * time.Millisecond):
								// Timeout waiting for data
								return
							}
						}
					}()

					// Add node-specific work occasionally
					if i%10 == 0 {
						// Use a valid expiry time for testing since test nodes don't have expiry set
						testExpiry := time.Now().Add(24 * time.Hour)
						batcher.AddWork(change.KeyExpiryFor(testNode.n.ID, testExpiry))
					}

					// Rapid removal creates race between worker and removal
					for range i % 3 {
						runtime.Gosched() // Introduce timing variability
					}

					batcher.RemoveNode(testNode.n.ID, ch)

					// Yield to allow workers to process and close channels
					runtime.Gosched()
				}()
			}

			mutex.Lock()
			defer mutex.Unlock()

			t.Logf(
				"Worker safety test results: %d panics, %d channel errors, %d invalid data packets",
				panics,
				channelErrors,
				invalidData,
			)

			// Test failure conditions
			if panics > 0 {
				t.Errorf("Worker channel safety failed with %d panics", panics)
			}

			if channelErrors > 0 {
				t.Errorf("Channel handling failed with %d channel errors", channelErrors)
			}

			if invalidData > 0 {
				t.Errorf(
					"Data validation failed with %d invalid data packets",
					invalidData,
				)
			}
		})
	}
}

// TestBatcherConcurrentClients tests that concurrent connection lifecycle changes
// don't affect other stable clients' ability to receive updates.
//
// The test sets up real test data with multiple users and registered nodes,
// then creates stable clients and churning clients that rapidly connect and
// disconnect. Work is generated continuously during these connection churn cycles using
// real node data. The test validates that stable clients continue to function
// normally and receive proper updates despite the connection churn from other clients,
// ensuring system stability under concurrent load.
//
//nolint:gocyclo // complex concurrent test scenario
func TestBatcherConcurrentClients(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping concurrent client test in short mode")
	}

	for _, batcherFunc := range allBatcherFunctions {
		t.Run(batcherFunc.name, func(t *testing.T) {
			// Create comprehensive test environment with real data
			testData, cleanup := setupBatcherWithTestData(
				t,
				batcherFunc.fn,
				testUserCount,
				testNodesPerUser,
				8,
			)
			defer cleanup()

			batcher := testData.Batcher
			allNodes := testData.Nodes

			// Create update tracker for monitoring all updates
			tracker := newUpdateTracker()

			// Set up stable clients using real node IDs
			stableNodes := allNodes[:len(allNodes)/2] // Use first half as stable
			stableChannels := make(map[types.NodeID]chan *tailcfg.MapResponse)

			for i := range stableNodes {
				node := &stableNodes[i]
				ch := make(chan *tailcfg.MapResponse, normalBufferSize)
				stableChannels[node.n.ID] = ch
				_ = batcher.AddNode(node.n.ID, ch, tailcfg.CapabilityVersion(100), nil)

				// Monitor updates for each stable client
				go func(nodeID types.NodeID, channel chan *tailcfg.MapResponse) {
					for {
						select {
						case data, ok := <-channel:
							if !ok {
								// Channel was closed, exit gracefully
								return
							}

							if valid, reason := validateUpdateContent(data); valid {
								tracker.recordUpdate(
									nodeID,
									1,
								) // Use 1 as update size since we have MapResponse
							} else {
								t.Errorf(
									"Invalid update received for stable node %d: %s",
									nodeID,
									reason,
								)
							}
						case <-time.After(testTimeout):
							return
						}
					}
				}(node.n.ID, ch)
			}

			// Use remaining nodes for connection churn testing
			churningNodes := allNodes[len(allNodes)/2:]
			churningChannels := make(map[types.NodeID]chan *tailcfg.MapResponse)

			var churningChannelsMutex sync.Mutex // Protect concurrent map access

			var wg sync.WaitGroup

			numCycles := 10 // Reduced for simpler test
			panicCount := 0

			var panicMutex sync.Mutex

			// Track deadlock with timeout
			done := make(chan struct{})

			go func() {
				defer close(done)

				// Connection churn cycles - rapidly connect/disconnect to test concurrency safety
				for i := range numCycles {
					for j := range churningNodes {
						node := &churningNodes[j]

						wg.Add(2)

						// Connect churning node
						go func(nodeID types.NodeID) {
							defer func() {
								if r := recover(); r != nil {
									panicMutex.Lock()

									panicCount++

									panicMutex.Unlock()
									t.Logf("Panic in churning connect: %v", r)
								}

								wg.Done()
							}()

							ch := make(chan *tailcfg.MapResponse, smallBufferSize)

							churningChannelsMutex.Lock()

							churningChannels[nodeID] = ch

							churningChannelsMutex.Unlock()

							_ = batcher.AddNode(
								nodeID,
								ch,
								tailcfg.CapabilityVersion(100),
								nil,
							)

							// Consume updates to prevent blocking
							go func() {
								for {
									select {
									case data, ok := <-ch:
										if !ok {
											// Channel was closed, exit gracefully
											return
										}

										if valid, _ := validateUpdateContent(
											data,
										); valid {
											tracker.recordUpdate(
												nodeID,
												1,
											) // Use 1 as update size since we have MapResponse
										}
									case <-time.After(500 * time.Millisecond):
										// Longer timeout to prevent premature exit during heavy load
										return
									}
								}
							}()
						}(node.n.ID)

						// Disconnect churning node
						go func(nodeID types.NodeID) {
							defer func() {
								if r := recover(); r != nil {
									panicMutex.Lock()

									panicCount++

									panicMutex.Unlock()
									t.Logf("Panic in churning disconnect: %v", r)
								}

								wg.Done()
							}()

							for range i % 5 {
								runtime.Gosched() // Introduce timing variability
							}

							churningChannelsMutex.Lock()

							ch, exists := churningChannels[nodeID]

							churningChannelsMutex.Unlock()

							if exists {
								batcher.RemoveNode(nodeID, ch)
							}
						}(node.n.ID)
					}

					// Generate various types of work during racing
					if i%3 == 0 {
						// DERP changes
						batcher.AddWork(change.DERPMap())
					}

					if i%5 == 0 {
						// Full updates using real node data
						batcher.AddWork(change.FullUpdate())
					}

					if i%7 == 0 && len(allNodes) > 0 {
						// Node-specific changes using real nodes
						node := &allNodes[i%len(allNodes)]
						// Use a valid expiry time for testing since test nodes don't have expiry set
						testExpiry := time.Now().Add(24 * time.Hour)
						batcher.AddWork(change.KeyExpiryFor(node.n.ID, testExpiry))
					}

					// Yield to allow some batching
					runtime.Gosched()
				}

				wg.Wait()
			}()

			// Deadlock detection
			select {
			case <-done:
				t.Logf("Connection churn cycles completed successfully")
			case <-time.After(deadlockTimeout):
				t.Error("Test timed out - possible deadlock detected")
				return
			}

			// Yield to allow any in-flight updates to complete
			runtime.Gosched()

			// Validate results
			panicMutex.Lock()

			finalPanicCount := panicCount

			panicMutex.Unlock()

			allStats := tracker.getAllStats()

			// Calculate expected vs actual updates
			stableUpdateCount := 0
			churningUpdateCount := 0

			// Count actual update sources to understand the pattern
			// Let's track what we observe rather than trying to predict
			expectedDerpUpdates := (numCycles + 2) / 3
			expectedFullUpdates := (numCycles + 4) / 5
			expectedKeyUpdates := (numCycles + 6) / 7
			totalGeneratedWork := expectedDerpUpdates + expectedFullUpdates + expectedKeyUpdates

			t.Logf(
				"Work generated: %d DERP + %d Full + %d KeyExpiry = %d total AddWork calls",
				expectedDerpUpdates,
				expectedFullUpdates,
				expectedKeyUpdates,
				totalGeneratedWork,
			)

			for i := range stableNodes {
				node := &stableNodes[i]
				if stats, exists := allStats[node.n.ID]; exists {
					stableUpdateCount += stats.TotalUpdates
					t.Logf("Stable node %d: %d updates", node.n.ID, stats.TotalUpdates)
				}

				// Verify stable clients are still connected
				if !batcher.IsConnected(node.n.ID) {
					t.Errorf("Stable node %d should still be connected", node.n.ID)
				}
			}

			for i := range churningNodes {
				node := &churningNodes[i]
				if stats, exists := allStats[node.n.ID]; exists {
					churningUpdateCount += stats.TotalUpdates
				}
			}

			t.Logf(
				"Total updates - Stable clients: %d, Churning clients: %d",
				stableUpdateCount,
				churningUpdateCount,
			)
			t.Logf(
				"Average per stable client: %.1f updates",
				float64(stableUpdateCount)/float64(len(stableNodes)),
			)
			t.Logf(
				"Panics during test: %d",
				finalPanicCount,
			)

			// Validate test success criteria
			if finalPanicCount > 0 {
				t.Errorf("Test failed with %d panics", finalPanicCount)
			}

			// Basic sanity check - stable clients should receive some updates
			if stableUpdateCount == 0 {
				t.Error("Stable clients received no updates - batcher may not be working")
			}

			// Verify all stable clients are still functional
			for i := range stableNodes {
				node := &stableNodes[i]
				if !batcher.IsConnected(node.n.ID) {
					t.Errorf("Stable node %d lost connection during racing", node.n.ID)
				}
			}
		})
	}
}

// TestBatcherFullPeerUpdates verifies that when multiple nodes are connected
// and we send a FullSet update, nodes receive the complete peer list.
func TestBatcherFullPeerUpdates(t *testing.T) {
	for _, batcherFunc := range allBatcherFunctions {
		t.Run(batcherFunc.name, func(t *testing.T) {
			// Create test environment with 3 nodes from same user (so they can be peers)
			testData, cleanup := setupBatcherWithTestData(t, batcherFunc.fn, 1, 3, 10)
			defer cleanup()

			batcher := testData.Batcher
			allNodes := testData.Nodes

			t.Logf("Created %d nodes in database", len(allNodes))

			// Connect nodes one at a time and wait for each to be connected
			for i := range allNodes {
				node := &allNodes[i]
				_ = batcher.AddNode(
					node.n.ID,
					node.ch,
					tailcfg.CapabilityVersion(100),
					nil,
				)
				t.Logf("Connected node %d (ID: %d)", i, node.n.ID)

				// Wait for node to be connected
				assert.EventuallyWithT(t, func(c *assert.CollectT) {
					assert.True(
						c,
						batcher.IsConnected(node.n.ID),
						"node should be connected",
					)
				}, time.Second, 10*time.Millisecond, "waiting for node connection")
			}

			// Wait for all NodeCameOnline events to be processed
			t.Logf("Waiting for NodeCameOnline events to settle...")
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				for i := range allNodes {
					assert.True(
						c,
						batcher.IsConnected(allNodes[i].n.ID),
						"all nodes should be connected",
					)
				}
			}, 5*time.Second, 50*time.Millisecond, "waiting for all nodes to connect")

			// Check how many peers each node should see
			for i := range allNodes {
				node := &allNodes[i]
				peers := testData.State.ListPeers(node.n.ID)
				t.Logf("Node %d should see %d peers from state", i, peers.Len())
			}

			// Send a full update - this should generate full peer lists
			t.Logf("Sending FullSet update...")
			batcher.AddWork(change.FullUpdate())

			// Wait for FullSet work items to be processed
			t.Logf("Waiting for FullSet to be processed...")
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				// Check that some data is available in at least one channel
				found := false

				for i := range allNodes {
					if len(allNodes[i].ch) > 0 {
						found = true
						break
					}
				}

				assert.True(c, found, "no updates received yet")
			}, 5*time.Second, 50*time.Millisecond, "waiting for FullSet updates")

			// Check what each node receives - read multiple updates
			totalUpdates := 0
			foundFullUpdate := false

			// Read all available updates for each node
			for i := range allNodes {
				nodeUpdates := 0

				t.Logf("Reading updates for node %d:", i)

				// Read up to 10 updates per node or until timeout/no more data
				for updateNum := range 10 {
					select {
					case data := <-allNodes[i].ch:
						nodeUpdates++
						totalUpdates++

						// Parse and examine the update - data is already a MapResponse
						if data == nil {
							t.Errorf("Node %d update %d: nil MapResponse", i, updateNum)
							continue
						}

						updateType := "unknown"
						if len(data.Peers) > 0 {
							updateType = "FULL"
							foundFullUpdate = true
						} else if len(data.PeersChangedPatch) > 0 {
							updateType = "PATCH"
						} else if data.DERPMap != nil {
							updateType = "DERP"
						}

						t.Logf(
							"  Update %d: %s - Peers=%d, PeersChangedPatch=%d, DERPMap=%v",
							updateNum,
							updateType,
							len(data.Peers),
							len(data.PeersChangedPatch),
							data.DERPMap != nil,
						)

						if len(data.Peers) > 0 {
							t.Logf("    Full peer list with %d peers", len(data.Peers))

							for j, peer := range data.Peers[:min(3, len(data.Peers))] {
								t.Logf(
									"      Peer %d: NodeID=%d, Online=%v",
									j,
									peer.ID,
									peer.Online,
								)
							}
						}

						if len(data.PeersChangedPatch) > 0 {
							t.Logf(
								"    Patch update with %d changes",
								len(data.PeersChangedPatch),
							)

							for j, patch := range data.PeersChangedPatch[:min(3, len(data.PeersChangedPatch))] {
								t.Logf(
									"      Patch %d: NodeID=%d, Online=%v",
									j,
									patch.NodeID,
									patch.Online,
								)
							}
						}

					case <-time.After(500 * time.Millisecond):
					}
				}

				t.Logf("Node %d received %d updates", i, nodeUpdates)
			}

			t.Logf("Total updates received across all nodes: %d", totalUpdates)

			if !foundFullUpdate {
				t.Errorf(
					"CRITICAL: No FULL updates received despite sending change.FullUpdateResponse()!",
				)
				t.Errorf(
					"This confirms the bug - FullSet updates are not generating full peer responses",
				)
			}
		})
	}
}

// TestBatcherRapidReconnection reproduces the issue where nodes connecting with the same ID
// at the same time cause /debug/batcher to show nodes as disconnected when they should be connected.
// This specifically tests the multi-channel batcher implementation issue.
func TestBatcherRapidReconnection(t *testing.T) {
	for _, batcherFunc := range allBatcherFunctions {
		t.Run(batcherFunc.name, func(t *testing.T) {
			testData, cleanup := setupBatcherWithTestData(t, batcherFunc.fn, 1, 3, 10)
			defer cleanup()

			batcher := testData.Batcher
			allNodes := testData.Nodes

			t.Logf("=== RAPID RECONNECTION TEST ===")
			t.Logf("Testing rapid connect/disconnect with %d nodes", len(allNodes))

			// Connect all nodes initially.
			t.Logf("Connecting all nodes...")

			for i := range allNodes {
				node := &allNodes[i]

				err := batcher.AddNode(
					node.n.ID,
					node.ch,
					tailcfg.CapabilityVersion(100),
					nil,
				)
				if err != nil {
					t.Fatalf("Failed to add node %d: %v", i, err)
				}
			}

			// Wait for all connections to settle
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				for i := range allNodes {
					assert.True(
						c,
						batcher.IsConnected(allNodes[i].n.ID),
						"node should be connected",
					)
				}
			}, 5*time.Second, 50*time.Millisecond, "waiting for connections to settle")

			// Rapid disconnect ALL nodes (simulating nodes going down).
			t.Logf("Rapid disconnect all nodes...")

			for i := range allNodes {
				node := &allNodes[i]
				removed := batcher.RemoveNode(node.n.ID, node.ch)
				t.Logf("Node %d RemoveNode result: %t", i, removed)
			}

			// Rapid reconnect with NEW channels (simulating nodes coming back up).
			t.Logf("Rapid reconnect with new channels...")

			newChannels := make([]chan *tailcfg.MapResponse, len(allNodes))
			for i := range allNodes {
				node := &allNodes[i]
				newChannels[i] = make(chan *tailcfg.MapResponse, 10)

				err := batcher.AddNode(
					node.n.ID,
					newChannels[i],
					tailcfg.CapabilityVersion(100),
					nil,
				)
				if err != nil {
					t.Errorf("Failed to reconnect node %d: %v", i, err)
				}
			}

			// Wait for all reconnections to settle
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				for i := range allNodes {
					assert.True(
						c,
						batcher.IsConnected(allNodes[i].n.ID),
						"node should be reconnected",
					)
				}
			}, 5*time.Second, 50*time.Millisecond, "waiting for reconnections to settle")

			// Check debug status after reconnection.
			t.Logf("Checking debug status...")

			debugInfo := batcher.Debug()
			disconnectedCount := 0

			for i := range allNodes {
				node := &allNodes[i]
				if info, exists := debugInfo[node.n.ID]; exists {
					t.Logf("Node %d (ID %d): debug info = %+v", i, node.n.ID, info)

					if !info.Connected {
						disconnectedCount++

						t.Logf(
							"BUG REPRODUCED: Node %d shows as disconnected in debug but should be connected",
							i,
						)
					}
				} else {
					disconnectedCount++

					t.Logf("Node %d missing from debug info entirely", i)
				}

				// Also check IsConnected method
				if !batcher.IsConnected(node.n.ID) {
					t.Logf("Node %d IsConnected() returns false", i)
				}
			}

			if disconnectedCount > 0 {
				t.Logf(
					"ISSUE REPRODUCED: %d/%d nodes show as disconnected in debug",
					disconnectedCount,
					len(allNodes),
				)
			} else {
				t.Logf("All nodes show as connected - working correctly")
			}

			// Test if "disconnected" nodes can actually receive updates.
			t.Logf("Testing if nodes can receive updates despite debug status...")

			// Send a change that should reach all nodes
			batcher.AddWork(change.DERPMap())

			receivedCount := 0
			timeout := time.After(500 * time.Millisecond)

			for i := range allNodes {
				select {
				case update := <-newChannels[i]:
					if update != nil {
						receivedCount++

						t.Logf("Node %d received update successfully", i)
					}
				case <-timeout:
					t.Logf("Node %d timed out waiting for update", i)
					goto done
				}
			}

		done:
			t.Logf("Update delivery test: %d/%d nodes received updates", receivedCount, len(allNodes))

			if receivedCount < len(allNodes) {
				t.Logf("Some nodes failed to receive updates - confirming the issue")
			}
		})
	}
}

//nolint:gocyclo // complex multi-connection test scenario
func TestBatcherMultiConnection(t *testing.T) {
	for _, batcherFunc := range allBatcherFunctions {
		t.Run(batcherFunc.name, func(t *testing.T) {
			testData, cleanup := setupBatcherWithTestData(t, batcherFunc.fn, 1, 2, 10)
			defer cleanup()

			batcher := testData.Batcher
			node1 := &testData.Nodes[0]
			node2 := &testData.Nodes[1]

			t.Logf("=== MULTI-CONNECTION TEST ===")

			// Connect first node with initial connection.
			t.Logf("Connecting node 1 with first connection...")

			err := batcher.AddNode(
				node1.n.ID,
				node1.ch,
				tailcfg.CapabilityVersion(100),
				nil,
			)
			if err != nil {
				t.Fatalf("Failed to add node1: %v", err)
			}

			// Connect second node for comparison
			err = batcher.AddNode(
				node2.n.ID,
				node2.ch,
				tailcfg.CapabilityVersion(100),
				nil,
			)
			if err != nil {
				t.Fatalf("Failed to add node2: %v", err)
			}

			// Wait for initial connections
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				assert.True(
					c,
					batcher.IsConnected(node1.n.ID),
					"node1 should be connected",
				)
				assert.True(
					c,
					batcher.IsConnected(node2.n.ID),
					"node2 should be connected",
				)
			}, time.Second, 10*time.Millisecond, "waiting for initial connections")

			// Add second connection for node1 (multi-connection scenario).
			t.Logf("Adding second connection for node 1...")

			secondChannel := make(chan *tailcfg.MapResponse, 10)

			err = batcher.AddNode(
				node1.n.ID,
				secondChannel,
				tailcfg.CapabilityVersion(100),
				nil,
			)
			if err != nil {
				t.Fatalf("Failed to add second connection for node1: %v", err)
			}

			// Yield to allow connection to be processed
			runtime.Gosched()

			// Add third connection for node1.
			t.Logf("Adding third connection for node 1...")

			thirdChannel := make(chan *tailcfg.MapResponse, 10)

			err = batcher.Batcher.AddNode(
				node1.n.ID,
				thirdChannel,
				tailcfg.CapabilityVersion(100),
				nil,
			)
			require.NoError(t, err)

			fourthChannel := make(chan *tailcfg.MapResponse, 10)
			err = batcher.Batcher.AddNode(
				node1.n.ID,
				fourthChannel,
				tailcfg.CapabilityVersion(100),
				nil,
			)
			require.NoError(t, err)

			// The fifth connection replaces the oldest while preserving the cap.
			fifthChannel := make(chan *tailcfg.MapResponse, 10)
			err = batcher.Batcher.AddNode(
				node1.n.ID,
				fifthChannel,
				tailcfg.CapabilityVersion(100),
				nil,
			)
			require.NoError(t, err)

			// Yield to allow connection to be processed
			runtime.Gosched()

			// Verify debug status shows correct connection count.
			t.Logf("Verifying debug status shows multiple connections...")

			debugInfo := batcher.Debug()

			if info, exists := debugInfo[node1.n.ID]; exists {
				t.Logf("Node1 debug info: %+v", info)

				if info.ActiveConnections != maxConcurrentMapSessionsPerNode {
					t.Errorf(
						"Node1 should have %d active connections, got %d",
						maxConcurrentMapSessionsPerNode,
						info.ActiveConnections,
					)
				} else {
					t.Logf("SUCCESS: Node1 correctly bounds overlapping connections")
				}

				if !info.Connected {
					t.Errorf(
						"Node1 should show as connected with overlapping connections",
					)
				}
			}

			if info, exists := debugInfo[node2.n.ID]; exists {
				if info.ActiveConnections != 1 {
					t.Errorf(
						"Node2 should have 1 active connection, got %d",
						info.ActiveConnections,
					)
				}
			}

			// Send update and verify ALL connections receive it.
			t.Logf("Testing update distribution to all connections...")

			// Clear any existing updates from all channels
			clearChannel := func(ch chan *tailcfg.MapResponse) {
				for {
					select {
					case <-ch:
						// drain
					default:
						return
					}
				}
			}

			clearChannel(node1.ch)
			clearChannel(secondChannel)
			clearChannel(thirdChannel)
			clearChannel(fourthChannel)
			clearChannel(fifthChannel)
			clearChannel(node2.ch)

			// Send a change notification from node2 (so node1 should receive it on all connections)
			testChangeSet := change.NodeAdded(node2.n.ID)

			batcher.AddWork(testChangeSet)

			// Wait for updates to propagate to at least one channel
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				assert.Positive(
					c,
					len(node1.ch)+len(secondChannel)+len(thirdChannel),
					"should have received updates",
				)
			}, 5*time.Second, 50*time.Millisecond, "waiting for updates to propagate")

			// Verify the two newest connections receive the update.
			connection1Received := false
			connection2Received := false
			connection3Received := false
			connection4Received := false
			connection5Received := false

			select {
			case <-node1.ch:
				t.Errorf("Replaced connection received an update")
			case <-time.After(100 * time.Millisecond):
			}

			select {
			case mapResp := <-secondChannel:
				connection2Received = (mapResp != nil)
				t.Logf("Node1 connection 2 received update: %t", connection2Received)
			case <-time.After(500 * time.Millisecond):
				t.Errorf("Node1 connection 2 did not receive update")
			}

			select {
			case mapResp := <-thirdChannel:
				connection3Received = (mapResp != nil)
				t.Logf("Node1 connection 3 received update: %t", connection3Received)
			case <-time.After(500 * time.Millisecond):
				t.Errorf("Node1 connection 3 did not receive update")
			}

			select {
			case mapResp := <-fourthChannel:
				connection4Received = (mapResp != nil)
				t.Logf("Node1 connection 4 received update: %t", connection4Received)
			case <-time.After(500 * time.Millisecond):
				t.Errorf("Node1 connection 4 did not receive update")
			}

			select {
			case mapResp := <-fifthChannel:
				connection5Received = (mapResp != nil)
				t.Logf("Node1 connection 5 received update: %t", connection5Received)
			case <-time.After(500 * time.Millisecond):
				t.Errorf("Node1 connection 5 did not receive update")
			}

			if !connection1Received && connection2Received && connection3Received &&
				connection4Received && connection5Received {
				t.Logf("SUCCESS: Only the four newest connections received the update")
			} else {
				t.Errorf(
					"FAILURE: Bounded multi-connection broadcast failed - conn1: %t, conn2: %t, conn3: %t, conn4: %t, conn5: %t",
					connection1Received,
					connection2Received,
					connection3Received,
					connection4Received,
					connection5Received,
				)
			}

			// Test connection removal and verify remaining connections still work.
			t.Logf("Testing connection removal...")

			// Remove the second connection
			removed := batcher.RemoveNode(node1.n.ID, secondChannel)
			if !removed {
				t.Errorf("Failed to remove second connection for node1")
			}

			// Yield to allow removal to be processed
			runtime.Gosched()

			// Verify the other three admitted connections remain.
			debugInfo2 := batcher.Debug()
			if info, exists := debugInfo2[node1.n.ID]; exists {
				if info.ActiveConnections != maxConcurrentMapSessionsPerNode-1 {
					t.Errorf(
						"Node1 should have %d active connections after removal, got %d",
						maxConcurrentMapSessionsPerNode-1,
						info.ActiveConnections,
					)
				} else {
					t.Logf(
						"SUCCESS: Node1 correctly shows %d active connections after removal",
						maxConcurrentMapSessionsPerNode-1,
					)
				}
			}

			// Send another update and verify remaining connections still work
			clearChannel(thirdChannel)

			testChangeSet2 := change.NodeAdded(node2.n.ID)

			batcher.AddWork(testChangeSet2)

			// Wait for updates to propagate to the remaining channel.
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				assert.NotEmpty(c, thirdChannel, "should have received updates")
			}, 5*time.Second, 50*time.Millisecond, "waiting for updates to propagate")

			// Verify only the remaining connection receives updates.
			remaining1Received := false

			select {
			case mapResp := <-thirdChannel:
				remaining1Received = (mapResp != nil)
			case <-time.After(500 * time.Millisecond):
				t.Errorf("Node1 connection 3 did not receive update after removal")
			}

			if remaining1Received {
				t.Logf(
					"SUCCESS: Remaining connection still receives updates after removal",
				)
			} else {
				t.Errorf("FAILURE: Remaining connection did not receive updates")
			}

			// Drain secondChannel of any messages received before removal
			// (the test wrapper sends NodeOffline before removal, which may have reached this channel)
			clearChannel(secondChannel)

			// Verify second channel no longer receives new updates after being removed
			select {
			case <-secondChannel:
				t.Errorf(
					"Removed connection still received update - this should not happen",
				)
			case <-time.After(100 * time.Millisecond):
				t.Logf("SUCCESS: Removed connection correctly no longer receives updates")
			}
		})
	}
}

func TestMapSessionOverlapLimitConcurrent(t *testing.T) {
	t.Parallel()

	mc := newMultiChannelNodeConn(1, nil)

	const attempts = 64

	panics := runConcurrentlyWithTimeout(t, attempts, 5*time.Second, func(i int) {
		entry := makeConnectionEntry(
			fmt.Sprintf("connection-%d", i),
			make(chan *tailcfg.MapResponse, 1),
		)
		mc.addConnectionWithLimit(entry, maxConcurrentMapSessionsPerNode)
	})

	require.Zero(t, panics)
	assert.Equal(t, maxConcurrentMapSessionsPerNode, mc.getActiveConnectionCount())
}

// waitInitialMapSendParked waits until a goroutine is blocked in AddNode's
// initial map send, which proves that map has been generated.
func waitInitialMapSendParked(t *testing.T) {
	t.Helper()

	const addNode = "github.com/juanfont/headscale/hscontrol/mapper.(*Batcher).AddNode("

	buf := make([]byte, 1<<22)

	require.Eventually(t, func() bool {
		stacks := string(buf[:runtime.Stack(buf, true)])
		for g := range strings.SplitSeq(stacks, "\n\n") {
			header, frames, _ := strings.Cut(g, "\n")
			if strings.Contains(header, "[select") &&
				strings.HasPrefix(frames, addNode) {
				return true
			}
		}

		return false
	}, 5*time.Second, time.Millisecond)
}

// TestEvictedSessionLeavesPeerTrackingAlone evicts a stream whose initial map,
// generated while a peer was hidden, is still in flight. The newer streams
// list the peer, and the evicted call must not remove it from them.
func TestEvictedSessionLeavesPeerTrackingAlone(t *testing.T) {
	td, cleanup := setupBatcherWithTestData(
		t,
		NewBatcherAndMapper,
		2,
		1,
		normalBufferSize,
	)
	defer cleanup()

	b := unwrapBatcher(td.Batcher)
	peer, target := td.Nodes[0].n.ID.NodeID(), td.Nodes[1].n.ID
	capVer := tailcfg.CapabilityVersion(100)

	peerIDs := func(resp *tailcfg.MapResponse) []tailcfg.NodeID {
		ids := make([]tailcfg.NodeID, 0, len(resp.Peers))
		for _, p := range resp.Peers {
			ids = append(ids, p.ID)
		}

		return ids
	}

	_, err := td.State.SetPolicy([]byte(`{"acls":[]}`))
	require.NoError(t, err)

	// Unbuffered and unread: AddNode parks on the initial map send.
	evictedCh := make(chan *tailcfg.MapResponse)
	addErr := make(chan error, 1)

	go func() { addErr <- b.AddNode(target, evictedCh, capVer, nil) }()

	waitInitialMapSendParked(t)

	_, err = td.State.SetPolicy(
		[]byte(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`),
	)
	require.NoError(t, err)

	// The last of these evicts the parked stream.
	newer := make([]chan *tailcfg.MapResponse, maxConcurrentMapSessionsPerNode)
	for i := range newer {
		newer[i] = make(chan *tailcfg.MapResponse, normalBufferSize)
		require.NoError(t, b.AddNode(target, newer[i], capVer, nil))
		require.Contains(t, peerIDs(<-newer[i]), peer, "stream %d initial map", i)
	}

	stale := <-evictedCh
	require.NotContains(t, peerIDs(stale), peer, "the map predates the policy change")
	require.NoError(t, <-addErr)

	// Queued behind anything the evicted call queued.
	b.AddWork(change.DERPMap())

	for i, ch := range newer {
		for done := false; !done; {
			select {
			case resp := <-ch:
				require.NotContains(t, resp.PeersRemoved, peer, "stream %d", i)
				done = resp.DERPMap != nil
			case <-time.After(5 * time.Second):
				t.Fatalf("stream %d never got the DERP map", i)
			}
		}
	}

	nc, ok := b.nodes.Load(target)
	require.True(t, ok)

	assert.True(t, tracked(nc, peer), "the peer stays tracked as sent")
}

// tracked reports whether nc tracks id as sent. It reads under workMu, as
// the batcher does: a full map replaces the set with Clear then Store, so a
// read outside it can land between the two.
func tracked(nc *multiChannelNodeConn, id tailcfg.NodeID) bool {
	nc.workMu.Lock()
	defer nc.workMu.Unlock()

	_, ok := nc.lastSentPeers.Load(id)

	return ok
}

// TestOlderInitialMapLeavesNewerStreamsPeers keeps a stream whose initial map,
// generated while a peer was hidden, in flight until newer streams of the node
// have recorded theirs, which list the peer. Finishing the older call must not
// remove the peer from them, and must bring the older stream up to date.
func TestOlderInitialMapLeavesNewerStreamsPeers(t *testing.T) {
	td, cleanup := setupBatcherWithTestData(
		t,
		NewBatcherAndMapper,
		2,
		1,
		normalBufferSize,
	)
	defer cleanup()

	b := unwrapBatcher(td.Batcher)
	peer, target := td.Nodes[0].n.ID.NodeID(), td.Nodes[1].n.ID
	capVer := tailcfg.CapabilityVersion(100)

	peerIDs := func(resp *tailcfg.MapResponse) []tailcfg.NodeID {
		ids := make([]tailcfg.NodeID, 0, len(resp.Peers))
		for _, p := range resp.Peers {
			ids = append(ids, p.ID)
		}

		return ids
	}

	_, err := td.State.SetPolicy([]byte(`{"acls":[]}`))
	require.NoError(t, err)

	// Unbuffered and unread: AddNode parks on the initial map send.
	olderCh := make(chan *tailcfg.MapResponse)
	addErr := make(chan error, 1)

	go func() { addErr <- b.AddNode(target, olderCh, capVer, nil) }()

	waitInitialMapSendParked(t)

	_, err = td.State.SetPolicy(
		[]byte(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`),
	)
	require.NoError(t, err)

	// One short of the cap, so the older stream stays.
	newer := make([]chan *tailcfg.MapResponse, maxConcurrentMapSessionsPerNode-1)
	for i := range newer {
		newer[i] = make(chan *tailcfg.MapResponse, normalBufferSize)
		require.NoError(t, b.AddNode(target, newer[i], capVer, nil))
		require.Contains(t, peerIDs(<-newer[i]), peer, "stream %d initial map", i)
	}

	// Read from here on, so later sends find the older stream draining.
	older := make(chan *tailcfg.MapResponse, normalBufferSize)

	go func() {
		for {
			select {
			case resp := <-olderCh:
				older <- resp
			case <-t.Context().Done():
				return
			}
		}
	}()

	stale := <-older
	require.NotContains(t, peerIDs(stale), peer, "the map predates the policy change")
	require.NoError(t, <-addErr)

	// Queued behind anything the older call queued.
	b.AddWork(change.DERPMap())

	for i, ch := range newer {
		for done := false; !done; {
			select {
			case resp := <-ch:
				require.NotContains(t, resp.PeersRemoved, peer, "stream %d", i)
				done = resp.DERPMap != nil
			case <-time.After(5 * time.Second):
				t.Fatalf("stream %d never got the DERP map", i)
			}
		}
	}

	nc, ok := b.nodes.Load(target)
	require.True(t, ok)

	assert.True(t, tracked(nc, peer), "the peer stays tracked as sent")

	for listed := false; !listed; {
		select {
		case resp := <-older:
			listed = slices.Contains(peerIDs(resp), peer)
		case <-time.After(5 * time.Second):
			t.Fatal("the older stream never got the peer")
		}
	}
}

// TestNodeDeletedWhileChangesPending reproduces issue #2924 where deleting a node
// from state while there are pending changes for that node in the batcher causes
// "node not found" errors. The race condition occurs when:
// 1. Node is connected and changes are queued for it
// 2. Node is deleted from state (NodeStore) but not from batcher
// 3. Batcher worker tries to generate map response for deleted node
// 4. Mapper fails to find node in state, causing repeated "node not found" errors.
func TestNodeDeletedWhileChangesPending(t *testing.T) {
	for _, batcherFunc := range allBatcherFunctions {
		t.Run(batcherFunc.name, func(t *testing.T) {
			// Create test environment with 3 nodes
			testData, cleanup := setupBatcherWithTestData(
				t,
				batcherFunc.fn,
				1,
				3,
				normalBufferSize,
			)
			defer cleanup()

			batcher := testData.Batcher
			st := testData.State
			node1 := &testData.Nodes[0]
			node2 := &testData.Nodes[1]
			node3 := &testData.Nodes[2]

			t.Logf(
				"Testing issue #2924: Node1=%d, Node2=%d, Node3=%d",
				node1.n.ID,
				node2.n.ID,
				node3.n.ID,
			)

			// Helper to drain channels
			drainCh := func(ch chan *tailcfg.MapResponse) {
				for {
					select {
					case <-ch:
						// drain
					default:
						return
					}
				}
			}

			// Start update consumers for all nodes
			node1.start()
			node2.start()
			node3.start()

			defer node1.cleanup()
			defer node2.cleanup()
			defer node3.cleanup()

			// Connect all nodes to the batcher
			require.NoError(
				t,
				batcher.AddNode(
					node1.n.ID,
					node1.ch,
					tailcfg.CapabilityVersion(100),
					nil,
				),
			)
			require.NoError(
				t,
				batcher.AddNode(
					node2.n.ID,
					node2.ch,
					tailcfg.CapabilityVersion(100),
					nil,
				),
			)
			require.NoError(
				t,
				batcher.AddNode(
					node3.n.ID,
					node3.ch,
					tailcfg.CapabilityVersion(100),
					nil,
				),
			)

			// Wait for all nodes to be connected
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				assert.True(
					c,
					batcher.IsConnected(node1.n.ID),
					"node1 should be connected",
				)
				assert.True(
					c,
					batcher.IsConnected(node2.n.ID),
					"node2 should be connected",
				)
				assert.True(
					c,
					batcher.IsConnected(node3.n.ID),
					"node3 should be connected",
				)
			}, 5*time.Second, 50*time.Millisecond, "waiting for nodes to connect")

			// Get initial work errors count
			lfb := unwrapBatcher(batcher)
			initialWorkErrors := lfb.WorkErrors()
			t.Logf("Initial work errors: %d", initialWorkErrors)

			// Clear channels to prepare for the test
			drainCh(node1.ch)
			drainCh(node2.ch)
			drainCh(node3.ch)

			// Get node view for deletion
			nodeToDelete, ok := st.GetNodeByID(node3.n.ID)
			require.True(t, ok, "node3 should exist in state")

			// Delete the node from state - this returns a NodeRemoved change
			// In production, this change is sent to batcher via app.Change()
			nodeChanges, err := st.DeleteNode(nodeToDelete)
			require.NoError(t, err, "should be able to delete node from state")

			// Verify node is deleted from state
			_, exists := st.GetNodeByID(node3.n.ID)
			require.False(t, exists, "node3 should be deleted from state")

			// Send the NodeRemoved change to batcher (this is what app.Change() does)
			// With the fix, this should clean up node3 from batcher's internal state
			batcher.AddWork(nodeChanges...)

			// Wait for the batcher to process the removal and clean up the node
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				assert.False(
					c,
					batcher.IsConnected(node3.n.ID),
					"node3 should be disconnected from batcher",
				)
			}, 5*time.Second, 50*time.Millisecond, "waiting for node removal to be processed")

			t.Logf(
				"Node %d connected in batcher after NodeRemoved: %v",
				node3.n.ID,
				batcher.IsConnected(node3.n.ID),
			)

			// Now queue changes that would have caused errors before the fix
			// With the fix, these should NOT cause "node not found" errors
			// because node3 was cleaned up when NodeRemoved was processed
			batcher.AddWork(change.FullUpdate())
			batcher.AddWork(change.PolicyChange())

			// Wait for work to be processed and verify no errors occurred
			// With the fix, no new errors should occur because the deleted node
			// was cleaned up from batcher state when NodeRemoved was processed
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				finalWorkErrors := lfb.WorkErrors()
				newErrors := finalWorkErrors - initialWorkErrors
				assert.Zero(
					c,
					newErrors,
					"Fix for #2924: should have no work errors after node deletion",
				)
			}, 5*time.Second, 100*time.Millisecond, "waiting for work processing to complete without errors")

			// Verify remaining nodes still work correctly
			drainCh(node1.ch)
			drainCh(node2.ch)
			batcher.AddWork(change.NodeAdded(node1.n.ID))

			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				// Node 1 and 2 should receive updates
				stats1 := NodeStats{TotalUpdates: node1.updateCount.Load()}
				stats2 := NodeStats{TotalUpdates: node2.updateCount.Load()}
				assert.Positive(
					c,
					stats1.TotalUpdates,
					"node1 should have received updates",
				)
				assert.Positive(
					c,
					stats2.TotalUpdates,
					"node2 should have received updates",
				)
			}, 5*time.Second, 100*time.Millisecond, "waiting for remaining nodes to receive updates")
		})
	}
}

func TestRemoveNodeChannelAlreadyRemoved(t *testing.T) {
	for _, batcherFunc := range allBatcherFunctions {
		t.Run(batcherFunc.name, func(t *testing.T) {
			t.Run(
				"marks disconnected when removed channel was last active connection",
				func(t *testing.T) {
					testData, cleanup := setupBatcherWithTestData(
						t,
						batcherFunc.fn,
						1,
						1,
						normalBufferSize,
					)
					defer cleanup()

					lfb := unwrapBatcher(testData.Batcher)

					nodeID := testData.Nodes[0].n.ID
					ch := make(chan *tailcfg.MapResponse, normalBufferSize)
					require.NoError(
						t,
						lfb.AddNode(nodeID, ch, tailcfg.CapabilityVersion(100), nil),
					)

					assert.EventuallyWithT(t, func(c *assert.CollectT) {
						assert.True(
							c,
							lfb.IsConnected(nodeID),
							"node should be connected after AddNode",
						)
					}, 5*time.Second, 50*time.Millisecond, "waiting for node to be connected")

					nodeConn, exists := lfb.nodes.Load(nodeID)
					require.True(
						t,
						exists,
						"node connection should exist",
					)
					require.True(
						t,
						nodeConn.removeConnectionByChannel(ch),
						"manual channel removal should succeed",
					)

					removed := lfb.RemoveNode(nodeID, ch)
					assert.False(
						t,
						removed,
						"RemoveNode should report no remaining active connections",
					)

					assert.EventuallyWithT(t, func(c *assert.CollectT) {
						assert.False(
							c,
							lfb.IsConnected(nodeID),
							"node should be disconnected after last connection is gone",
						)
					}, 5*time.Second, 50*time.Millisecond, "waiting for node to be disconnected")

					close(ch)
				},
			)

			t.Run(
				"keeps connected when another connection is still active",
				func(t *testing.T) {
					testData, cleanup := setupBatcherWithTestData(
						t,
						batcherFunc.fn,
						1,
						1,
						normalBufferSize,
					)
					defer cleanup()

					lfb := unwrapBatcher(testData.Batcher)

					nodeID := testData.Nodes[0].n.ID
					ch1 := make(chan *tailcfg.MapResponse, normalBufferSize)
					ch2 := make(chan *tailcfg.MapResponse, normalBufferSize)

					require.NoError(
						t,
						lfb.AddNode(nodeID, ch1, tailcfg.CapabilityVersion(100), nil),
					)
					require.NoError(
						t,
						lfb.AddNode(nodeID, ch2, tailcfg.CapabilityVersion(100), nil),
					)

					assert.EventuallyWithT(t, func(c *assert.CollectT) {
						assert.True(
							c,
							lfb.IsConnected(nodeID),
							"node should be connected after AddNode",
						)
					}, 5*time.Second, 50*time.Millisecond, "waiting for node to be connected")

					nodeConn, exists := lfb.nodes.Load(nodeID)
					require.True(
						t,
						exists,
						"node connection should exist",
					)
					require.True(
						t,
						nodeConn.removeConnectionByChannel(ch1),
						"manual channel removal should succeed",
					)

					removed := lfb.RemoveNode(nodeID, ch1)
					assert.True(
						t,
						removed,
						"RemoveNode should report node still has active connections",
					)
					assert.True(
						t,
						lfb.IsConnected(nodeID),
						"node should still be connected while another connection exists",
					)
					assert.Equal(
						t,
						1,
						nodeConn.getActiveConnectionCount(),
						"exactly one active connection should remain",
					)

					close(ch1)
				},
			)
		})
	}
}

// unwrapBatcher extracts the underlying *Batcher from the test wrapper.
func unwrapBatcher(b *testBatcherWrapper) *Batcher {
	return b.Batcher
}

// TestAddWorkDropsEmptyChanges ensures an empty-only batch produces no
// pending entries on any recipient node.
func TestAddWorkDropsEmptyChanges(t *testing.T) {
	lb := setupLightweightBatcher(t, 5, 16)
	defer lb.cleanup()

	// A zero-value change.Change is empty: no peers changed, no patches,
	// no full update, no removal.
	empty := change.Change{}
	require.True(t, empty.IsEmpty(), "zero change must be empty")

	lb.b.AddWork(empty)

	require.Equal(
		t,
		0,
		countTotalPending(lb.b),
		"empty change must not create pending entries on any node",
	)
	require.Equal(
		t,
		0,
		countNodesPending(lb.b),
		"empty change must not mark any node as having pending work",
	)
}

// TestAddWorkEmptyMixedWithReal ensures empty changes dropped from a batch
// do not affect delivery of the real changes alongside them.
func TestAddWorkEmptyMixedWithReal(t *testing.T) {
	lb := setupLightweightBatcher(t, 3, 16)
	defer lb.cleanup()

	added := change.NodeAdded(types.NodeID(42))
	empty := change.Change{}

	lb.b.AddWork(empty, added, empty)

	// The real change must land for every connected node; empties must not
	// add anything.
	require.Equal(
		t,
		3,
		countNodesPending(lb.b),
		"all 3 nodes should have the real change pending",
	)

	for id := range lb.channels {
		pending := getPendingForNode(lb.b, id)
		require.Len(
			t,
			pending,
			1,
			"node %d must have exactly the one real change pending, no empties",
			id,
		)
	}
}

// TestAddWorkFullUpdateUnaffectedByEmpty ensures that a full update in
// the batch still takes precedence and replaces pending state, regardless
// of any empty changes in the same batch.
func TestAddWorkFullUpdateUnaffectedByEmpty(t *testing.T) {
	lb := setupLightweightBatcher(t, 3, 16)
	defer lb.cleanup()

	lb.b.AddWork(change.Change{}, change.FullUpdate(), change.Change{})

	for id := range lb.channels {
		pending := getPendingForNode(lb.b, id)
		require.Len(t, pending, 1, "node %d pending should be the single full update", id)
		require.True(
			t,
			pending[0].IsFull(),
			"node %d pending entry must be the full update",
			id,
		)
	}
}

var errInjectedSSHPolicy = errors.New("injected SSH policy failure")

type failingSSHPolicyManager struct {
	policy.PolicyManager
}

func (failingSSHPolicyManager) SSHPolicy(
	string,
	types.NodeView,
) (*tailcfg.SSHPolicy, error) {
	return nil, errInjectedSSHPolicy
}

// TestSSHPolicyEmptyOnWire pins that a node without SSH rules, or whose SSH
// policy fails to compile, gets "SSHPolicy":{"rules":[]}. A nil SSHPolicy
// leaves the client's previous rules in force.
// https://github.com/juanfont/headscale/issues/3508
func TestSSHPolicyEmptyOnWire(t *testing.T) {
	for name, failCompile := range map[string]bool{
		"no ssh rules":  false,
		"compile error": true,
	} {
		t.Run(name, func(t *testing.T) {
			testData, cleanup := setupBatcherWithTestData(
				t,
				NewBatcherAndMapper,
				1,
				2,
				normalBufferSize,
			)
			defer cleanup()

			if failCompile {
				testData.State.WrapPolicyManagerForTest(
					func(pm policy.PolicyManager) policy.PolicyManager {
						return failingSSHPolicyManager{PolicyManager: pm}
					},
				)
			}

			self := testData.Nodes[0].n.ID
			mc := newMockNodeConnection(self)

			require.NoError(
				t,
				handleNodeChange(mc, testData.Batcher.mapper, change.PolicyChange()),
			)
			require.NoError(
				t,
				handleNodeChange(mc, testData.Batcher.mapper, change.FullSelf(self)),
			)

			sent := mc.getSent()
			require.Len(t, sent, 2)

			for _, resp := range sent {
				wire, err := json.Marshal(resp)
				require.NoError(t, err)
				assert.Contains(t, string(wire), `"SSHPolicy":{"rules":[]}`)
			}
		})
	}
}

// TestAddWorkDeletionNotTreatedAsEmpty ensures the empty filter does not
// swallow a deletion — its teardown must still run, and the deleted node's
// peers must still see the removal.
func TestAddWorkDeletionNotTreatedAsEmpty(t *testing.T) {
	lb := setupLightweightBatcher(t, 4, 16)
	defer lb.cleanup()

	// Remove node 4, a peer of nodes 1 and 2 only.
	removal := change.NodeRemoved(types.NodeID(4), 1, 2)
	require.False(t, removal[0].IsEmpty(), "the teardown change is not empty")

	lb.b.AddWork(removal...)

	// Node 4 must be evicted from the batcher.
	_, exists := lb.b.nodes.Load(types.NodeID(4))
	require.False(t, exists, "removed node must be evicted from batcher")

	// Only its peers have the removal pending.
	require.Equal(
		t,
		2,
		countNodesPending(lb.b),
		"only the deleted node's 2 peers must have the removal pending",
	)
}

// TestDeleteWhileInitialMapInFlight deletes a peer while a node's initial
// map, which still lists it, is in flight. The node must be told the peer is
// gone once the map is out, also when the policy refresh fails and only the
// deletion's own removals go out.
func TestDeleteWhileInitialMapInFlight(t *testing.T) {
	for _, tc := range []struct {
		name         string
		policyChange bool
	}{
		{"with_policy_change", true},
		{"removal_only", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			td, cleanup := setupBatcherWithTestData(
				t,
				NewBatcherAndMapper,
				1,
				3,
				normalBufferSize,
			)
			defer cleanup()

			b := td.Batcher
			n1, n2, n3 := &td.Nodes[0], &td.Nodes[1], &td.Nodes[2]
			capVer := tailcfg.CapabilityVersion(100)

			n2.start()
			n3.start()

			defer n2.cleanup()
			defer n3.cleanup()

			require.NoError(t, b.AddNode(n2.n.ID, n2.ch, capVer, nil))
			require.NoError(t, b.AddNode(n3.n.ID, n3.ch, capVer, nil))

			// Unbuffered and unread: AddNode blocks on the initial map.
			ch1 := make(chan *tailcfg.MapResponse)
			addErr := make(chan error, 1)

			go func() { addErr <- b.AddNode(n1.n.ID, ch1, capVer, nil) }()

			waitInitialMapSendParked(t)

			v3, ok := td.State.GetNodeByID(n3.n.ID)
			require.True(t, ok)

			changes, err := td.State.DeleteNode(v3)
			require.NoError(t, err)

			if !tc.policyChange {
				changes = slices.DeleteFunc(changes, func(c change.Change) bool {
					return c.RequiresRuntimePeerComputation
				})
			}

			b.AddWork(changes...)

			// Let ticks render n1's changes while its stream waits.
			time.Sleep(300 * time.Millisecond) //nolint:forbidigo // test coordination

			initial := <-ch1
			require.NotNil(t, initial.Node, "first frame is the initial map")

			initialPeers := make([]tailcfg.NodeID, 0, len(initial.Peers))
			for _, p := range initial.Peers {
				initialPeers = append(initialPeers, p.ID)
			}

			require.Contains(
				t,
				initialPeers,
				n3.n.ID.NodeID(),
				"the initial map predates the delete",
			)

			deadline := time.After(3 * time.Second)

			for {
				select {
				case resp := <-ch1:
					if slices.Contains(resp.PeersRemoved, n3.n.ID.NodeID()) {
						require.NoError(t, <-addErr)
						return
					}
				case <-deadline:
					t.Fatal("n1 was never told that deleted n3 is gone")
				}
			}
		})
	}
}

// TestHandleNodeChangeSendsRemovalsAsDelta checks that peers missing from a
// response listing the node's complete peer set go out first as a response
// of their own that clients can apply as a delta, and that the full-set
// response never carries them. Clients only report removals to IPN bus
// watchers opted out of full netmaps from delta responses.
//
// TODO(kradalby): with the tailscale/tailscale#15660 compat gone, removals
// ride the full-set response; adapt this and TestHandleNodeChangeRetryAfterRemoval.
func TestHandleNodeChangeSendsRemovalsAsDelta(t *testing.T) {
	tests := []struct {
		name  string
		nodes int
		ch    change.Change
	}{
		{"policy_change", 2, change.PolicyChange()},
		{"full_update", 2, change.FullUpdate()},
		// Clients ignore an empty Peers list, so an isolating full update
		// relies on the removal entirely.
		{"full_update_isolated", 1, change.FullUpdate()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testData, cleanup := setupBatcherWithTestData(
				t,
				NewBatcherAndMapper,
				1,
				tt.nodes,
				normalBufferSize,
			)
			defer cleanup()

			gone := tailcfg.NodeID(999)

			mc := newMockNodeConnection(testData.Nodes[0].n.ID)
			mc.peers.Store(gone, struct{}{})

			for i := range testData.Nodes[1:] {
				mc.peers.Store(testData.Nodes[i+1].n.ID.NodeID(), struct{}{})
			}

			require.NoError(t, handleNodeChange(mc, testData.Batcher.mapper, tt.ch))

			sent := mc.getSent()
			require.Len(t, sent, 2)

			assert.Equal(t, []tailcfg.NodeID{gone}, sent[0].PeersRemoved)
			_, ok := netmap.MutationsFromMapResponse(sent[0], time.Time{})
			assert.True(t, ok, "removal must be applicable as a delta: %+v", sent[0])

			assert.Empty(
				t,
				sent[1].PeersRemoved,
				"full-set response must not carry removals",
			)

			_, tracked := mc.peers.Load(gone)
			assert.False(t, tracked, "removed peer must leave lastSentPeers")
		})
	}
}

// TestHandleNodeChangeRetryAfterRemoval checks that a change retried after
// its removal was delivered but its content was not does not repeat the
// removal.
func TestHandleNodeChangeRetryAfterRemoval(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(
		t,
		NewBatcherAndMapper,
		1,
		2,
		normalBufferSize,
	)
	defer cleanup()

	gone := tailcfg.NodeID(999)

	mc := newMockNodeConnection(testData.Nodes[0].n.ID)
	mc.peers.Store(gone, struct{}{})

	var sends int

	mc.sendFn = func(resp *tailcfg.MapResponse) error {
		sends++
		if sends == 2 {
			return errNoReadyConnections
		}

		mc.sent = append(mc.sent, resp)

		return nil
	}

	err := handleNodeChange(mc, testData.Batcher.mapper, change.PolicyChange())
	require.ErrorIs(t, err, errNoReadyConnections)
	require.NoError(
		t,
		handleNodeChange(mc, testData.Batcher.mapper, change.PolicyChange()),
	)

	sent := mc.getSent()
	require.Len(t, sent, 2, "removal once, then the retried content")
	assert.Equal(t, []tailcfg.NodeID{gone}, sent[0].PeersRemoved)
	assert.Empty(t, sent[1].PeersRemoved)
	assert.NotEmpty(t, sent[1].PacketFilters)
}

// TestAddNodeRemovalSurvivesPendingLoss checks that a peer removed while a
// node had no stream reaches it as a delta after it reconnects, even when the
// removal [Batcher.AddNode] queued is lost: superseded by a full update, or
// dropped because the node disconnected again before delivery.
//
// TODO(kradalby): delete with the tailscale/tailscale#15660 compat, see
// capver.CanOldCodeBeCleanedUp.
func TestAddNodeRemovalSurvivesPendingLoss(t *testing.T) {
	const gone = tailcfg.NodeID(999)

	peerSets := []struct {
		name  string
		nodes int
	}{
		// Clients ignore an empty Peers list, so an isolated node relies on
		// the removal entirely.
		{"no_peers", 1},
		{"with_peer", 2},
	}

	recv := func(t *testing.T, ch <-chan *tailcfg.MapResponse) *tailcfg.MapResponse {
		t.Helper()

		select {
		case resp := <-ch:
			return resp
		case <-time.After(updateTimeout):
			t.Fatal("timed out waiting for map response")

			return nil
		}
	}

	// setup returns a batcher whose ticker never fires, so the queued
	// removal stays pending until the test runs a tick, and the node's conn
	// still tracking gone from an earlier stream.
	setup := func(t *testing.T, nodes int) (*Batcher, *multiChannelNodeConn, []tailcfg.NodeID) {
		t.Helper()

		testData, cleanup := setupBatcherWithTestData(
			t,
			NewBatcherAndMapper,
			1,
			nodes,
			normalBufferSize,
		)
		t.Cleanup(cleanup)

		b := NewBatcher(time.Hour, 1, testData.Batcher.mapper)
		b.Start()
		t.Cleanup(b.Close)

		self := testData.Nodes[0].n.ID
		nc := newMultiChannelNodeConn(self, b.mapper)
		nc.lastSentPeers.Store(gone, struct{}{})
		b.nodes.Store(self, nc)

		current := make([]tailcfg.NodeID, 0, nodes-1)
		for i := range testData.Nodes[1:] {
			current = append(current, testData.Nodes[i+1].n.ID.NodeID())
		}

		return b, nc, current
	}

	// connect drives the real AddNode and checks its initial map.
	connect := func(
		t *testing.T,
		b *Batcher,
		nc *multiChannelNodeConn,
		current []tailcfg.NodeID,
	) chan *tailcfg.MapResponse {
		t.Helper()

		ch := make(chan *tailcfg.MapResponse, normalBufferSize)
		require.NoError(t, b.AddNode(nc.id, ch, 100, nil))

		initial := recv(t, ch)
		require.NotNil(t, initial.Node, "initial map must carry Node")
		require.NotNil(t, initial.Peers, "initial map must carry the full peer set")

		ids := make([]tailcfg.NodeID, 0, len(initial.Peers))
		for _, p := range initial.Peers {
			ids = append(ids, p.ID)
		}

		assert.ElementsMatch(t, current, ids)
		assert.Empty(t, initial.PeersRemoved, "initial map must not carry removals")

		for _, id := range current {
			assert.True(t, tracked(nc, id), "initial map peer %d must be tracked", id)
		}

		return ch
	}

	// settle waits for the tick's bundle to finish and checks tracking.
	settle := func(
		t *testing.T,
		nc *multiChannelNodeConn,
		current []tailcfg.NodeID,
		wantGone bool,
	) {
		t.Helper()

		require.Eventually(t, func() bool { return !nc.inFlight.Load() },
			updateTimeout, 10*time.Millisecond)

		for _, id := range current {
			assert.True(t, tracked(nc, id), "current peer %d must stay tracked", id)
		}

		require.Equal(
			t,
			wantGone,
			tracked(nc, gone),
			"peer %d must stay tracked until its removal is delivered",
			gone,
		)
	}

	assertRemoval := func(t *testing.T, resp *tailcfg.MapResponse) {
		t.Helper()

		assert.Equal(t, []tailcfg.NodeID{gone}, resp.PeersRemoved)
		_, ok := netmap.MutationsFromMapResponse(resp, time.Time{})
		assert.True(t, ok, "removal must be applicable as a delta: %+v", resp)
	}

	t.Run("full_supersedes_queued_removal", func(t *testing.T) {
		for _, ps := range peerSets {
			t.Run(ps.name, func(t *testing.T) {
				b, nc, current := setup(t, ps.nodes)
				ch := connect(t, b, nc, current)

				// A full in the same tick replaces the queued removal.
				b.AddWork(change.FullUpdate())
				b.processBatchedChanges()

				var before []*tailcfg.MapResponse

				full := recv(t, ch)
				for full.Peers == nil {
					before = append(before, full)
					full = recv(t, ch)
				}

				require.Len(t, before, 1, "removal must lead the full")
				assertRemoval(t, before[0])
				assert.Empty(t, full.PeersRemoved, "full must not carry removals")

				settle(t, nc, current, false)
				assert.Empty(t, ch, "no frames beyond removal and full")
			})
		}
	})

	t.Run("disconnect_before_delivery", func(t *testing.T) {
		for _, ps := range peerSets {
			t.Run(ps.name, func(t *testing.T) {
				b, nc, current := setup(t, ps.nodes)
				ch1 := connect(t, b, nc, current)

				// The node leaves before the tick, so the removal finds no
				// connection and is dropped.
				require.False(t, b.RemoveNode(nc.id, ch1))
				b.processBatchedChanges()
				settle(t, nc, current, true)

				ch2 := connect(t, b, nc, current)
				b.processBatchedChanges()

				assertRemoval(t, recv(t, ch2))
				settle(t, nc, current, false)
				assert.Empty(t, ch2, "no frames beyond the removal")
			})
		}
	})
}

// TestDNSConfigOnlyWithSelfRefresh checks policy responses leave DNSConfig
// out, which clients read as unchanged, while self refreshes carry it: a
// node's DNS config derives from its own CapMap and Hostinfo, and a
// DNSConfig forces clients into a full netmap rebuild.
func TestDNSConfigOnlyWithSelfRefresh(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(
		t,
		NewBatcherAndMapper,
		1,
		2,
		normalBufferSize,
	)
	defer cleanup()

	self := testData.Nodes[0].n.ID
	mc := newMockNodeConnection(self)

	require.NoError(
		t,
		handleNodeChange(mc, testData.Batcher.mapper, change.PolicyChange()),
	)
	require.NoError(
		t,
		handleNodeChange(mc, testData.Batcher.mapper, change.SelfUpdate(self)),
	)

	sent := mc.getSent()
	require.Len(t, sent, 2)
	assert.Nil(t, sent[0].DNSConfig, "policy response must not carry DNSConfig")
	assert.NotNil(t, sent[1].DNSConfig, "self refresh must carry DNSConfig")
}

// TestSelfSentOnlyWhenChanged pins that a policy recompute carries the
// node's own self to each connection that does not hold it yet: self renders
// from the same state as peers (issue #3502), and a Node forces a full client
// netmap rebuild.
func TestSelfSentOnlyWhenChanged(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(
		t,
		NewBatcherAndMapper,
		1,
		2,
		normalBufferSize,
	)
	defer cleanup()

	b := testData.Batcher.Batcher
	self := &testData.Nodes[0]

	rename := func(name string) {
		_, _, err := testData.State.RenameNode(self.n.ID, name)
		require.NoError(t, err)
	}

	require.NoError(t, b.AddNode(self.n.ID, self.ch, tailcfg.CapabilityVersion(100), nil))
	require.NotNil(t, expectReceive(t, self.ch, "initial map").Node)

	nc, ok := b.nodes.Load(self.n.ID)
	require.True(t, ok)

	policyFrame := func(chs ...chan *tailcfg.MapResponse) []*tailcfg.MapResponse {
		nc.workMu.Lock()
		defer nc.workMu.Unlock()

		require.NoError(t, handleNodeChange(nc, b.mapper, change.PolicyChange()))

		frames := make([]*tailcfg.MapResponse, 0, len(chs))
		for _, ch := range chs {
			frames = append(frames, expectReceive(t, ch, "policy frame"))
		}

		return frames
	}

	assert.Nil(t, policyFrame(self.ch)[0].Node, "unchanged self must be dropped")

	rename("renamed")

	frame := policyFrame(self.ch)[0]
	require.NotNil(t, frame.Node, "moved self must be sent")
	assert.Contains(t, frame.Node.Name, "renamed")

	// A connection joining after self moved gets the new self in its
	// initial map; the next recompute must still reach the older one.
	rename("renamed-again")

	ch2 := make(chan *tailcfg.MapResponse, normalBufferSize)
	require.NoError(t, b.AddNode(self.n.ID, ch2, tailcfg.CapabilityVersion(100), nil))
	require.NotNil(t, expectReceive(t, ch2, "second connection's initial map").Node)

	frames := policyFrame(self.ch, ch2)
	require.NotNil(t, frames[0].Node, "first connection still holds the old self")
	assert.Contains(t, frames[0].Node.Name, "renamed-again")
	assert.Nil(t, frames[1].Node, "second connection already holds the new self")
}

// TestSSHPolicySentOnlyWhenChanged pins that policy frames drop an SSHPolicy
// the client already holds, since any non-nil SSHPolicy forces a full client
// netmap rebuild, while initial maps and real changes still carry it.
// https://github.com/juanfont/headscale/issues/3508
func TestSSHPolicySentOnlyWhenChanged(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(
		t,
		NewBatcherAndMapper,
		1,
		2,
		normalBufferSize,
	)
	defer cleanup()

	b := testData.Batcher.Batcher
	self := &testData.Nodes[0]

	policy := func(sshUser, group string) []byte {
		ssh := ""
		if sshUser != "" {
			ssh = fmt.Sprintf(
				`, "ssh": [{
				"action": "accept",
				"src":    ["autogroup:member"],
				"dst":    ["autogroup:self"],
				"users":  [%q]
			}]`,
				sshUser,
			)
		}

		return fmt.Appendf(
			nil,
			`{
			"groups": {%q: []},
			"acls":   [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]%s
		}`,
			"group:"+group,
			ssh,
		)
	}

	_, err := testData.State.SetPolicy(policy("root", "a"))
	require.NoError(t, err)

	require.NoError(t, b.AddNode(self.n.ID, self.ch, tailcfg.CapabilityVersion(100), nil))

	initial := expectReceive(t, self.ch, "initial map")
	require.NotNil(t, initial.SSHPolicy)
	require.NotEmpty(t, initial.SSHPolicy.Rules)

	nc, ok := b.nodes.Load(self.n.ID)
	require.True(t, ok)

	policyFrame := func(chs ...chan *tailcfg.MapResponse) []*tailcfg.MapResponse {
		nc.workMu.Lock()
		defer nc.workMu.Unlock()

		require.NoError(t, handleNodeChange(nc, b.mapper, change.PolicyChange()))

		frames := make([]*tailcfg.MapResponse, 0, len(chs))
		for _, ch := range chs {
			frames = append(frames, expectReceive(t, ch, "policy frame"))
		}

		return frames
	}

	steps := []struct {
		name     string
		policy   []byte // nil: no policy change
		wantSent bool
		wantSSH  bool
	}{
		{"nothing changed", nil, false, false},
		{"acl-only change", policy("root", "b"), false, false},
		{"ssh users changed", policy("alice", "b"), true, true},
		{"ssh removed", policy("", "b"), true, false},
		{"acl-only change without ssh", policy("", "c"), false, false},
	}

	for _, step := range steps {
		if step.policy != nil {
			_, err := testData.State.SetPolicy(step.policy)
			require.NoError(t, err)
		}

		frame := policyFrame(self.ch)[0]

		if !step.wantSent {
			assert.Nil(
				t,
				frame.SSHPolicy,
				"%s: unchanged SSHPolicy must be dropped",
				step.name,
			)

			_, delta := netmap.MutationsFromMapResponse(frame, time.Now())
			assert.True(t, delta, "%s: frame must apply as a delta", step.name)

			continue
		}

		require.NotNil(
			t,
			frame.SSHPolicy,
			"%s: changed SSHPolicy must be sent",
			step.name,
		)
		assert.Equal(t, step.wantSSH, len(frame.SSHPolicy.Rules) > 0, step.name)
	}

	// A new connection gets the policy in its initial map; afterwards both
	// connections hold it and drop it from the next policy frame.
	ch2 := make(chan *tailcfg.MapResponse, normalBufferSize)
	require.NoError(t, b.AddNode(self.n.ID, ch2, tailcfg.CapabilityVersion(100), nil))

	initial2 := expectReceive(t, ch2, "second connection's initial map")
	require.NotNil(t, initial2.SSHPolicy, "every initial map must carry SSHPolicy")

	for i, frame := range policyFrame(self.ch, ch2) {
		assert.Nil(t, frame.SSHPolicy, "connection %d already holds the policy", i)
	}
}

// TestInvisiblePeerChangeSendsNoFrame pins that a broadcast whose every
// changed peer is hidden from the recipient produces no frame for it, while
// the same change still reaches a recipient that sees the peer, and content
// that does not depend on seeing the peer still reaches everyone.
func TestInvisiblePeerChangeSendsNoFrame(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(
		t,
		NewBatcherAndMapper,
		2,
		2,
		normalBufferSize,
	)
	defer cleanup()

	b := testData.Batcher.Batcher

	_, err := testData.State.SetPolicy([]byte(
		`{"acls":[{"action":"accept","src":["autogroup:member"],"dst":["autogroup:self:*"]}]}`,
	))
	require.NoError(t, err)

	// sender and sibling share a user; other belongs to the second user, so
	// it cannot see either.
	sender, sibling, other := &testData.Nodes[0], &testData.Nodes[1], &testData.Nodes[2]

	for _, n := range []*node{sender, sibling, other} {
		require.NoError(t, b.AddNode(n.n.ID, n.ch, tailcfg.CapabilityVersion(100), nil))
		require.NotNil(t, expectReceive(t, n.ch, "initial map").Node)
	}

	deliver := func(to *node, c change.Change) {
		t.Helper()

		nc, ok := b.nodes.Load(to.n.ID)
		require.True(t, ok)

		nc.workMu.Lock()
		defer nc.workMu.Unlock()

		require.NoError(t, handleNodeChange(nc, b.mapper, c))
	}

	peerChanges := []struct {
		name    string
		c       change.Change
		carries func(*tailcfg.MapResponse) bool
	}{
		{
			"changed",
			change.NodeAdded(sender.n.ID),
			func(r *tailcfg.MapResponse) bool {
				return len(r.PeersChanged) == 1 &&
					r.PeersChanged[0].ID == sender.n.ID.NodeID()
			},
		},
		{
			"patched",
			change.NodeOnline(sender.n.ID),
			func(r *tailcfg.MapResponse) bool {
				return len(r.PeersChangedPatch) == 1 &&
					r.PeersChangedPatch[0].NodeID == sender.n.ID.NodeID()
			},
		},
	}

	for _, tt := range peerChanges {
		deliver(other, tt.c)
		expectNoReceive(
			t,
			other.ch,
			20*time.Millisecond,
			tt.name+": other cannot see sender",
		)

		deliver(sibling, tt.c)
		assert.True(
			t,
			tt.carries(expectReceive(t, sibling.ch, tt.name+": sibling sees sender")),
			"%s: sibling must get the peer",
			tt.name,
		)
	}

	deliver(other, change.PeersRemoved(sender.n.ID))
	assert.NotEmpty(t, expectReceive(t, other.ch, "removal").PeersRemoved)

	deliver(other, change.PolicyChange())
	assert.NotNil(t, expectReceive(t, other.ch, "policy").PacketFilters)

	_, _, err = testData.State.RenameNode(other.n.ID, "renamed")
	require.NoError(t, err)
	deliver(other, change.NodeAdded(other.n.ID))
	assert.NotNil(t, expectReceive(t, other.ch, "self").Node)

	deliver(
		other,
		change.PingNode(other.n.ID, &tailcfg.PingRequest{URL: "https://ping.test"}),
	)
	assert.NotNil(t, expectReceive(t, other.ch, "ping").PingRequest)
}

// TestWorkerDefersBundleOfSlowConnection pins that a connection which keeps
// draining, but slower than a bundle is sent, does not hold the worker for
// every send of the bundle. The node chooses how many responses its bundle
// carries, while the worker holds workMu and is shared by every other node:
// once the sends have waited connectionSendWait in total, the rest of the
// bundle waits in pending for the next tick.
func TestWorkerDefersBundleOfSlowConnection(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(
		t,
		NewBatcherAndMapper,
		1,
		1,
		normalBufferSize,
	)
	defer cleanup()

	// A batcher that never ticks, so deferred changes stay in pending.
	b := NewBatcher(time.Hour, 1, testData.Batcher.mapper)

	b.Start()
	defer b.Close()

	id := testData.Nodes[0].n.ID
	ch := make(chan *tailcfg.MapResponse) // unbuffered

	nc := newMultiChannelNodeConn(id, b.mapper)
	nc.addConnection(makeConnectionEntry("slow", ch))
	b.nodes.Store(id, nc)

	// Read one response per fifth of the wait: every send blocks, but well
	// short of backpressure.
	done := make(chan struct{})
	defer close(done)

	go func() {
		for {
			select {
			case <-time.After(connectionSendWait / 5):
			case <-done:
				return
			}

			select {
			case <-ch:
			case <-done:
				return
			}
		}
	}()

	bundle := make([]change.Change, 100)
	for i := range bundle {
		bundle[i] = change.DERPMap()
		bundle[i].Reason = fmt.Sprintf("derp map update %d", i)
	}

	start := time.Now()

	nc.inFlight.Store(true)
	b.queueWork(work{changes: bundle, nodeID: id})

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.False(c, nc.inFlight.Load())
	}, 5*time.Second, time.Millisecond, "worker should finish with the bundle")

	assert.Less(
		t,
		time.Since(start),
		10*connectionSendWait,
		"the sends of one bundle should not each wait for the connection",
	)
	assert.Equal(
		t,
		1,
		nc.getActiveConnectionCount(),
		"a connection that keeps draining is not stale",
	)

	pending := getPendingForNode(b, id)
	sent := len(bundle) - len(pending)
	assert.Positive(t, sent, "sends should go through until the wait is used up")
	assert.NotEmpty(t, pending, "the rest of the bundle should be deferred")
	assert.Equal(
		t,
		bundle[sent:],
		pending,
		"what was not sent should be pending, in order",
	)
}
