package state

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/rs/zerolog/log"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
	"tailscale.com/util/dnsname"
)

// fallbackGivenName is the DNS label used when a node is written with
// an empty [types.Node.GivenName]. Matches Tailscale SaaS behaviour
// for empty sanitised labels.
const fallbackGivenName = "node"

// Errors returned by [NodeStore.SetGivenName]. [ErrNodeNotFound] is defined
// in state.go and reused here.
var (
	ErrGivenNameTaken   = errors.New("given name already in use by another node")
	ErrGivenNameInvalid = errors.New("given name is not a valid DNS label")
	// ErrNodeRevisionChanged refuses a write whose revision is no longer
	// the node's: someone changed the node since it was read.
	ErrNodeRevisionChanged = errors.New("node changed since its revision was read")
	// ErrNodeStoreStopped is a guarded write that the stopped store did not
	// take.
	ErrNodeStoreStopped = errors.New("node store is stopped")
)

const (
	put             = 1
	del             = 2
	rebuildPeerMaps = 4
	setName         = 5
	updateMulti     = 6
	updateIf        = 7
	beginDelIf      = 8
	cancelDel       = 9
	delMulti        = 10
)

const prometheusNamespace = "headscale"

var (
	nodeStoreOperations = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: prometheusNamespace,
			Name:      "nodestore_operations_total",
			Help:      "Total number of NodeStore operations",
		},
		[]string{"operation"},
	)
	nodeStoreOperationDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: prometheusNamespace,
			Name:      "nodestore_operation_duration_seconds",
			Help:      "Duration of NodeStore operations",
			Buckets:   prometheus.DefBuckets,
		},
		[]string{"operation"},
	)
	nodeStoreBatchSize = promauto.NewHistogram(prometheus.HistogramOpts{
		Namespace: prometheusNamespace,
		Name:      "nodestore_batch_size",
		Help:      "Size of NodeStore write batches",
		Buckets:   []float64{1, 2, 5, 10, 20, 50, 100},
	})
	nodeStoreBatchDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Namespace: prometheusNamespace,
		Name:      "nodestore_batch_duration_seconds",
		Help:      "Duration of NodeStore batch processing",
		Buckets:   prometheus.DefBuckets,
	})
	nodeStoreSnapshotBuildDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Namespace: prometheusNamespace,
		Name:      "nodestore_snapshot_build_duration_seconds",
		Help:      "Duration of NodeStore snapshot building from nodes",
		Buckets:   prometheus.DefBuckets,
	})
	nodeStoreNodesCount = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: prometheusNamespace,
		Name:      "nodestore_nodes",
		Help:      "Number of nodes in the NodeStore",
	})
	nodeStorePeersCalculationDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Namespace: prometheusNamespace,
		Name:      "nodestore_peers_calculation_duration_seconds",
		Help:      "Duration of peers calculation in NodeStore",
		Buckets:   prometheus.DefBuckets,
	})
	nodeStoreQueueDepth = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: prometheusNamespace,
		Name:      "nodestore_queue_depth",
		Help:      "Current depth of NodeStore write queue",
	})

	// Bounded labels only: no node IDs or free-form reasons.
	nodeStoreSnapshotBuilds = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: prometheusNamespace,
			Name:      "nodestore_snapshot_builds_total",
			Help:      "Snapshot builds by how peer adjacency was obtained: recomputed through the policy or reused from the previous snapshot.",
		},
		[]string{"peers"},
	)
)

// NodeStore is a thread-safe store for nodes.
// It is a copy-on-write structure, replacing the "snapshot"
// when a change to the structure occurs. It is optimised for reads,
// and while batches are not fast, they are grouped together
// to do less of the expensive peer calculation if there are many
// changes rapidly.
//
// Writes will block until committed, while reads are never
// blocked. This means that the caller of a write operation
// is responsible for ensuring an update depending on a write
// is not issued before the write is complete.
type NodeStore struct {
	data atomic.Pointer[Snapshot]

	peersFunc  PeersFunc
	writeQueue chan work
	// reservedLabel reports labels held outside the NodeStore; nil reserves
	// none. Set before Start: the writer reads it without a lock.
	reservedLabel func(string) bool

	// stopped is closed once by Stop to signal the writer goroutine to exit
	// and to let in-flight writes return cleanly instead of panicking with
	// "send on closed channel" during shutdown.
	stopped  chan struct{}
	stopOnce sync.Once

	batchSize    int
	batchTimeout time.Duration
	// batches counts applied batches: the writes a caller waited a tick for.
	batches atomic.Uint64

	// deleting holds the nodes a guarded delete has claimed while their
	// rows are deleted; only the writer goroutine touches it.
	deleting map[types.NodeID]struct{}
}

func NewNodeStore(
	allNodes types.Nodes,
	peersFunc PeersFunc,
	batchSize int,
	batchTimeout time.Duration,
) *NodeStore {
	nodes := uniqueGivenNames(allNodes)

	snap := snapshotFromNodes(nodes, peersFunc, nil, false, false)

	for id, holder := range snap.shadowed {
		log.Warn().
			Uint64(zf.NodeID, id.Uint64()).
			Uint64(zf.ExistingNodeID, holder.Uint64()).
			Str(zf.NodeKey, snap.nodesByID[id].NodeKey.ShortString()).
			Msg("node shares its node key with another node, which is in use; delete this one")
	}

	store := &NodeStore{
		peersFunc:    peersFunc,
		batchSize:    batchSize,
		batchTimeout: batchTimeout,
		stopped:      make(chan struct{}),
		deleting:     map[types.NodeID]struct{}{},
	}
	store.data.Store(snap)

	// Initialize node count gauge
	nodeStoreNodesCount.Set(float64(len(nodes)))

	return store
}

// uniqueGivenNames bumps duplicate names as nodes load; the lowest ID keeps a
// shared name. Nothing is written back, and extra record names are not checked.
func uniqueGivenNames(allNodes types.Nodes) map[types.NodeID]types.Node {
	ordered := slices.SortedFunc(slices.Values(allNodes), func(a, b *types.Node) int {
		return cmp.Compare(a.ID, b.ID)
	})
	nodes := make(map[types.NodeID]types.Node, len(allNodes))
	taken := make(map[string]bool, len(allNodes))

	var duplicates types.Nodes

	// Keep distinct stored labels before bumping duplicates so a label with
	// a suffix already has its holder when the duplicate chooses a new name.
	for _, n := range ordered {
		name := strings.ToLower(n.GivenName)
		if name != "" && taken[name] {
			duplicates = append(duplicates, n)
			continue
		}

		nodes[n.ID] = *n

		if name != "" {
			taken[name] = true
		}
	}

	for _, duplicate := range duplicates {
		n := *duplicate
		n.GivenName = resolveGivenName(nodes, n.ID, n.GivenName, nil)
		nodes[n.ID] = n
		log.Warn().
			Uint64(zf.NodeID, n.ID.Uint64()).
			Str(zf.OldGivenName, duplicate.GivenName).
			Str(zf.NewGivenName, n.GivenName).
			Msg("renaming duplicate node name in memory")
	}

	return nodes
}

// Snapshot is the representation of the current state of the [NodeStore].
// It contains all nodes and their relationships.
// It is a copy-on-write structure, meaning that when a write occurs,
// a new [Snapshot] is created with the updated state,
// and replaces the old one atomically.
type Snapshot struct {
	// nodesByID is the main source of truth for nodes.
	nodesByID map[types.NodeID]types.Node
	// nodeViewsByID resolves peer adjacency IDs to immutable views from this
	// snapshot without rebuilding every peer slice on each write.
	nodeViewsByID map[types.NodeID]types.NodeView

	// calculated from nodesByID
	nodesByNodeKey map[key.NodePublic]types.NodeView
	// shadowed maps each node that shares its node key with another to the
	// node the key resolves to; see [nodeKeyHolders].
	shadowed          map[types.NodeID]types.NodeID
	nodesByMachineKey map[key.MachinePublic]map[types.UserID]types.NodeView
	// taggedByMachineKey holds every tagged node, by ID, of a machine that
	// carries several, which nodesByMachineKey's single tagged slot cannot
	// tell apart.
	taggedByMachineKey map[key.MachinePublic][]types.NodeView
	// peersByNode stores immutable adjacency as IDs; ListPeers resolves the
	// corresponding views through nodeViewsByID.
	peersByNode map[types.NodeID][]types.NodeID
	nodesByUser map[types.UserID][]types.NodeView
	allNodes    []types.NodeView

	// routes maps each prefix to its current primary advertiser. The
	// next election reads it to keep a prefix where it was while no
	// router is available.
	routes         map[netip.Prefix]types.NodeID
	isPrimaryRoute map[types.NodeID]bool

	// index is built by the first list of this snapshot; see
	// [NodeStore.Index]. It lives and dies with the snapshot.
	index atomic.Pointer[SnapshotIndex]
}

// PeersFunc is a function that takes a list of nodes and returns a map
// with the relationships between nodes and their peers.
// This will typically be used to calculate which nodes can see each other
// based on the current policy.
type PeersFunc func(nodes []types.NodeView) map[types.NodeID][]types.NodeID

// work represents a single operation to be performed on the [NodeStore].
type work struct {
	op     int
	nodeID types.NodeID
	node   types.Node
	result chan struct{}
	// For del: receives the node's peers in the snapshot the delete replaces.
	peers      *[]types.NodeID
	nodeResult chan types.NodeView
	// For rebuildPeerMaps operation
	rebuildResult chan struct{}
	// For setName operation (admin rename, reject-on-collision path).
	name      string
	errResult chan error
	// For updateMulti: per-node update functions applied as a single
	// batch entry so callers that need an atomic election (e.g. the HA
	// prober applying multiple probe results at once) cannot have a
	// partial snapshot published between the updates.
	multiUpdates map[types.NodeID]UpdateNodeFunc
	// pre, when non-nil, receives each updated node as it was before its
	// update function ran.
	pre map[types.NodeID]types.NodeView
	// For delMulti: the nodes removed, and receives each one's peers in the
	// snapshot the delete replaces. Its multiUpdates run on the nodes that
	// stay.
	nodeIDs  []types.NodeID
	delPeers map[types.NodeID][]types.NodeID
	// For updateIf and beginDelIf: the revision the node must still have;
	// "" guards nothing.
	revision string
	// For updateIf: refuses the write when it returns an error, else its
	// changes to the copy it is given are stored. For beginDelIf, when set,
	// refuses the claim.
	check func(*types.Node) error
	// For updateIf: a name the check sets is bumped when taken, as a
	// registration's is, rather than refused.
	bumpName bool
}

// updateChanges reports whether an in-place update moved a peer-visibility
// input (which also re-elects routes) or only a route-election input.
// Peer visibility depends on what the policy reads; election additionally
// depends on online, expiry and health state, treating unknown online as
// offline. Fields are compared, not [servesRoutes]: an expiry that passed
// before the write reads the same on both sides.
func updateChanges(pre, post *types.Node) (bool, bool) {
	preView, postView := pre.View(), post.View()
	if postView.HasPolicyChange(preView) {
		return true, true
	}

	return false, pre.Online() != post.Online() ||
		pre.KeyExpiryDisabled != post.KeyExpiryDisabled ||
		!preView.Expiry().
			GetOr(time.Time{}).
			Equal(postView.Expiry().GetOr(time.Time{})) ||
		pre.Unhealthy != post.Unhealthy ||
		!pre.SessionStart.Equal(post.SessionStart)
}

// PutNode adds or updates a node in the store.
// If the node already exists, it will be replaced.
// If the node does not exist, it will be added.
// This is a blocking operation that waits for the write to complete.
// Returns the resulting node after all modifications in the batch have been applied.
func (s *NodeStore) PutNode(n types.Node) types.NodeView {
	timer := prometheus.NewTimer(nodeStoreOperationDuration.WithLabelValues("put"))
	defer timer.ObserveDuration()

	work := work{
		op:         put,
		nodeID:     n.ID,
		node:       n,
		result:     make(chan struct{}),
		nodeResult: make(chan types.NodeView, 1),
	}

	nodeStoreQueueDepth.Inc()

	select {
	case s.writeQueue <- work:
	case <-s.stopped:
		nodeStoreQueueDepth.Dec()

		return types.NodeView{}
	}

	<-work.result
	nodeStoreQueueDepth.Dec()

	resultNode := <-work.nodeResult

	nodeStoreOperations.WithLabelValues("put").Inc()

	return resultNode
}

// UpdateNodeFunc is a function type that takes a pointer to a [types.Node] and modifies it.
// Referenced data, including Hostinfo and slices, is shared with published
// snapshots. Replace it instead of mutating it in place.
type UpdateNodeFunc func(n *types.Node)

// UpdateNode applies a function to modify a specific node in the
// store. Single-node convenience wrapper around [NodeStore.UpdateNodes]
// — the writer goroutine signals completion only after the post-batch
// snapshot has been stored, so the follow-up [NodeStore.GetNode] read
// sees the applied update. Returns the resulting node and whether it
// exists.
//
// Callers that need to change several nodes atomically should call
// [NodeStore.UpdateNodes] directly; collecting changes into one batch
// keeps the election from running on a half-applied snapshot.
func (s *NodeStore) UpdateNode(
	nodeID types.NodeID,
	updateFn UpdateNodeFunc,
) (types.NodeView, bool) {
	timer := prometheus.NewTimer(nodeStoreOperationDuration.WithLabelValues("update"))
	defer timer.ObserveDuration()

	s.UpdateNodes(map[types.NodeID]UpdateNodeFunc{nodeID: updateFn})

	nodeStoreOperations.WithLabelValues("update").Inc()

	return s.GetNode(nodeID)
}

// UpdateNodeDiff is [NodeStore.UpdateNode] that also returns, first, the node
// as it was before updateFn ran, so callers can tell what the update changed
// without cloning the node themselves. That view is invalid when the node does
// not exist.
func (s *NodeStore) UpdateNodeDiff(
	nodeID types.NodeID,
	updateFn UpdateNodeFunc,
) (types.NodeView, types.NodeView, bool) {
	timer := prometheus.NewTimer(nodeStoreOperationDuration.WithLabelValues("update"))
	defer timer.ObserveDuration()

	pre := make(map[types.NodeID]types.NodeView, 1)
	s.updateNodes(map[types.NodeID]UpdateNodeFunc{nodeID: updateFn}, pre)

	nodeStoreOperations.WithLabelValues("update").Inc()

	after, ok := s.GetNode(nodeID)

	return pre[nodeID], after, ok
}

// UpdateNodes applies per-node update functions in a single atomic
// batch. The election that recomputes primary routes runs once, after
// every update has landed, so callers cannot observe an intermediate
// snapshot where only some of the updates are visible. Use this when
// the order in which two writers' updates are individually published
// would change the election outcome — e.g. the HA prober applying
// concurrent probe-timeout results.
func (s *NodeStore) UpdateNodes(updates map[types.NodeID]UpdateNodeFunc) {
	s.updateNodes(updates, nil)
}

// updateNodes queues updates as one batch entry and waits for it, filling pre
// when it is non-nil.
func (s *NodeStore) updateNodes(
	updates map[types.NodeID]UpdateNodeFunc,
	pre map[types.NodeID]types.NodeView,
) {
	timer := prometheus.NewTimer(
		nodeStoreOperationDuration.WithLabelValues("update_multi"),
	)
	defer timer.ObserveDuration()

	if len(updates) == 0 {
		return
	}

	w := work{
		op:           updateMulti,
		multiUpdates: updates,
		pre:          pre,
		result:       make(chan struct{}),
	}

	nodeStoreQueueDepth.Inc()

	select {
	case s.writeQueue <- w:
	case <-s.stopped:
		nodeStoreQueueDepth.Dec()

		return
	}

	<-w.result
	nodeStoreQueueDepth.Dec()

	nodeStoreOperations.WithLabelValues("update_multi").Inc()
}

// DeleteNode removes a node from the store by its ID and returns its peers
// in the last snapshot that held it: every node that may have been sent it.
// This is a blocking operation that waits for the write to complete.
func (s *NodeStore) DeleteNode(id types.NodeID) []types.NodeID {
	timer := prometheus.NewTimer(nodeStoreOperationDuration.WithLabelValues("delete"))
	defer timer.ObserveDuration()

	var peers []types.NodeID

	work := work{
		op:     del,
		nodeID: id,
		result: make(chan struct{}),
		peers:  &peers,
	}

	nodeStoreQueueDepth.Inc()

	select {
	case s.writeQueue <- work:
	case <-s.stopped:
		nodeStoreQueueDepth.Dec()

		return nil
	}

	<-work.result
	nodeStoreQueueDepth.Dec()

	nodeStoreOperations.WithLabelValues("delete").Inc()

	return peers
}

// DeleteNodes removes the nodes ids and runs updates on nodes that stay, in
// one snapshot, and returns the peers each removed node had in the snapshot
// it replaces. One write however many nodes: each write waits for the
// writer's batch.
func (s *NodeStore) DeleteNodes(
	ids []types.NodeID,
	updates map[types.NodeID]UpdateNodeFunc,
) map[types.NodeID][]types.NodeID {
	timer := prometheus.NewTimer(
		nodeStoreOperationDuration.WithLabelValues("delete_multi"),
	)
	defer timer.ObserveDuration()

	w := work{
		op:           delMulti,
		nodeIDs:      ids,
		delPeers:     make(map[types.NodeID][]types.NodeID, len(ids)),
		multiUpdates: updates,
		result:       make(chan struct{}),
	}

	nodeStoreQueueDepth.Inc()

	select {
	case s.writeQueue <- w:
	case <-s.stopped:
		nodeStoreQueueDepth.Dec()

		return nil
	}

	<-w.result
	nodeStoreQueueDepth.Dec()

	nodeStoreOperations.WithLabelValues("delete_multi").Inc()

	return w.delPeers
}

// SetGivenName sets [types.Node.GivenName] on the node identified by id,
// rejecting the write if the name is already held by another node.
// Intended for the admin rename path, where auto-bumping a
// user-supplied name would be surprising.
//
// Returns:
//   - the stored [types.NodeView] and nil on success
//   - [ErrGivenNameInvalid]   if name is not a valid DNS label
//   - [ErrGivenNameTaken]     if another node already holds name
//   - [ErrNodeNotFound]       if no node with id exists
//
// Runs as a single writer-goroutine op, so the uniqueness check and the
// write are atomic with respect to concurrent
// [NodeStore.PutNode]/[NodeStore.UpdateNode].
func (s *NodeStore) SetGivenName(id types.NodeID, name string) (types.NodeView, error) {
	timer := prometheus.NewTimer(nodeStoreOperationDuration.WithLabelValues("set_name"))
	defer timer.ObserveDuration()

	w := work{
		op:         setName,
		nodeID:     id,
		name:       name,
		result:     make(chan struct{}),
		nodeResult: make(chan types.NodeView, 1),
		errResult:  make(chan error, 1),
	}

	nodeStoreQueueDepth.Inc()

	select {
	case s.writeQueue <- w:
	case <-s.stopped:
		nodeStoreQueueDepth.Dec()

		return types.NodeView{}, nil
	}

	<-w.result
	nodeStoreQueueDepth.Dec()

	nodeStoreOperations.WithLabelValues("set_name").Inc()

	err := <-w.errResult
	if err != nil {
		return types.NodeView{}, err
	}

	// The view is the node at the end of the batch: a delete later in the
	// batch, after this write or claim was applied, removed it.
	nv := <-w.nodeResult
	if !nv.Valid() && w.op != cancelDel {
		return types.NodeView{}, ErrNodeNotFound
	}

	return nv, nil
}

// UpdateNodeIf runs update on the node inside the writer and stores the
// result, or writes nothing when update returns an error, which it returns.
// No other write can come between what update reads and what it stores.
// When revision is not "", the node must still have it, or the write is
// [ErrNodeRevisionChanged] and update does not run. A name that update
// changes is refused with [ErrGivenNameTaken] when another node holds it,
// unless bumpName, which bumps it as a registration does.
//
// Returns [ErrNodeNotFound] when no node has id, a delete has claimed it, or
// a delete later in the same batch removed it.
func (s *NodeStore) UpdateNodeIf(
	id types.NodeID,
	revision string,
	bumpName bool,
	update func(*types.Node) error,
) (types.NodeView, error) {
	return s.writeIf(
		work{
			op:       updateIf,
			nodeID:   id,
			revision: revision,
			check:    update,
			bumpName: bumpName,
		},
	)
}

// BeginDeleteIf claims the node for a delete when it still has revision
// ("" guards nothing), and returns it. While claimed, every guarded or admin
// write to it is [ErrNodeNotFound], so the check stays true while the row is
// deleted; what the node reports about itself still lands. Finish with
// [NodeStore.DeleteNode], or give it back with [NodeStore.CancelDelete].
//
// Returns [ErrNodeNotFound] when no node has id, it is claimed already, or a
// delete later in the same batch removed it.
func (s *NodeStore) BeginDeleteIf(
	id types.NodeID,
	revision string,
) (types.NodeView, error) {
	return s.writeIf(work{op: beginDelIf, nodeID: id, revision: revision})
}

// BeginDeleteWhen is [NodeStore.BeginDeleteIf] guarded by check, which reads
// the node as the writer holds it: an error it returns claims nothing and is
// returned.
func (s *NodeStore) BeginDeleteWhen(
	id types.NodeID,
	check func(*types.Node) error,
) (types.NodeView, error) {
	return s.writeIf(work{op: beginDelIf, nodeID: id, check: check})
}

// CancelDelete gives back a node that [NodeStore.BeginDeleteIf] claimed,
// unchanged.
func (s *NodeStore) CancelDelete(id types.NodeID) {
	_, _ = s.writeIf(work{op: cancelDel, nodeID: id})
}

// writeIfLabel is the operation label of w in the metrics. An unguarded
// write keeps the label it had before guards existed, so dashboards keep
// their series.
func writeIfLabel(w work) string {
	switch {
	case w.op == cancelDel:
		return "delete_cancel"
	case w.op == beginDelIf:
		return "delete_if"
	case w.revision != "":
		return "update_if"
	default:
		return "update"
	}
}

// writeIf queues w, an updateIf, beginDelIf or cancelDel, and waits for its
// result.
func (s *NodeStore) writeIf(w work) (types.NodeView, error) {
	label := writeIfLabel(w)

	timer := prometheus.NewTimer(nodeStoreOperationDuration.WithLabelValues(label))
	defer timer.ObserveDuration()

	w.result = make(chan struct{})
	w.nodeResult = make(chan types.NodeView, 1)
	w.errResult = make(chan error, 1)

	nodeStoreQueueDepth.Inc()

	select {
	case s.writeQueue <- w:
	case <-s.stopped:
		nodeStoreQueueDepth.Dec()

		return types.NodeView{}, ErrNodeStoreStopped
	}

	<-w.result
	nodeStoreQueueDepth.Dec()

	nodeStoreOperations.WithLabelValues(label).Inc()

	err := <-w.errResult
	if err != nil {
		return types.NodeView{}, err
	}

	// The view is the node at the end of the batch: a delete later in the
	// batch, after this write or claim was applied, removed it.
	nv := <-w.nodeResult
	if !nv.Valid() && w.op != cancelDel {
		return types.NodeView{}, ErrNodeNotFound
	}

	return nv, nil
}

// Start initializes the [NodeStore] and starts processing the write queue.
func (s *NodeStore) Start() {
	s.writeQueue = make(chan work)
	go s.processWrite()
}

// Stop stops the [NodeStore]. It signals the writer goroutine via stopped
// rather than closing writeQueue, so writes racing shutdown drop cleanly
// instead of panicking on a closed channel.
func (s *NodeStore) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopped)
	})
}

func (s *NodeStore) isStopped() bool {
	select {
	case <-s.stopped:
		return true
	default:
		return false
	}
}

// processWrite processes the write queue in batches.
func (s *NodeStore) processWrite() {
	c := time.NewTicker(s.batchTimeout)
	defer c.Stop()

	batch := make([]work, 0, s.batchSize)

	for {
		select {
		case w := <-s.writeQueue:
			batch = append(batch, w)
			if len(batch) >= s.batchSize {
				s.applyBatch(batch)
				batch = batch[:0]

				c.Reset(s.batchTimeout)
			}
		case <-c.C:
			if len(batch) != 0 {
				s.applyBatch(batch)
				batch = batch[:0]
			}

			c.Reset(s.batchTimeout)
		case <-s.stopped:
			// Apply any remaining batch so in-flight writers receive their
			// results, then exit.
			if len(batch) != 0 {
				s.applyBatch(batch)
			}

			return
		}
	}
}

// applyBatch applies a batch of work to the node store.
// This means that it takes a copy of the current nodes,
// then applies the batch of operations to that copy,
// runs any precomputation needed (like calculating peers),
// and finally replaces the snapshot in the store with the new one.
// The replacement of the snapshot is atomic, ensuring that reads
// are never blocked by writes.
// Each write item is blocked until the batch is applied to ensure
// the caller knows the operation is complete and do not send any
// updates that are dependent on a read that is yet to be written.
func (s *NodeStore) applyBatch(batch []work) {
	timer := prometheus.NewTimer(nodeStoreBatchDuration)
	defer timer.ObserveDuration()

	nodeStoreBatchSize.Observe(float64(len(batch)))
	s.batches.Add(1)

	prev := s.data.Load()
	nodes := make(map[types.NodeID]types.Node)
	maps.Copy(nodes, prev.nodesByID)

	// Track which work items need node results
	nodeResultRequests := make(map[types.NodeID][]*work)

	// Track rebuildPeerMaps operations
	var rebuildOps []*work

	// setErrResults collects per-work errors from the setName path so
	// they can be delivered after the snapshot swap, together with the
	// NodeView for that work.
	setErrResults := make(map[*work]error)

	// relationChanged forces a peersFunc run; electionChanged forces a
	// route re-election. put/del/setName/rebuildPeerMaps are treated as
	// relation-changing; updateMulti compares the node before and after.
	relationChanged := false
	electionChanged := false

	for i := range batch {
		w := &batch[i]
		switch w.op {
		case put:
			n := w.node
			n.GivenName = resolveGivenName(nodes, n.ID, n.GivenName, s.reservedLabel)

			nodes[w.nodeID] = n
			if w.nodeResult != nil {
				nodeResultRequests[w.nodeID] = append(nodeResultRequests[w.nodeID], w)
			}

			relationChanged = true
			electionChanged = true
		case updateMulti:
			s.applyUpdates(w, nodes, &relationChanged, &electionChanged)
		case delMulti:
			for _, id := range w.nodeIDs {
				delete(nodes, id)
				delete(s.deleting, id)

				w.delPeers[id] = slices.Clone(prev.peersByNode[id])
			}

			relationChanged = true
			electionChanged = true

			s.applyUpdates(w, nodes, &relationChanged, &electionChanged)
		case del:
			delete(nodes, w.nodeID)
			delete(s.deleting, w.nodeID)

			if w.peers != nil {
				*w.peers = slices.Clone(prev.peersByNode[w.nodeID])
			}
			// For delete operations, send an invalid NodeView if requested
			if w.nodeResult != nil {
				nodeResultRequests[w.nodeID] = append(nodeResultRequests[w.nodeID], w)
			}

			relationChanged = true
			electionChanged = true
		case setName:
			n, exists := nodes[w.nodeID]
			if _, claimed := s.deleting[w.nodeID]; !exists || claimed {
				setErrResults[w] = ErrNodeNotFound
				nodeResultRequests[w.nodeID] = append(nodeResultRequests[w.nodeID], w)

				continue
			}

			if dnsname.ValidLabel(w.name) != nil {
				setErrResults[w] = ErrGivenNameInvalid
				nodeResultRequests[w.nodeID] = append(nodeResultRequests[w.nodeID], w)

				continue
			}

			if resolveGivenName(nodes, w.nodeID, w.name, s.reservedLabel) != w.name {
				setErrResults[w] = ErrGivenNameTaken
				nodeResultRequests[w.nodeID] = append(nodeResultRequests[w.nodeID], w)

				continue
			}

			n.GivenName = w.name
			nodes[w.nodeID] = n
			nodeResultRequests[w.nodeID] = append(nodeResultRequests[w.nodeID], w)
			relationChanged = true
			electionChanged = true
		case updateIf, beginDelIf, cancelDel:
			nodeResultRequests[w.nodeID] = append(nodeResultRequests[w.nodeID], w)

			setErrResults[w] = s.applyGuarded(
				w,
				nodes,
				&relationChanged,
				&electionChanged,
			)
		case rebuildPeerMaps:
			// rebuildPeerMaps doesn't modify nodes, it just forces the snapshot rebuild
			// below to recalculate peer relationships using the current peersFunc
			rebuildOps = append(rebuildOps, w)
			relationChanged = true
			electionChanged = true
		}
	}

	// A relation change recomputes adjacency; anything else reuses the
	// previous peer IDs and re-elects routes only if an election input moved.
	if relationChanged {
		nodeStoreSnapshotBuilds.WithLabelValues("recomputed").Inc()
	} else {
		nodeStoreSnapshotBuilds.WithLabelValues("reused").Inc()
	}

	newSnap := snapshotFromNodes(
		nodes,
		s.peersFunc,
		prev,
		!relationChanged,
		!electionChanged,
	)
	s.data.Store(newSnap)

	// Update node count gauge
	nodeStoreNodesCount.Set(float64(len(nodes)))

	// Send the resulting nodes to all work items that requested them.
	// A zero-value NodeView{} reports Valid()==false, matching node.View()
	// for a node that was deleted or never existed.
	for nodeID, workItems := range nodeResultRequests {
		var nodeView types.NodeView
		if node, exists := nodes[nodeID]; exists {
			nodeView = node.View()
		}

		for _, w := range workItems {
			w.nodeResult <- nodeView

			close(w.nodeResult)

			if w.errResult != nil {
				w.errResult <- setErrResults[w]

				close(w.errResult)
			}
		}
	}

	// Signal completion for rebuildPeerMaps operations
	for _, w := range rebuildOps {
		close(w.rebuildResult)
	}

	// Signal completion for all other work items
	for _, w := range batch {
		if w.op != rebuildPeerMaps {
			close(w.result)
		}
	}
}

// applyUpdates runs the multiUpdates of w on the nodes that exist, and
// marks what they moved in relationChanged and electionChanged.
func (s *NodeStore) applyUpdates(
	w *work,
	nodes map[types.NodeID]types.Node,
	relationChanged, electionChanged *bool,
) {
	for id, fn := range w.multiUpdates {
		n, exists := nodes[id]
		if !exists {
			continue
		}

		oldGivenName := n.GivenName
		pre := n
		fn(&n)

		if n.GivenName != oldGivenName {
			n.GivenName = resolveGivenName(nodes, n.ID, n.GivenName, s.reservedLabel)
		}

		nodes[id] = n

		if w.pre != nil {
			w.pre[id] = pre.View()
		}

		relation, election := updateChanges(&pre, &n)
		*relationChanged = *relationChanged || relation
		*electionChanged = *electionChanged || election
	}
}

// applyGuarded applies w, an updateIf, beginDelIf or cancelDel, to nodes in
// the writer, and marks what it moved in relation and election; an error
// writes nothing.
func (s *NodeStore) applyGuarded(
	w *work,
	nodes map[types.NodeID]types.Node,
	relation, election *bool,
) error {
	if w.op == cancelDel {
		delete(s.deleting, w.nodeID)

		return nil
	}

	n, exists := nodes[w.nodeID]
	if _, claimed := s.deleting[w.nodeID]; !exists || claimed {
		return ErrNodeNotFound
	}

	err := revisionIs(&n, w.revision)
	if err != nil {
		return err
	}

	if w.op == beginDelIf {
		if w.check != nil {
			err = w.check(&n)
			if err != nil {
				return err
			}
		}

		s.deleting[w.nodeID] = struct{}{}

		return nil
	}

	pre := n

	err = w.check(&n)
	if err != nil {
		return err
	}

	if n.GivenName != pre.GivenName {
		resolved := resolveGivenName(nodes, n.ID, n.GivenName, s.reservedLabel)
		if resolved != n.GivenName && !w.bumpName {
			return ErrGivenNameTaken
		}

		n.GivenName = resolved
	}

	nodes[w.nodeID] = n

	moved, elect := updateChanges(&pre, &n)
	*relation = *relation || moved
	*election = *election || elect

	return nil
}

// revisionIs refuses with [ErrNodeRevisionChanged] when n no longer has
// revision; "" guards nothing.
func revisionIs(n *types.Node, revision string) error {
	if revision != "" && n.View().Revision() != revision {
		return ErrNodeRevisionChanged
	}

	return nil
}

// resolveGivenName returns a unique DNS label for the node identified
// by self, based on the caller-supplied base label. If base is empty
// it falls back to [fallbackGivenName] ("node"). The label's own holder
// (self) is excluded from the collision scan so an idempotent write
// keeps the current label.
//
// On collision the label is bumped as base, base-1, base-2, …, first
// unused wins; the base is cut so base-N stays a valid label, as Tailscale
// does. Called before the [NodeStore] writer starts when loading nodes,
// or from its writer goroutine (inside [NodeStore.applyBatch]) so the nodes map
// reflects all earlier ops in the batch and no other writer can interleave.
func resolveGivenName(
	nodes map[types.NodeID]types.Node,
	self types.NodeID,
	base string,
	reservedLabel func(string) bool,
) string {
	if base == "" {
		base = fallbackGivenName
	}

	taken := make(map[string]struct{}, len(nodes))
	for id, n := range nodes {
		if id == self {
			continue
		}

		// DNS is case-insensitive: a legacy "Laptop" already holds "laptop".
		taken[strings.ToLower(n.GivenName)] = struct{}{}
	}

	labelAvailable := func(candidate string) bool {
		_, busy := taken[strings.ToLower(candidate)]

		return !busy && (reservedLabel == nil || !reservedLabel(candidate))
	}

	candidate := base
	for i := 1; ; i++ {
		if labelAvailable(candidate) {
			return candidate
		}

		candidate = bumpedLabel(base, i)
	}
}

// bumpedLabel is base with a -n suffix, base cut so the result stays a valid
// label, as Tailscale does.
func bumpedLabel(base string, n int) string {
	suffix := "-" + strconv.Itoa(n)

	return strings.TrimRight(
		base[:min(len(base), util.LabelHostnameLength-len(suffix))],
		"-",
	) + suffix
}

// nodeKeyHolders is the node each node key resolves to. Two nodes never take
// one node key now, but a database may hold such doubles from older versions,
// which resolved them at random. The holder a running server resolves to keeps
// the key, so the choice does not flip under it, unless a login takes the
// key for another node, which then holds it. At a start the key goes to
// the machine that held it first: no registration takes a node key another
// machine holds, so a later machine on it can only have copied it. Of that
// machine's nodes the one seen last holds it, then the newest, and shadows the
// others; nodes of other machines are left as they are. A zero node key is no
// device's and shadows nothing.
func nodeKeyHolders(
	views map[types.NodeID]types.NodeView,
	prev *Snapshot,
) (map[key.NodePublic]types.NodeView, map[types.NodeID]types.NodeID) {
	byKey := make(map[key.NodePublic]types.NodeView, len(views))

	var doubled map[key.NodePublic][]types.NodeView

	for _, nv := range views {
		k := nv.NodeKey()

		cur, ok := byKey[k]
		if !ok || (k.IsZero() && cur.ID() < nv.ID()) {
			byKey[k] = nv

			continue
		}

		if k.IsZero() {
			continue
		}

		if doubled == nil {
			doubled = make(map[key.NodePublic][]types.NodeView)
		}

		if len(doubled[k]) == 0 {
			doubled[k] = []types.NodeView{cur}
		}

		doubled[k] = append(doubled[k], nv)
	}

	if doubled == nil {
		return byKey, nil
	}

	shadowed := make(map[types.NodeID]types.NodeID)

	for k, nodes := range doubled {
		holder := keyHolder(nodes, prev)
		byKey[k] = holder

		for _, nv := range nodes {
			if nv.ID() != holder.ID() && nv.MachineKey() == holder.MachineKey() {
				shadowed[nv.ID()] = holder.ID()
			}
		}
	}

	return byKey, shadowed
}

// keyHolder is the node of nodes, which share one node key, that holds it;
// see [nodeKeyHolders].
func keyHolder(nodes []types.NodeView, prev *Snapshot) types.NodeView {
	if prev != nil {
		// A login that took the key since takes it from the holder.
		var taken types.NodeView

		for _, nv := range nodes {
			was, ok := prev.nodesByID[nv.ID()]
			if (!ok || was.NodeKey != nv.NodeKey()) &&
				(!taken.Valid() || nv.ID() > taken.ID()) {
				taken = nv
			}
		}

		if taken.Valid() {
			return taken
		}

		if h, ok := prev.nodesByNodeKey[nodes[0].NodeKey()]; ok {
			for _, nv := range nodes {
				if nv.ID() == h.ID() {
					return nv
				}
			}
		}
	}

	first := make(map[key.MachinePublic]types.NodeID)
	for _, nv := range nodes {
		if id, ok := first[nv.MachineKey()]; !ok || nv.ID() < id {
			first[nv.MachineKey()] = nv.ID()
		}
	}

	return slices.MaxFunc(nodes, func(a, b types.NodeView) int {
		if fa, fb := first[a.MachineKey()], first[b.MachineKey()]; fa != fb {
			return cmp.Compare(fb, fa)
		}

		la, lb := a.LastSeen(), b.LastSeen()

		switch {
		case la.Valid() && !lb.Valid():
			return 1
		case !la.Valid() && lb.Valid():
			return -1
		case la.Valid():
			if c := la.Get().Compare(lb.Get()); c != 0 {
				return c
			}
		}

		return cmp.Compare(a.ID(), b.ID())
	})
}

// withoutShadowed takes shadowed nodes out of peers: a client given two
// peers with one node key may use either one's addresses.
func withoutShadowed(
	peers map[types.NodeID][]types.NodeID,
	shadowed map[types.NodeID]types.NodeID,
) map[types.NodeID][]types.NodeID {
	if len(shadowed) == 0 {
		return peers
	}

	out := make(map[types.NodeID][]types.NodeID, len(peers))

	for id, ps := range peers {
		if _, ok := shadowed[id]; ok {
			continue
		}

		out[id] = slices.DeleteFunc(slices.Clone(ps), func(p types.NodeID) bool {
			_, ok := shadowed[p]

			return ok
		})
	}

	return out
}

// snapshotFromNodes builds a Snapshot from nodes. With reusePeers the
// previous peer-ID adjacency is carried over unchanged; with reuseRoutes
// the previous route election is. ListPeers resolves adjacency IDs
// through this snapshot's fresh views, so a reused adjacency never
// serves stale node payloads. prev may be nil only when both reuse
// flags are false.
func snapshotFromNodes(
	nodes map[types.NodeID]types.Node,
	peersFunc PeersFunc,
	prev *Snapshot,
	reusePeers, reuseRoutes bool,
) *Snapshot {
	timer := prometheus.NewTimer(nodeStoreSnapshotBuildDuration)
	defer timer.ObserveDuration()

	allNodes := make([]types.NodeView, 0, len(nodes))
	nodeViewsByID := make(map[types.NodeID]types.NodeView, len(nodes))

	for _, n := range nodes {
		nv := n.View()
		allNodes = append(allNodes, nv)
		nodeViewsByID[n.ID] = nv
	}

	var (
		routes         map[netip.Prefix]types.NodeID
		isPrimaryRoute map[types.NodeID]bool
	)

	if reuseRoutes {
		routes, isPrimaryRoute = prev.routes, prev.isPrimaryRoute
	} else {
		// The previous assignment keeps a prefix mapped while no router
		// is available.
		var prevRoutes map[netip.Prefix]types.NodeID
		if prev != nil {
			prevRoutes = prev.routes
		}

		routes, isPrimaryRoute = electPrimaryRoutes(nodes, prevRoutes)
	}

	byNodeKey, shadowed := nodeKeyHolders(nodeViewsByID, prev)

	var peerIDsByNode map[types.NodeID][]types.NodeID

	// A node that changes holder changes peers too.
	if reusePeers && maps.Equal(shadowed, prev.shadowed) {
		peerIDsByNode = prev.peersByNode
	} else {
		peersTimer := prometheus.NewTimer(nodeStorePeersCalculationDuration)
		peerIDsByNode = withoutShadowed(peersFunc(allNodes), shadowed)

		peersTimer.ObserveDuration()
	}

	newSnap := &Snapshot{
		nodesByID:         nodes,
		nodeViewsByID:     nodeViewsByID,
		allNodes:          allNodes,
		nodesByNodeKey:    byNodeKey,
		shadowed:          shadowed,
		nodesByMachineKey: make(map[key.MachinePublic]map[types.UserID]types.NodeView),
		peersByNode:       peerIDsByNode,
		nodesByUser:       make(map[types.UserID][]types.NodeView),
		routes:            routes,
		isPrimaryRoute:    isPrimaryRoute,
	}

	for _, n := range nodes {
		nodeView := nodeViewsByID[n.ID]
		userID := n.TypedUserID()

		// Tagged nodes are owned by their tags, not a user,
		// so they are not indexed by user.
		if !n.IsTagged() {
			newSnap.nodesByUser[userID] = append(newSnap.nodesByUser[userID], nodeView)
		}

		if newSnap.nodesByMachineKey[n.MachineKey] == nil {
			newSnap.nodesByMachineKey[n.MachineKey] = make(
				map[types.UserID]types.NodeView,
			)
		}

		// A second tagged node on a machine starts its list; most machines
		// hold one at most and allocate nothing here.
		if prev, ok := newSnap.nodesByMachineKey[n.MachineKey][userID]; ok &&
			n.IsTagged() &&
			prev.IsTagged() {
			if newSnap.taggedByMachineKey == nil {
				newSnap.taggedByMachineKey = make(map[key.MachinePublic][]types.NodeView)
			}

			if newSnap.taggedByMachineKey[n.MachineKey] == nil {
				newSnap.taggedByMachineKey[n.MachineKey] = []types.NodeView{prev}
			}

			newSnap.taggedByMachineKey[n.MachineKey] = append(
				newSnap.taggedByMachineKey[n.MachineKey],
				nodeView,
			)
		}

		newSnap.nodesByMachineKey[n.MachineKey][userID] = nodeView
	}

	// The tagged slot holds the lowest ID, not whichever node the map
	// iteration met last.
	for mk, tagged := range newSnap.taggedByMachineKey {
		slices.SortFunc(
			tagged,
			func(a, b types.NodeView) int { return cmp.Compare(a.ID(), b.ID()) },
		)
		newSnap.nodesByMachineKey[mk][0] = tagged[0]
	}

	return newSnap
}

// servesRoutes reports whether n can carry its routes. Expiry is tested
// apart from Online because an expired node keeps its control session.
func servesRoutes(n *types.Node) bool {
	return n.Approved && n.Online() && !n.IsExpired()
}

// advertisers maps each non-exit prefix to the IDs of nodes that approve it
// and pass keep. Nodes are visited in the order of ids, so the per-prefix
// slices preserve that order.
func advertisers(
	nodes map[types.NodeID]types.Node,
	ids []types.NodeID,
	keep func(*types.Node) bool,
) map[netip.Prefix][]types.NodeID {
	out := make(map[netip.Prefix][]types.NodeID)

	for _, id := range ids {
		n := nodes[id]
		if !keep(&n) {
			continue
		}

		for _, p := range n.AllApprovedRoutes() {
			if tsaddr.IsExitRoute(p) {
				continue
			}

			out[p] = append(out[p], id)
		}
	}

	return out
}

// electPrimaryRoutes picks the primary router for each non-exit prefix any
// node approves. A router is available when it is online, unexpired and
// healthy. The available router with the oldest control session wins, the
// lower NodeID on a tie: a router that reconnects joins as a standby, and
// one that keeps its session takes its routes back once available again.
//
// With no router available the prefix stays mapped, so peers keep the route
// and use it once its router returns: the previous primary keeps it while it
// still approves the prefix, else the lowest-NodeID approving router does.
// That fallback never picks a router the prober declared unreachable; with
// only such routers left the prefix is unmapped until a probe cycle finds one
// that responds.
func electPrimaryRoutes(
	nodes map[types.NodeID]types.Node,
	prev map[netip.Prefix]types.NodeID,
) (map[netip.Prefix]types.NodeID, map[types.NodeID]bool) {
	approvers := advertisers(nodes, slices.Sorted(maps.Keys(nodes)),
		func(n *types.Node) bool { return n.Approved })

	available := func(id types.NodeID) bool {
		n := nodes[id]

		return servesRoutes(&n) && !n.Unhealthy
	}
	healthy := func(id types.NodeID) bool { return !nodes[id].Unhealthy }
	hasOlderAvailableSession := func(id, oldest types.NodeID) bool {
		return available(id) && (oldest == 0 ||
			nodes[id].SessionStart.Before(nodes[oldest].SessionStart))
	}

	routes := make(map[netip.Prefix]types.NodeID, len(approvers))
	for prefix, ids := range approvers {
		var oldest types.NodeID

		// ids ascend, so a tie keeps the lower ID.
		for _, id := range ids {
			if hasOlderAvailableSession(id, oldest) {
				oldest = id
			}
		}

		if oldest != 0 {
			routes[prefix] = oldest

			continue
		}

		cur, hasPrev := prev[prefix]
		if hasPrev && slices.Contains(ids, cur) {
			routes[prefix] = cur

			continue
		}

		if i := slices.IndexFunc(ids, healthy); i >= 0 {
			routes[prefix] = ids[i]
		}
	}

	isPrimaryRoute := make(map[types.NodeID]bool, len(routes))
	for _, id := range routes {
		isPrimaryRoute[id] = true
	}

	return routes, isPrimaryRoute
}

// GetNode retrieves a node by its ID.
// The bool indicates if the node exists or is available (like "err not found").
// The [types.NodeView] might be invalid, so it must be checked with .Valid(), which must
// be used to ensure it isn't an invalid node (this is more of a node error or node is broken).
func (s *NodeStore) GetNode(id types.NodeID) (types.NodeView, bool) {
	timer := prometheus.NewTimer(nodeStoreOperationDuration.WithLabelValues("get"))
	defer timer.ObserveDuration()

	nodeStoreOperations.WithLabelValues("get").Inc()

	n, exists := s.data.Load().nodesByID[id]
	if !exists {
		return types.NodeView{}, false
	}

	return n.View(), true
}

// GetNodeByNodeKey retrieves a node by its [key.NodePublic].
// The bool indicates if the node exists or is available (like "err not found").
// The [types.NodeView] might be invalid, so it must be checked with .Valid(), which must
// be used to ensure it isn't an invalid node (this is more of a node error or node is broken).
func (s *NodeStore) GetNodeByNodeKey(nodeKey key.NodePublic) (types.NodeView, bool) {
	timer := prometheus.NewTimer(nodeStoreOperationDuration.WithLabelValues("get_by_key"))
	defer timer.ObserveDuration()

	nodeStoreOperations.WithLabelValues("get_by_key").Inc()

	nodeView, exists := s.data.Load().nodesByNodeKey[nodeKey]

	return nodeView, exists
}

// GetTaggedNodesByMachineKey returns every tagged node of machineKey, by ID.
func (s *NodeStore) GetTaggedNodesByMachineKey(
	machineKey key.MachinePublic,
) []types.NodeView {
	snap := s.data.Load()
	if tagged, ok := snap.taggedByMachineKey[machineKey]; ok {
		return slices.Clone(tagged)
	}

	if n, ok := snap.nodesByMachineKey[machineKey][0]; ok && n.IsTagged() {
		return []types.NodeView{n}
	}

	return nil
}

// GetNodesByMachineKeyAllUsers returns every node sharing machineKey, keyed by
// owning UserID. Tagged nodes are indexed under UserID(0) (the tagged sentinel);
// user-owned nodes under their owning UserID. Returns an empty map if none.
//
// One machine key can map to several nodes (the same device registered by
// different users via the "create new, do not transfer" path). Exposing the
// whole set lets callers decide with full context — index [userID] for an exact
// match, [0] for a tagged node, or reject when the set is ambiguous — rather
// than guessing from a single arbitrary pick.
func (s *NodeStore) GetNodesByMachineKeyAllUsers(
	machineKey key.MachinePublic,
) map[types.UserID]types.NodeView {
	timer := prometheus.NewTimer(
		nodeStoreOperationDuration.WithLabelValues("get_nodes_by_machine_key_all_users"),
	)
	defer timer.ObserveDuration()

	nodeStoreOperations.WithLabelValues("get_nodes_by_machine_key_all_users").Inc()

	userMap := s.data.Load().nodesByMachineKey[machineKey]

	out := make(map[types.UserID]types.NodeView, len(userMap))
	maps.Copy(out, userMap)

	return out
}

// DebugString returns debug information about the [NodeStore].
func (s *NodeStore) DebugString() string {
	snapshot := s.data.Load()

	var sb strings.Builder

	sb.WriteString("=== NodeStore Debug Information ===\n\n")

	// Basic counts
	fmt.Fprintf(&sb, "Total Nodes: %d\n", len(snapshot.nodesByID))
	fmt.Fprintf(&sb, "Users with Nodes: %d\n", len(snapshot.nodesByUser))
	sb.WriteString("\n")

	// User distribution (shows internal UserID tracking, not display owner)
	sb.WriteString("Nodes by Internal User ID:\n")

	for userID, nodes := range snapshot.nodesByUser {
		if len(nodes) > 0 {
			userName := "unknown"

			if nodes[0].Valid() && nodes[0].User().Valid() {
				userName = nodes[0].User().Name()
			}

			fmt.Fprintf(&sb, "  - User %d (%s): %d nodes\n", userID, userName, len(nodes))
		}
	}

	sb.WriteString("\n")

	// Peer relationships summary
	sb.WriteString("Peer Relationships:\n")

	totalPeers := 0

	for nodeID, peers := range snapshot.peersByNode {
		peerCount := len(peers)

		totalPeers += peerCount
		if node, exists := snapshot.nodesByID[nodeID]; exists {
			fmt.Fprintf(
				&sb,
				"  - Node %d (%s): %d peers\n",
				nodeID,
				node.Hostname,
				peerCount,
			)
		}
	}

	if len(snapshot.peersByNode) > 0 {
		avgPeers := float64(totalPeers) / float64(len(snapshot.peersByNode))
		fmt.Fprintf(&sb, "  - Average peers per node: %.1f\n", avgPeers)
	}

	sb.WriteString("\n")

	// Node key index
	fmt.Fprintf(&sb, "NodeKey Index: %d entries\n", len(snapshot.nodesByNodeKey))
	sb.WriteString("\n")

	return sb.String()
}

// ListNodes returns a slice of all nodes in the store.
func (s *NodeStore) ListNodes() views.Slice[types.NodeView] {
	timer := prometheus.NewTimer(nodeStoreOperationDuration.WithLabelValues("list"))
	defer timer.ObserveDuration()

	nodeStoreOperations.WithLabelValues("list").Inc()

	return s.data.Load().ListNodes()
}

// ListPeers returns a slice of all peers for a given node ID.
func (s *NodeStore) ListPeers(id types.NodeID) views.Slice[types.NodeView] {
	timer := prometheus.NewTimer(nodeStoreOperationDuration.WithLabelValues("list_peers"))
	defer timer.ObserveDuration()

	nodeStoreOperations.WithLabelValues("list_peers").Inc()

	snapshot := s.data.Load()
	peerIDs := snapshot.peersByNode[id]
	peers := make([]types.NodeView, 0, len(peerIDs))

	for _, peerID := range peerIDs {
		if peer, ok := snapshot.nodeViewsByID[peerID]; ok {
			peers = append(peers, peer)
		}
	}

	return views.SliceOf(peers)
}

// ListPeerIDs returns the sorted IDs of id's peers as a copy the caller
// may keep across later writes.
func (s *NodeStore) ListPeerIDs(id types.NodeID) []types.NodeID {
	return slices.Sorted(slices.Values(s.data.Load().peersByNode[id]))
}

// PrimaryRouteFor returns the current primary advertiser for prefix.
func (s *NodeStore) PrimaryRouteFor(prefix netip.Prefix) (types.NodeID, bool) {
	id, ok := s.data.Load().routes[prefix]
	return id, ok
}

// PrimaryRoutesForNode returns the prefixes for which id is the current
// primary advertiser, sorted so an unchanged node renders identically.
func (s *NodeStore) PrimaryRoutesForNode(id types.NodeID) []netip.Prefix {
	return s.data.Load().PrimaryRoutesForNode(id)
}

// Snapshot is the newest snapshot, for a read that must show one moment.
// It is immutable; later writes publish a new one.
func (s *NodeStore) Snapshot() *Snapshot {
	return s.data.Load()
}

// SnapshotIndex is a snapshot with its nodes in ID order and by tag. The
// first list of a snapshot builds it and later lists of that snapshot share
// it, so neither the snapshot build nor each page of a walk pays for it. It
// is read-only, its slices too.
type SnapshotIndex struct {
	*Snapshot

	byID  []types.NodeView
	byTag map[string][]types.NodeView
	tags  []string
}

// Index is the newest snapshot with its index.
func (s *NodeStore) Index() *SnapshotIndex {
	snap := s.data.Load()
	if idx := snap.index.Load(); idx != nil {
		return idx
	}

	idx := &SnapshotIndex{
		Snapshot: snap,
		byID:     slices.Clone(snap.allNodes),
		byTag:    map[string][]types.NodeView{},
	}
	slices.SortFunc(
		idx.byID,
		func(a, b types.NodeView) int { return cmp.Compare(a.ID(), b.ID()) },
	)

	for _, nv := range idx.byID {
		for _, t := range nv.Tags().All() {
			idx.byTag[t] = append(idx.byTag[t], nv)
		}
	}

	idx.tags = slices.Sorted(maps.Keys(idx.byTag))

	// Two lists that race build it twice; either result is right.
	snap.index.Store(idx)

	return idx
}

// NodesAfter is the nodes with an ID above after, in ID order.
func (idx *SnapshotIndex) NodesAfter(after types.NodeID) []types.NodeView {
	i, _ := slices.BinarySearchFunc(
		idx.byID,
		after+1,
		func(nv types.NodeView, id types.NodeID) int {
			return cmp.Compare(nv.ID(), id)
		},
	)

	return idx.byID[i:]
}

// NodesWithTag is the nodes that have tag, in ID order.
func (idx *SnapshotIndex) NodesWithTag(tag string) []types.NodeView {
	return idx.byTag[tag]
}

// Tags is every tag a node of the snapshot has, sorted.
func (idx *SnapshotIndex) Tags() []string {
	return idx.tags
}

// Node is the node with id in the snapshot.
func (snap *Snapshot) Node(id types.NodeID) (types.NodeView, bool) {
	nv, ok := snap.nodeViewsByID[id]

	return nv, ok
}

// ListNodes is [NodeStore.ListNodes] in this snapshot.
func (snap *Snapshot) ListNodes() views.Slice[types.NodeView] {
	return views.SliceOf(snap.allNodes)
}

// ListNodesByUser is [NodeStore.ListNodesByUser] in this snapshot.
func (snap *Snapshot) ListNodesByUser(uid types.UserID) views.Slice[types.NodeView] {
	return views.SliceOf(snap.nodesByUser[uid])
}

// PrimaryRoutesForNode is [NodeStore.PrimaryRoutesForNode] in this
// snapshot.
func (snap *Snapshot) PrimaryRoutesForNode(id types.NodeID) []netip.Prefix {
	if !snap.isPrimaryRoute[id] {
		return nil
	}

	out := make([]netip.Prefix, 0)

	for prefix, nodeID := range snap.routes {
		if nodeID == id {
			out = append(out, prefix)
		}
	}

	slices.SortFunc(out, netip.Prefix.Compare)

	return out
}

// HANodes returns prefixes with multiple online advertisers and lone unhealthy
// advertisers that need another probe before their route can return.
func (s *NodeStore) HANodes() map[netip.Prefix][]types.NodeID {
	snap := s.data.Load()

	online := advertisers(
		snap.nodesByID,
		slices.Sorted(maps.Keys(snap.nodesByID)),
		servesRoutes,
	)

	unhealthy := func(id types.NodeID) bool {
		return snap.nodesByID[id].Unhealthy
	}

	out := make(map[netip.Prefix][]types.NodeID)

	for p, ids := range online {
		if len(ids) < 2 && !slices.ContainsFunc(ids, unhealthy) {
			continue
		}

		out[p] = ids
	}

	return out
}

// IsNodeHealthy reports whether the HA prober considers id healthy.
// Unknown nodes report healthy so absence does not exclude them from
// election.
func (s *NodeStore) IsNodeHealthy(id types.NodeID) bool {
	n, ok := s.data.Load().nodesByID[id]
	if !ok {
		return true
	}

	return !n.Unhealthy
}

// RouterSession reports when id's control session began and whether id may
// win a primary election: online, unexpired and healthy.
func (s *NodeStore) RouterSession(id types.NodeID) (time.Time, bool) {
	n, ok := s.data.Load().nodesByID[id]

	return n.SessionStart, ok && servesRoutes(&n) && !n.Unhealthy
}

// PrimaryRoutes returns the snapshot's prefix→primary map. The map is
// owned by the snapshot and must not be mutated; it is safe to read
// concurrently because snapshots are immutable once published.
func (s *NodeStore) PrimaryRoutes() map[netip.Prefix]types.NodeID {
	return s.data.Load().routes
}

// PrimaryRoutesString renders the snapshot's prefix→primary map for
// debug output and test diagnostics.
func (s *NodeStore) PrimaryRoutesString() string {
	snap := s.data.Load()
	if len(snap.routes) == 0 {
		return ""
	}

	prefixes := make([]netip.Prefix, 0, len(snap.routes))
	for p := range snap.routes {
		prefixes = append(prefixes, p)
	}

	slices.SortFunc(prefixes, netip.Prefix.Compare)

	var b strings.Builder
	for _, p := range prefixes {
		fmt.Fprintf(&b, "%s: %d\n", p, snap.routes[p])
	}

	return b.String()
}

// RebuildPeerMaps rebuilds the peer relationship map using the current [PeersFunc].
// This must be called after policy changes because [PeersFunc] uses [policy.PolicyManager]'s
// filters to determine which nodes can see each other. Without rebuilding, the
// peer map would use stale filter data until the next node add/delete.
func (s *NodeStore) RebuildPeerMaps() {
	result := make(chan struct{})

	w := work{
		op:            rebuildPeerMaps,
		rebuildResult: result,
	}

	select {
	case s.writeQueue <- w:
	case <-s.stopped:
		return
	}

	<-result
}

// ListNodesByUsers is [NodeStore.ListNodesByUser] for each of uids, from
// one snapshot.
func (s *NodeStore) ListNodesByUsers(
	uids []types.UserID,
) map[types.UserID]views.Slice[types.NodeView] {
	timer := prometheus.NewTimer(
		nodeStoreOperationDuration.WithLabelValues("list_by_user"),
	)
	defer timer.ObserveDuration()

	nodeStoreOperations.WithLabelValues("list_by_user").Inc()

	snap := s.data.Load()
	out := make(map[types.UserID]views.Slice[types.NodeView], len(uids))

	for _, uid := range uids {
		out[uid] = views.SliceOf(snap.nodesByUser[uid])
	}

	return out
}

// ListNodesByUser returns a slice of all nodes for a given user ID.
func (s *NodeStore) ListNodesByUser(uid types.UserID) views.Slice[types.NodeView] {
	timer := prometheus.NewTimer(
		nodeStoreOperationDuration.WithLabelValues("list_by_user"),
	)
	defer timer.ObserveDuration()

	nodeStoreOperations.WithLabelValues("list_by_user").Inc()

	return s.data.Load().ListNodesByUser(uid)
}
