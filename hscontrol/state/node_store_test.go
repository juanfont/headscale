package state

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"weak"

	"github.com/juanfont/headscale/hscontrol/db"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

func TestSnapshotFromNodes(t *testing.T) {
	tests := []struct {
		name      string
		setupFunc func() (map[types.NodeID]types.Node, PeersFunc)
		validate  func(t *testing.T, nodes map[types.NodeID]types.Node, snapshot *Snapshot)
	}{
		{
			name: "empty nodes",
			setupFunc: func() (map[types.NodeID]types.Node, PeersFunc) {
				nodes := make(map[types.NodeID]types.Node)
				peersFunc := func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
					return make(map[types.NodeID][]types.NodeID)
				}

				return nodes, peersFunc
			},
			//nolint:thelper
			validate: func(t *testing.T, nodes map[types.NodeID]types.Node, snapshot *Snapshot) {
				assert.Empty(t, snapshot.nodesByID)
				assert.Empty(t, snapshot.allNodes)
				assert.Empty(t, snapshot.peersByNode)
				assert.Empty(t, snapshot.nodesByUser)
			},
		},
		{
			name: "single node",
			setupFunc: func() (map[types.NodeID]types.Node, PeersFunc) {
				nodes := map[types.NodeID]types.Node{
					1: createTestNode(1, 1, "user1", "node1"),
				}

				return nodes, allowAllPeersFunc
			},
			//nolint:thelper
			validate: func(t *testing.T, nodes map[types.NodeID]types.Node, snapshot *Snapshot) {
				assert.Len(t, snapshot.nodesByID, 1)
				assert.Len(t, snapshot.allNodes, 1)
				assert.Len(t, snapshot.peersByNode, 1)
				assert.Len(t, snapshot.nodesByUser, 1)

				require.Contains(t, snapshot.nodesByID, types.NodeID(1))
				assert.Equal(t, nodes[1].ID, snapshot.nodesByID[1].ID)
				assert.Empty(t, snapshot.peersByNode[1]) // no other nodes, so no peers
				assert.Len(t, snapshot.nodesByUser[1], 1)
				assert.Equal(t, types.NodeID(1), snapshot.nodesByUser[1][0].ID())
			},
		},
		{
			name: "multiple nodes same user",
			setupFunc: func() (map[types.NodeID]types.Node, PeersFunc) {
				nodes := map[types.NodeID]types.Node{
					1: createTestNode(1, 1, "user1", "node1"),
					2: createTestNode(2, 1, "user1", "node2"),
				}

				return nodes, allowAllPeersFunc
			},
			//nolint:thelper
			validate: func(t *testing.T, nodes map[types.NodeID]types.Node, snapshot *Snapshot) {
				assert.Len(t, snapshot.nodesByID, 2)
				assert.Len(t, snapshot.allNodes, 2)
				assert.Len(t, snapshot.peersByNode, 2)
				assert.Len(t, snapshot.nodesByUser, 1)

				// Each node sees the other as peer (but not itself)
				assert.Len(t, snapshot.peersByNode[1], 1)
				assert.Equal(t, types.NodeID(2), snapshot.peersByNode[1][0])
				assert.Len(t, snapshot.peersByNode[2], 1)
				assert.Equal(t, types.NodeID(1), snapshot.peersByNode[2][0])
				assert.Len(t, snapshot.nodesByUser[1], 2)
			},
		},
		{
			name: "multiple nodes different users",
			setupFunc: func() (map[types.NodeID]types.Node, PeersFunc) {
				nodes := map[types.NodeID]types.Node{
					1: createTestNode(1, 1, "user1", "node1"),
					2: createTestNode(2, 2, "user2", "node2"),
					3: createTestNode(3, 1, "user1", "node3"),
				}

				return nodes, allowAllPeersFunc
			},
			//nolint:thelper
			validate: func(t *testing.T, nodes map[types.NodeID]types.Node, snapshot *Snapshot) {
				assert.Len(t, snapshot.nodesByID, 3)
				assert.Len(t, snapshot.allNodes, 3)
				assert.Len(t, snapshot.peersByNode, 3)
				assert.Len(t, snapshot.nodesByUser, 2)

				// Each node should have 2 peers (all others, but not itself)
				assert.Len(t, snapshot.peersByNode[1], 2)
				assert.Len(t, snapshot.peersByNode[2], 2)
				assert.Len(t, snapshot.peersByNode[3], 2)

				// User groupings
				assert.Len(t, snapshot.nodesByUser[1], 2) // user1 has nodes 1,3
				assert.Len(t, snapshot.nodesByUser[2], 1) // user2 has node 2
			},
		},
		{
			name: "odd-even peers filtering",
			setupFunc: func() (map[types.NodeID]types.Node, PeersFunc) {
				nodes := map[types.NodeID]types.Node{
					1: createTestNode(1, 1, "user1", "node1"),
					2: createTestNode(2, 2, "user2", "node2"),
					3: createTestNode(3, 3, "user3", "node3"),
					4: createTestNode(4, 4, "user4", "node4"),
				}
				peersFunc := oddEvenPeersFunc

				return nodes, peersFunc
			},
			//nolint:thelper
			validate: func(t *testing.T, nodes map[types.NodeID]types.Node, snapshot *Snapshot) {
				assert.Len(t, snapshot.nodesByID, 4)
				assert.Len(t, snapshot.allNodes, 4)
				assert.Len(t, snapshot.peersByNode, 4)
				assert.Len(t, snapshot.nodesByUser, 4)

				// Odd nodes should only see other odd nodes as peers
				require.Len(t, snapshot.peersByNode[1], 1)
				assert.Equal(t, types.NodeID(3), snapshot.peersByNode[1][0])

				require.Len(t, snapshot.peersByNode[3], 1)
				assert.Equal(t, types.NodeID(1), snapshot.peersByNode[3][0])

				// Even nodes should only see other even nodes as peers
				require.Len(t, snapshot.peersByNode[2], 1)
				assert.Equal(t, types.NodeID(4), snapshot.peersByNode[2][0])

				require.Len(t, snapshot.peersByNode[4], 1)
				assert.Equal(t, types.NodeID(2), snapshot.peersByNode[4][0])
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nodes, peersFunc := tt.setupFunc()
			snapshot := snapshotFromNodes(nodes, peersFunc, nil, false, false)
			tt.validate(t, nodes, snapshot)
		})
	}
}

// Helper functions

func createTestNode(
	nodeID types.NodeID,
	userID uint,
	username, hostname string,
) types.Node {
	now := time.Now()
	machineKey := key.NewMachine()
	nodeKey := key.NewNode()
	discoKey := key.NewDisco()

	ipv4 := netip.MustParseAddr("100.64.0.1")
	ipv6 := netip.MustParseAddr("fd7a:115c:a1e0::1")

	return types.Node{
		Approved:   true,
		ID:         nodeID,
		MachineKey: machineKey.Public(),
		NodeKey:    nodeKey.Public(),
		DiscoKey:   discoKey.Public(),
		Hostname:   hostname,
		GivenName:  hostname,
		UserID:     new(userID),
		User: &types.User{
			Name:        username,
			DisplayName: username,
		},
		RegisterMethod: "test",
		IPv4:           &ipv4,
		IPv6:           &ipv6,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
}

// Peer functions

func allowAllPeersFunc(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
	ret := make(map[types.NodeID][]types.NodeID, len(nodes))
	for _, node := range nodes {
		var peers []types.NodeID

		for _, n := range nodes {
			if n.ID() != node.ID() {
				peers = append(peers, n.ID())
			}
		}

		ret[node.ID()] = peers
	}

	return ret
}

func oddEvenPeersFunc(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
	ret := make(map[types.NodeID][]types.NodeID, len(nodes))
	for _, node := range nodes {
		var peers []types.NodeID

		nodeIsOdd := node.ID()%2 == 1

		for _, n := range nodes {
			if n.ID() == node.ID() {
				continue
			}

			peerIsOdd := n.ID()%2 == 1

			// Only add peer if both are odd or both are even
			if nodeIsOdd == peerIsOdd {
				peers = append(peers, n.ID())
			}
		}

		ret[node.ID()] = peers
	}

	return ret
}

func TestNodeStoreOperations(t *testing.T) {
	tests := []struct {
		name      string
		setupFunc func(t *testing.T) *NodeStore
		steps     []testStep
	}{
		{
			name: "create empty store and add single node",
			setupFunc: func(t *testing.T) *NodeStore { //nolint:thelper
				return NewNodeStore(
					nil,
					allowAllPeersFunc,
					TestBatchSize,
					TestBatchTimeout,
				)
			},
			steps: []testStep{
				{
					name: "verify empty store",
					action: func(store *NodeStore) {
						snapshot := store.data.Load()
						assert.Empty(t, snapshot.nodesByID)
						assert.Empty(t, snapshot.allNodes)
						assert.Empty(t, snapshot.peersByNode)
						assert.Empty(t, snapshot.nodesByUser)
					},
				},
				{
					name: "add first node",
					action: func(store *NodeStore) {
						node := createTestNode(1, 1, "user1", "node1")
						resultNode := store.PutNode(node)
						assert.True(
							t,
							resultNode.Valid(),
							"PutNode should return valid node",
						)
						assert.Equal(t, node.ID, resultNode.ID())

						snapshot := store.data.Load()
						assert.Len(t, snapshot.nodesByID, 1)
						assert.Len(t, snapshot.allNodes, 1)
						assert.Len(t, snapshot.peersByNode, 1)
						assert.Len(t, snapshot.nodesByUser, 1)

						require.Contains(t, snapshot.nodesByID, types.NodeID(1))
						assert.Equal(t, node.ID, snapshot.nodesByID[1].ID)
						assert.Empty(t, snapshot.peersByNode[1]) // no peers yet
						assert.Len(t, snapshot.nodesByUser[1], 1)
					},
				},
			},
		},
		{
			name: "create store with initial node and add more",
			setupFunc: func(t *testing.T) *NodeStore { //nolint:thelper
				node1 := createTestNode(1, 1, "user1", "node1")
				initialNodes := types.Nodes{&node1}

				return NewNodeStore(
					initialNodes,
					allowAllPeersFunc,
					TestBatchSize,
					TestBatchTimeout,
				)
			},
			steps: []testStep{
				{
					name: "verify initial state",
					action: func(store *NodeStore) {
						snapshot := store.data.Load()
						assert.Len(t, snapshot.nodesByID, 1)
						assert.Len(t, snapshot.allNodes, 1)
						assert.Len(t, snapshot.peersByNode, 1)
						assert.Len(t, snapshot.nodesByUser, 1)
						assert.Empty(t, snapshot.peersByNode[1])
					},
				},
				{
					name: "add second node same user",
					action: func(store *NodeStore) {
						node2 := createTestNode(2, 1, "user1", "node2")
						resultNode := store.PutNode(node2)
						assert.True(
							t,
							resultNode.Valid(),
							"PutNode should return valid node",
						)
						assert.Equal(t, types.NodeID(2), resultNode.ID())

						snapshot := store.data.Load()
						assert.Len(t, snapshot.nodesByID, 2)
						assert.Len(t, snapshot.allNodes, 2)
						assert.Len(t, snapshot.peersByNode, 2)
						assert.Len(t, snapshot.nodesByUser, 1)

						// Now both nodes should see each other as peers
						assert.Len(t, snapshot.peersByNode[1], 1)
						assert.Equal(t, types.NodeID(2), snapshot.peersByNode[1][0])
						assert.Len(t, snapshot.peersByNode[2], 1)
						assert.Equal(t, types.NodeID(1), snapshot.peersByNode[2][0])
						assert.Len(t, snapshot.nodesByUser[1], 2)
					},
				},
				{
					name: "add third node different user",
					action: func(store *NodeStore) {
						node3 := createTestNode(3, 2, "user2", "node3")
						resultNode := store.PutNode(node3)
						assert.True(
							t,
							resultNode.Valid(),
							"PutNode should return valid node",
						)
						assert.Equal(t, types.NodeID(3), resultNode.ID())

						snapshot := store.data.Load()
						assert.Len(t, snapshot.nodesByID, 3)
						assert.Len(t, snapshot.allNodes, 3)
						assert.Len(t, snapshot.peersByNode, 3)
						assert.Len(t, snapshot.nodesByUser, 2)

						// All nodes should see the other 2 as peers
						assert.Len(t, snapshot.peersByNode[1], 2)
						assert.Len(t, snapshot.peersByNode[2], 2)
						assert.Len(t, snapshot.peersByNode[3], 2)

						// User groupings
						assert.Len(t, snapshot.nodesByUser[1], 2) // user1 has nodes 1,2
						assert.Len(t, snapshot.nodesByUser[2], 1) // user2 has node 3
					},
				},
			},
		},
		{
			name: "test node deletion",
			setupFunc: func(t *testing.T) *NodeStore { //nolint:thelper
				node1 := createTestNode(1, 1, "user1", "node1")
				node2 := createTestNode(2, 1, "user1", "node2")
				node3 := createTestNode(3, 2, "user2", "node3")
				initialNodes := types.Nodes{&node1, &node2, &node3}

				return NewNodeStore(
					initialNodes,
					allowAllPeersFunc,
					TestBatchSize,
					TestBatchTimeout,
				)
			},
			steps: []testStep{
				{
					name: "verify initial 3 nodes",
					action: func(store *NodeStore) {
						snapshot := store.data.Load()
						assert.Len(t, snapshot.nodesByID, 3)
						assert.Len(t, snapshot.allNodes, 3)
						assert.Len(t, snapshot.peersByNode, 3)
						assert.Len(t, snapshot.nodesByUser, 2)
					},
				},
				{
					name: "delete middle node",
					action: func(store *NodeStore) {
						store.DeleteNode(2)

						snapshot := store.data.Load()
						assert.Len(t, snapshot.nodesByID, 2)
						assert.Len(t, snapshot.allNodes, 2)
						assert.Len(t, snapshot.peersByNode, 2)
						assert.Len(t, snapshot.nodesByUser, 2)

						// Node 2 should be gone
						assert.NotContains(t, snapshot.nodesByID, types.NodeID(2))

						// Remaining nodes should see each other as peers
						assert.Len(t, snapshot.peersByNode[1], 1)
						assert.Equal(t, types.NodeID(3), snapshot.peersByNode[1][0])
						assert.Len(t, snapshot.peersByNode[3], 1)
						assert.Equal(t, types.NodeID(1), snapshot.peersByNode[3][0])

						// User groupings updated
						// user1 now has only node 1
						assert.Len(t, snapshot.nodesByUser[1], 1)
						// user2 still has node 3
						assert.Len(t, snapshot.nodesByUser[2], 1)
					},
				},
				{
					name: "delete all remaining nodes",
					action: func(store *NodeStore) {
						store.DeleteNode(1)
						store.DeleteNode(3)

						snapshot := store.data.Load()
						assert.Empty(t, snapshot.nodesByID)
						assert.Empty(t, snapshot.allNodes)
						assert.Empty(t, snapshot.peersByNode)
						assert.Empty(t, snapshot.nodesByUser)
					},
				},
			},
		},
		{
			name: "test node updates",
			setupFunc: func(t *testing.T) *NodeStore { //nolint:thelper
				node1 := createTestNode(1, 1, "user1", "node1")
				node2 := createTestNode(2, 1, "user1", "node2")
				initialNodes := types.Nodes{&node1, &node2}

				return NewNodeStore(
					initialNodes,
					allowAllPeersFunc,
					TestBatchSize,
					TestBatchTimeout,
				)
			},
			steps: []testStep{
				{
					name: "verify initial hostnames",
					action: func(store *NodeStore) {
						snapshot := store.data.Load()
						assert.Equal(t, "node1", snapshot.nodesByID[1].Hostname)
						assert.Equal(t, "node2", snapshot.nodesByID[2].Hostname)
					},
				},
				{
					name: "update node hostname",
					action: func(store *NodeStore) {
						resultNode, ok := store.UpdateNode(1, func(n *types.Node) {
							n.Hostname = "updated-node1"
							n.GivenName = "updated-node1"
						})
						assert.True(
							t,
							ok,
							"UpdateNode should return true for existing node",
						)
						assert.True(
							t,
							resultNode.Valid(),
							"Result node should be valid",
						)
						assert.Equal(t, "updated-node1", resultNode.Hostname())
						assert.Equal(t, "updated-node1", resultNode.GivenName())

						snapshot := store.data.Load()
						assert.Equal(t, "updated-node1", snapshot.nodesByID[1].Hostname)
						assert.Equal(t, "updated-node1", snapshot.nodesByID[1].GivenName)
						// unchanged
						assert.Equal(t, "node2", snapshot.nodesByID[2].Hostname)

						// Peers should still work correctly
						assert.Len(t, snapshot.peersByNode[1], 1)
						assert.Len(t, snapshot.peersByNode[2], 1)
					},
				},
			},
		},
		{
			name: "test with odd-even peers filtering",
			setupFunc: func(t *testing.T) *NodeStore { //nolint:thelper
				return NewNodeStore(
					nil,
					oddEvenPeersFunc,
					TestBatchSize,
					TestBatchTimeout,
				)
			},
			steps: []testStep{
				{
					name: "add nodes with odd-even filtering",
					action: func(store *NodeStore) {
						// Add nodes in sequence
						n1 := store.PutNode(createTestNode(1, 1, "user1", "node1"))
						assert.True(t, n1.Valid())

						n2 := store.PutNode(createTestNode(2, 2, "user2", "node2"))
						assert.True(t, n2.Valid())

						n3 := store.PutNode(createTestNode(3, 3, "user3", "node3"))
						assert.True(t, n3.Valid())

						n4 := store.PutNode(createTestNode(4, 4, "user4", "node4"))
						assert.True(t, n4.Valid())

						snapshot := store.data.Load()
						assert.Len(t, snapshot.nodesByID, 4)

						// Verify odd-even peer relationships
						require.Len(t, snapshot.peersByNode[1], 1)
						assert.Equal(t, types.NodeID(3), snapshot.peersByNode[1][0])

						require.Len(t, snapshot.peersByNode[2], 1)
						assert.Equal(t, types.NodeID(4), snapshot.peersByNode[2][0])

						require.Len(t, snapshot.peersByNode[3], 1)
						assert.Equal(t, types.NodeID(1), snapshot.peersByNode[3][0])

						require.Len(t, snapshot.peersByNode[4], 1)
						assert.Equal(t, types.NodeID(2), snapshot.peersByNode[4][0])
					},
				},
				{
					name: "delete odd node and verify even nodes unaffected",
					action: func(store *NodeStore) {
						store.DeleteNode(1)

						snapshot := store.data.Load()
						assert.Len(t, snapshot.nodesByID, 3)

						// Node 3 (odd) should now have no peers
						assert.Empty(t, snapshot.peersByNode[3])

						// Even nodes should still see each other
						require.Len(t, snapshot.peersByNode[2], 1)
						assert.Equal(t, types.NodeID(4), snapshot.peersByNode[2][0])
						require.Len(t, snapshot.peersByNode[4], 1)
						assert.Equal(t, types.NodeID(2), snapshot.peersByNode[4][0])
					},
				},
			},
		},
		{
			name: "test batch modifications return correct node state",
			setupFunc: func(t *testing.T) *NodeStore { //nolint:thelper
				node1 := createTestNode(1, 1, "user1", "node1")
				node2 := createTestNode(2, 1, "user1", "node2")
				initialNodes := types.Nodes{&node1, &node2}

				return NewNodeStore(
					initialNodes,
					allowAllPeersFunc,
					TestBatchSize,
					TestBatchTimeout,
				)
			},
			steps: []testStep{
				{
					name: "verify initial state",
					action: func(store *NodeStore) {
						snapshot := store.data.Load()
						assert.Len(t, snapshot.nodesByID, 2)
						assert.Equal(t, "node1", snapshot.nodesByID[1].Hostname)
						assert.Equal(t, "node2", snapshot.nodesByID[2].Hostname)
					},
				},
				{
					name: "concurrent updates should reflect all batch changes",
					action: func(store *NodeStore) {
						// Start multiple updates that will be batched together
						done1 := make(chan struct{})
						done2 := make(chan struct{})
						done3 := make(chan struct{})

						var (
							resultNode1, resultNode2 types.NodeView
							newNode3                 types.NodeView
							ok1, ok2                 bool
						)

						// These should all be processed in the same batch

						go func() {
							resultNode1, ok1 = store.UpdateNode(1, func(n *types.Node) {
								n.Hostname = "batch-updated-node1"
								n.GivenName = "batch-given-1"
							})

							close(done1)
						}()

						go func() {
							resultNode2, ok2 = store.UpdateNode(2, func(n *types.Node) {
								n.Hostname = "batch-updated-node2"
								n.GivenName = "batch-given-2"
							})

							close(done2)
						}()

						go func() {
							node3 := createTestNode(3, 1, "user1", "node3")
							newNode3 = store.PutNode(node3)

							close(done3)
						}()

						// Wait for all operations to complete
						<-done1
						<-done2
						<-done3

						// Verify the returned nodes reflect the batch state
						assert.True(t, ok1, "UpdateNode should succeed for node 1")
						assert.True(t, ok2, "UpdateNode should succeed for node 2")
						assert.True(t, resultNode1.Valid())
						assert.True(t, resultNode2.Valid())
						assert.True(t, newNode3.Valid())

						// Check that returned nodes have the updated values
						assert.Equal(t, "batch-updated-node1", resultNode1.Hostname())
						assert.Equal(t, "batch-given-1", resultNode1.GivenName())
						assert.Equal(t, "batch-updated-node2", resultNode2.Hostname())
						assert.Equal(t, "batch-given-2", resultNode2.GivenName())
						assert.Equal(t, "node3", newNode3.Hostname())

						// Verify the snapshot also reflects all changes
						snapshot := store.data.Load()
						assert.Len(t, snapshot.nodesByID, 3)
						assert.Equal(
							t,
							"batch-updated-node1",
							snapshot.nodesByID[1].Hostname,
						)
						assert.Equal(
							t,
							"batch-updated-node2",
							snapshot.nodesByID[2].Hostname,
						)
						assert.Equal(
							t,
							"node3",
							snapshot.nodesByID[3].Hostname,
						)

						// Verify peer relationships are updated correctly with new node
						assert.Len(t, snapshot.peersByNode[1], 2) // sees nodes 2 and 3
						assert.Len(t, snapshot.peersByNode[2], 2) // sees nodes 1 and 3
						assert.Len(t, snapshot.peersByNode[3], 2) // sees nodes 1 and 2
					},
				},
				{
					name: "update non-existent node returns invalid view",
					action: func(store *NodeStore) {
						resultNode, ok := store.UpdateNode(999, func(n *types.Node) {
							n.Hostname = "should-not-exist"
						})

						assert.False(
							t,
							ok,
							"UpdateNode should return false for non-existent node",
						)
						assert.False(
							t,
							resultNode.Valid(),
							"Result should be invalid NodeView",
						)
					},
				},
				{
					name: "multiple updates to same node in batch all see final state",
					action: func(store *NodeStore) {
						// This test verifies that when multiple updates to the same node
						// are batched together, each returned node reflects ALL changes
						// in the batch, not just the individual update's changes.
						done1 := make(chan struct{})
						done2 := make(chan struct{})
						done3 := make(chan struct{})

						var (
							resultNode1, resultNode2, resultNode3 types.NodeView
							ok1, ok2, ok3                         bool
						)

						// These updates all modify node 1 and should be batched together
						// The final state should have all three modifications applied

						go func() {
							resultNode1, ok1 = store.UpdateNode(1, func(n *types.Node) {
								n.Hostname = "multi-update-hostname"
							})

							close(done1)
						}()

						go func() {
							resultNode2, ok2 = store.UpdateNode(1, func(n *types.Node) {
								n.GivenName = "multi-update-givenname"
							})

							close(done2)
						}()

						go func() {
							resultNode3, ok3 = store.UpdateNode(1, func(n *types.Node) {
								n.Tags = []string{"tag1", "tag2"}
							})

							close(done3)
						}()

						// Wait for all operations to complete
						<-done1
						<-done2
						<-done3

						// All updates should succeed
						assert.True(t, ok1, "First update should succeed")
						assert.True(t, ok2, "Second update should succeed")
						assert.True(t, ok3, "Third update should succeed")

						// CRITICAL: Each returned node should reflect ALL changes from the batch
						// not just the change from its specific update call

						// resultNode1 (from hostname update) should also have the givenname and tags changes
						assert.Equal(
							t,
							"multi-update-hostname",
							resultNode1.Hostname(),
						)
						assert.Equal(
							t,
							"multi-update-givenname",
							resultNode1.GivenName(),
						)
						assert.Equal(
							t,
							[]string{"tag1", "tag2"},
							resultNode1.Tags().AsSlice(),
						)

						// resultNode2 (from givenname update) should also have the hostname and tags changes
						assert.Equal(
							t,
							"multi-update-hostname",
							resultNode2.Hostname(),
						)
						assert.Equal(
							t,
							"multi-update-givenname",
							resultNode2.GivenName(),
						)
						assert.Equal(
							t,
							[]string{"tag1", "tag2"},
							resultNode2.Tags().AsSlice(),
						)

						// resultNode3 (from tags update) should also have the hostname and givenname changes
						assert.Equal(
							t,
							"multi-update-hostname",
							resultNode3.Hostname(),
						)
						assert.Equal(
							t,
							"multi-update-givenname",
							resultNode3.GivenName(),
						)
						assert.Equal(
							t,
							[]string{"tag1", "tag2"},
							resultNode3.Tags().AsSlice(),
						)

						// Verify the snapshot also has all changes
						snapshot := store.data.Load()
						finalNode := snapshot.nodesByID[1]
						assert.Equal(t, "multi-update-hostname", finalNode.Hostname)
						assert.Equal(t, "multi-update-givenname", finalNode.GivenName)
						assert.Equal(t, []string{"tag1", "tag2"}, finalNode.Tags.List())
					},
				},
			},
		},
		{
			name: "test UpdateNode result is immutable for database save",
			setupFunc: func(t *testing.T) *NodeStore { //nolint:thelper
				node1 := createTestNode(1, 1, "user1", "node1")
				node2 := createTestNode(2, 1, "user1", "node2")
				initialNodes := types.Nodes{&node1, &node2}

				return NewNodeStore(
					initialNodes,
					allowAllPeersFunc,
					TestBatchSize,
					TestBatchTimeout,
				)
			},
			steps: []testStep{
				{
					name: "verify returned node is complete and consistent",
					action: func(store *NodeStore) {
						// Update a node and verify the returned view is complete
						resultNode, ok := store.UpdateNode(1, func(n *types.Node) {
							n.Hostname = "db-save-hostname"
							n.GivenName = "db-save-given"
							n.Tags = []string{"db-tag1", "db-tag2"}
						})

						assert.True(t, ok, "UpdateNode should succeed")
						assert.True(t, resultNode.Valid(), "Result should be valid")

						// Verify the returned node has all expected values
						assert.Equal(
							t,
							"db-save-hostname",
							resultNode.Hostname(),
						)
						assert.Equal(
							t,
							"db-save-given",
							resultNode.GivenName(),
						)
						assert.Equal(
							t,
							[]string{"db-tag1", "db-tag2"},
							resultNode.Tags().AsSlice(),
						)

						// Convert to struct as would be done for database save
						nodePtr := resultNode.AsStruct()
						assert.NotNil(t, nodePtr)
						assert.Equal(
							t,
							"db-save-hostname",
							nodePtr.Hostname,
						)
						assert.Equal(
							t,
							"db-save-given",
							nodePtr.GivenName,
						)
						assert.Equal(
							t,
							[]string{"db-tag1", "db-tag2"},
							nodePtr.Tags.List(),
						)

						// Verify the snapshot also reflects the same state
						snapshot := store.data.Load()
						storedNode := snapshot.nodesByID[1]
						assert.Equal(
							t,
							"db-save-hostname",
							storedNode.Hostname,
						)
						assert.Equal(
							t,
							"db-save-given",
							storedNode.GivenName,
						)
						assert.Equal(
							t,
							[]string{"db-tag1", "db-tag2"},
							storedNode.Tags.List(),
						)
					},
				},
				{
					name: "concurrent updates all return consistent final state for DB save",
					action: func(store *NodeStore) {
						// Multiple goroutines updating the same node
						// All should receive the final batch state suitable for DB save
						done1 := make(chan struct{})
						done2 := make(chan struct{})
						done3 := make(chan struct{})

						var (
							result1, result2, result3 types.NodeView
							ok1, ok2, ok3             bool
						)

						// Start concurrent updates

						go func() {
							result1, ok1 = store.UpdateNode(1, func(n *types.Node) {
								n.Hostname = "concurrent-db-hostname"
							})

							close(done1)
						}()

						go func() {
							result2, ok2 = store.UpdateNode(1, func(n *types.Node) {
								n.GivenName = "concurrent-db-given"
							})

							close(done2)
						}()

						go func() {
							result3, ok3 = store.UpdateNode(1, func(n *types.Node) {
								n.Tags = []string{"concurrent-tag"}
							})

							close(done3)
						}()

						// Wait for all to complete
						<-done1
						<-done2
						<-done3

						assert.True(t, ok1 && ok2 && ok3, "All updates should succeed")

						// All results should be valid and suitable for database save
						assert.True(t, result1.Valid())
						assert.True(t, result2.Valid())
						assert.True(t, result3.Valid())

						// Convert each to struct as would be done for DB save
						nodePtr1 := result1.AsStruct()
						nodePtr2 := result2.AsStruct()
						nodePtr3 := result3.AsStruct()

						// All should have the complete final state
						assert.Equal(t, "concurrent-db-hostname", nodePtr1.Hostname)
						assert.Equal(t, "concurrent-db-given", nodePtr1.GivenName)
						assert.Equal(t, []string{"concurrent-tag"}, nodePtr1.Tags.List())

						assert.Equal(t, "concurrent-db-hostname", nodePtr2.Hostname)
						assert.Equal(t, "concurrent-db-given", nodePtr2.GivenName)
						assert.Equal(t, []string{"concurrent-tag"}, nodePtr2.Tags.List())

						assert.Equal(t, "concurrent-db-hostname", nodePtr3.Hostname)
						assert.Equal(t, "concurrent-db-given", nodePtr3.GivenName)
						assert.Equal(t, []string{"concurrent-tag"}, nodePtr3.Tags.List())

						// Verify consistency with stored state
						snapshot := store.data.Load()
						storedNode := snapshot.nodesByID[1]
						assert.Equal(t, nodePtr1.Hostname, storedNode.Hostname)
						assert.Equal(t, nodePtr1.GivenName, storedNode.GivenName)
						assert.Equal(t, nodePtr1.Tags, storedNode.Tags)
					},
				},
				{
					name: "verify returned node preserves all fields for DB save",
					action: func(store *NodeStore) {
						// Get initial state
						snapshot := store.data.Load()
						originalNode := snapshot.nodesByID[2]
						originalIPv4 := originalNode.IPv4
						originalIPv6 := originalNode.IPv6
						originalCreatedAt := originalNode.CreatedAt
						originalUser := originalNode.User

						// Update only hostname
						resultNode, ok := store.UpdateNode(2, func(n *types.Node) {
							n.Hostname = "preserve-test-hostname"
						})

						assert.True(t, ok, "Update should succeed")

						// Convert to struct for DB save
						nodeForDB := resultNode.AsStruct()

						// Verify all fields are preserved
						assert.Equal(t, "preserve-test-hostname", nodeForDB.Hostname)
						assert.Equal(t, originalIPv4, nodeForDB.IPv4)
						assert.Equal(t, originalIPv6, nodeForDB.IPv6)
						assert.Equal(t, originalCreatedAt, nodeForDB.CreatedAt)
						assert.Equal(t, originalUser.Name, nodeForDB.User.Name)
						assert.Equal(t, types.NodeID(2), nodeForDB.ID)

						// These fields should be suitable for direct database save
						assert.NotNil(t, nodeForDB.IPv4)
						assert.NotNil(t, nodeForDB.IPv6)
						assert.False(t, nodeForDB.CreatedAt.IsZero())
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := tt.setupFunc(t)

			store.Start()
			defer store.Stop()

			for _, step := range tt.steps {
				t.Run(step.name, func(t *testing.T) {
					step.action(store)
				})
			}
		})
	}
}

type testStep struct {
	name   string
	action func(store *NodeStore)
}

// --- Additional NodeStore concurrency, batching, race, resource, timeout, and allocation tests ---

// Helper for concurrent test nodes.
func createConcurrentTestNode(id types.NodeID, hostname string) types.Node {
	machineKey := key.NewMachine()
	nodeKey := key.NewNode()

	return types.Node{
		ID:         id,
		Hostname:   hostname,
		MachineKey: machineKey.Public(),
		NodeKey:    nodeKey.Public(),
		UserID:     new(uint(1)),
		User: &types.User{
			Name: "concurrent-test-user",
		},
	}
}

// --- Concurrency: concurrent PutNode operations ---.
func TestNodeStoreConcurrentPutNode(t *testing.T) {
	const concurrentOps = 20

	store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)

	store.Start()
	defer store.Stop()

	var wg sync.WaitGroup

	results := make(chan bool, concurrentOps)
	for nodeID := 1; nodeID <= concurrentOps; nodeID++ {
		wg.Go(func() {
			//nolint:gosec // safe conversion in test
			node := createConcurrentTestNode(types.NodeID(nodeID), "concurrent-node")

			resultNode := store.PutNode(node)
			results <- resultNode.Valid()
		})
	}

	wg.Wait()
	close(results)

	successCount := 0

	for success := range results {
		if success {
			successCount++
		}
	}

	require.Equal(
		t,
		concurrentOps,
		successCount,
		"All concurrent PutNode operations should succeed",
	)
}

// --- Batching: concurrent ops fit in one batch ---.
func TestNodeStoreBatchingEfficiency(t *testing.T) {
	const ops = 15 // more than batchSize

	store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)

	store.Start()
	defer store.Stop()

	var wg sync.WaitGroup

	results := make(chan bool, ops)
	for nodeID := 1; nodeID <= ops; nodeID++ {
		wg.Go(func() {
			//nolint:gosec // test code with small integers
			node := createConcurrentTestNode(types.NodeID(nodeID), "batch-node")

			resultNode := store.PutNode(node)
			results <- resultNode.Valid()
		})
	}

	wg.Wait()
	close(results)

	successCount := 0

	for success := range results {
		if success {
			successCount++
		}
	}

	require.Equal(t, ops, successCount, "All batch PutNode operations should succeed")
}

// --- Race conditions: many goroutines on same node ---.
func TestNodeStoreRaceConditions(t *testing.T) {
	store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)

	store.Start()
	defer store.Stop()

	nodeID := types.NodeID(1)
	node := createConcurrentTestNode(nodeID, "race-node")
	resultNode := store.PutNode(node)
	require.True(t, resultNode.Valid())

	const (
		numGoroutines   = 30
		opsPerGoroutine = 10
	)

	var wg sync.WaitGroup

	errors := make(chan error, numGoroutines*opsPerGoroutine)

	for gid := range numGoroutines {
		wg.Go(func() {
			for j := range opsPerGoroutine {
				switch j % 3 {
				case 0:
					resultNode, _ := store.UpdateNode(nodeID, func(n *types.Node) {
						n.Hostname = "race-updated"
					})
					if !resultNode.Valid() {
						//nolint:err113
						errors <- fmt.Errorf("UpdateNode failed in goroutine %d, op %d", gid, j)
					}
				case 1:
					retrieved, found := store.GetNode(nodeID)
					if !found || !retrieved.Valid() {
						//nolint:err113
						errors <- fmt.Errorf("GetNode failed in goroutine %d, op %d", gid, j)
					}
				case 2:
					newNode := createConcurrentTestNode(nodeID, "race-put")

					resultNode := store.PutNode(newNode)
					if !resultNode.Valid() {
						//nolint:err113
						errors <- fmt.Errorf("PutNode failed in goroutine %d, op %d", gid, j)
					}
				}
			}
		})
	}

	wg.Wait()
	close(errors)

	errorCount := 0

	for err := range errors {
		t.Error(err)

		errorCount++
	}

	if errorCount > 0 {
		t.Fatalf("Race condition test failed with %d errors", errorCount)
	}
}

// --- Resource cleanup: goroutine leak detection ---.
func TestNodeStoreResourceCleanup(t *testing.T) {
	// initialGoroutines := runtime.NumGoroutine()
	store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)

	store.Start()
	defer store.Stop()

	// Wait for store to be ready
	var afterStartGoroutines int

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		afterStartGoroutines = runtime.NumGoroutine()
		assert.Positive(c, afterStartGoroutines) // Just ensure we have a valid count
	}, time.Second, 10*time.Millisecond, "store should be running")

	const ops = 100
	for i := range ops {
		nodeID := types.NodeID(i + 1) //nolint:gosec // test code with small integers
		node := createConcurrentTestNode(nodeID, "cleanup-node")
		resultNode := store.PutNode(node)
		assert.True(t, resultNode.Valid())
		store.UpdateNode(nodeID, func(n *types.Node) {
			n.Hostname = "cleanup-updated"
		})
		retrieved, found := store.GetNode(nodeID)
		assert.True(t, found && retrieved.Valid())

		if i%10 == 9 {
			store.DeleteNode(nodeID)
		}
	}

	runtime.GC()

	// Wait for goroutines to settle and check for leaks
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		finalGoroutines := runtime.NumGoroutine()
		assert.LessOrEqual(
			c,
			finalGoroutines,
			afterStartGoroutines+2,
			"Potential goroutine leak: started with %d, ended with %d",
			afterStartGoroutines,
			finalGoroutines,
		)
	}, time.Second, 10*time.Millisecond, "goroutines should not leak")
}

// --- Timeout/deadlock: operations complete within reasonable time ---.
func TestNodeStoreOperationTimeout(t *testing.T) {
	store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)

	store.Start()
	defer store.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	const ops = 30

	var wg sync.WaitGroup

	putResults := make([]error, ops)
	updateResults := make([]error, ops)

	// Launch all PutNode operations concurrently
	for idx := 1; idx <= ops; idx++ {
		id := types.NodeID(idx) //nolint:gosec // test code with small integers

		wg.Go(func() {
			startPut := time.Now()
			fmt.Printf(
				"[TestNodeStoreOperationTimeout] %s: PutNode(%d) starting\n",
				startPut.Format("15:04:05.000"),
				id,
			)
			node := createConcurrentTestNode(id, "timeout-node")
			resultNode := store.PutNode(node)
			endPut := time.Now()
			fmt.Printf(
				"[TestNodeStoreOperationTimeout] %s: PutNode(%d) finished, valid=%v, duration=%v\n",
				endPut.Format("15:04:05.000"),
				id,
				resultNode.Valid(),
				endPut.Sub(startPut),
			)

			if !resultNode.Valid() {
				//nolint:err113
				putResults[idx-1] = fmt.Errorf("PutNode failed for node %d", id)
			}
		})
	}

	wg.Wait()

	// Launch all UpdateNode operations concurrently
	wg = sync.WaitGroup{}

	for idx := 1; idx <= ops; idx++ {
		id := types.NodeID(idx) //nolint:gosec // test code with small integers

		wg.Go(func() {
			startUpdate := time.Now()
			fmt.Printf(
				"[TestNodeStoreOperationTimeout] %s: UpdateNode(%d) starting\n",
				startUpdate.Format("15:04:05.000"),
				id,
			)
			resultNode, ok := store.UpdateNode(id, func(n *types.Node) {
				n.Hostname = "timeout-updated"
			})
			endUpdate := time.Now()
			fmt.Printf(
				"[TestNodeStoreOperationTimeout] %s: UpdateNode(%d) finished, valid=%v, ok=%v, duration=%v\n",
				endUpdate.Format("15:04:05.000"),
				id,
				resultNode.Valid(),
				ok,
				endUpdate.Sub(startUpdate),
			)

			if !ok || !resultNode.Valid() {
				//nolint:err113
				updateResults[idx-1] = fmt.Errorf("UpdateNode failed for node %d", id)
			}
		})
	}

	done := make(chan struct{})

	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		errorCount := 0

		for _, err := range putResults {
			if err != nil {
				t.Error(err)

				errorCount++
			}
		}

		for _, err := range updateResults {
			if err != nil {
				t.Error(err)

				errorCount++
			}
		}

		if errorCount == 0 {
			t.Log("All concurrent operations completed successfully within timeout")
		} else {
			t.Fatalf("Some concurrent operations failed: %d errors", errorCount)
		}
	case <-ctx.Done():
		fmt.Println("[TestNodeStoreOperationTimeout] Timeout reached, test failed")
		t.Fatal("Operations timed out - potential deadlock or resource issue")
	}
}

// --- Edge case: update non-existent node ---.
func TestNodeStoreUpdateNonExistentNode(t *testing.T) {
	for i := range 10 {
		store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)
		store.Start()

		//nolint:gosec // test code with small integers
		nonExistentID := types.NodeID(999 + i)
		updateCallCount := 0

		fmt.Printf(
			"[TestNodeStoreUpdateNonExistentNode] UpdateNode(%d) starting\n",
			nonExistentID,
		)
		resultNode, ok := store.UpdateNode(nonExistentID, func(n *types.Node) {
			updateCallCount++
			n.Hostname = "should-never-be-called"
		})
		fmt.Printf(
			"[TestNodeStoreUpdateNonExistentNode] UpdateNode(%d) finished, valid=%v, ok=%v, updateCallCount=%d\n",
			nonExistentID,
			resultNode.Valid(),
			ok,
			updateCallCount,
		)
		assert.False(
			t,
			ok,
			"UpdateNode should return false for non-existent node",
		)
		assert.False(
			t,
			resultNode.Valid(),
			"UpdateNode should return invalid node for non-existent node",
		)
		assert.Equal(
			t,
			0,
			updateCallCount,
			"UpdateFn should not be called for non-existent node",
		)
		store.Stop()
	}
}

// --- Allocation benchmark ---.
func BenchmarkNodeStoreAllocations(b *testing.B) {
	store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)

	store.Start()
	defer store.Stop()

	for i := 0; b.Loop(); i++ {
		nodeID := types.NodeID(i + 1) //nolint:gosec // benchmark code with small integers
		node := createConcurrentTestNode(nodeID, "bench-node")
		store.PutNode(node)
		store.UpdateNode(nodeID, func(n *types.Node) {
			n.Hostname = "bench-updated"
		})
		store.GetNode(nodeID)

		if i%10 == 9 {
			store.DeleteNode(nodeID)
		}
	}
}

func TestNodeStoreAllocationStats(t *testing.T) {
	res := testing.Benchmark(BenchmarkNodeStoreAllocations)
	allocs := res.AllocsPerOp()
	t.Logf("NodeStore allocations per op: %.2f", float64(allocs))
}

// TestRebuildPeerMapsWithChangedPeersFunc tests that RebuildPeerMaps correctly
// rebuilds the peer map when the peersFunc behavior changes.
// This simulates what happens when SetNodeTags changes node tags and the
// PolicyManager's matchers are updated, requiring the peer map to be rebuilt.
func TestRebuildPeerMapsWithChangedPeersFunc(t *testing.T) {
	// Create a peersFunc that can be controlled via a channel
	// Initially it returns all nodes as peers, then we change it to return no peers
	allowPeers := true

	// This simulates how PolicyManager.BuildPeerMap works - it reads state
	// that can change between calls
	dynamicPeersFunc := func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
		ret := make(map[types.NodeID][]types.NodeID, len(nodes))
		if allowPeers {
			// Allow all peers
			for _, node := range nodes {
				var peers []types.NodeID

				for _, n := range nodes {
					if n.ID() != node.ID() {
						peers = append(peers, n.ID())
					}
				}

				ret[node.ID()] = peers
			}
		} else {
			// Allow no peers
			for _, node := range nodes {
				ret[node.ID()] = []types.NodeID{}
			}
		}

		return ret
	}

	// Create nodes
	node1 := createTestNode(1, 1, "user1", "node1")
	node2 := createTestNode(2, 2, "user2", "node2")
	initialNodes := types.Nodes{&node1, &node2}

	// Create store with dynamic peersFunc
	store := NewNodeStore(initialNodes, dynamicPeersFunc, TestBatchSize, TestBatchTimeout)

	store.Start()
	defer store.Stop()

	// Initially, nodes should see each other as peers
	snapshot := store.data.Load()
	require.Len(t, snapshot.peersByNode[1], 1, "node1 should have 1 peer initially")
	require.Len(t, snapshot.peersByNode[2], 1, "node2 should have 1 peer initially")
	require.Equal(t, types.NodeID(2), snapshot.peersByNode[1][0])
	require.Equal(t, types.NodeID(1), snapshot.peersByNode[2][0])

	// Now "change the policy" by disabling peers
	allowPeers = false

	// Call RebuildPeerMaps to rebuild with the new behavior
	store.RebuildPeerMaps()

	// After rebuild, nodes should have no peers
	snapshot = store.data.Load()
	assert.Empty(t, snapshot.peersByNode[1], "node1 should have no peers after rebuild")
	assert.Empty(t, snapshot.peersByNode[2], "node2 should have no peers after rebuild")

	// Verify that ListPeers returns the correct result
	peers1 := store.ListPeers(1)
	peers2 := store.ListPeers(2)

	assert.Equal(t, 0, peers1.Len(), "ListPeers for node1 should return empty")
	assert.Equal(t, 0, peers2.Len(), "ListPeers for node2 should return empty")

	// Now re-enable peers and rebuild again
	allowPeers = true

	store.RebuildPeerMaps()

	// Nodes should see each other again
	snapshot = store.data.Load()
	require.Len(
		t,
		snapshot.peersByNode[1],
		1,
		"node1 should have 1 peer after re-enabling",
	)
	require.Len(
		t,
		snapshot.peersByNode[2],
		1,
		"node2 should have 1 peer after re-enabling",
	)

	peers1 = store.ListPeers(1)
	peers2 = store.ListPeers(2)

	assert.Equal(t, 1, peers1.Len(), "ListPeers for node1 should return 1")
	assert.Equal(t, 1, peers2.Len(), "ListPeers for node2 should return 1")
}

// TestGetNodesByMachineKeyAllUsers ensures the lookup returns every node sharing
// a machine key keyed by owning UserID (tagged nodes under UserID(0)), so callers
// see the full set instead of a single arbitrary pick.
func TestGetNodesByMachineKeyAllUsers(t *testing.T) {
	mk := key.NewMachine().Public()

	t.Run("empty when absent", func(t *testing.T) {
		store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)

		store.Start()
		defer store.Stop()

		require.Empty(t, store.GetNodesByMachineKeyAllUsers(mk))
	})

	t.Run("returns all user-owned nodes keyed by user", func(t *testing.T) {
		store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)

		store.Start()
		defer store.Stop()

		n1 := createTestNode(1, 1, "user1", "node1")
		n1.MachineKey = mk
		n2 := createTestNode(2, 2, "user2", "node2")
		n2.MachineKey = mk

		store.PutNode(n1)
		store.PutNode(n2)

		all := store.GetNodesByMachineKeyAllUsers(mk)
		require.Len(t, all, 2)
		require.Equal(t, types.NodeID(1), all[types.UserID(1)].ID())
		require.Equal(t, types.NodeID(2), all[types.UserID(2)].ID())
	})

	t.Run("tagged node indexed under UserID(0)", func(t *testing.T) {
		store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)

		store.Start()
		defer store.Stop()

		owned := createTestNode(1, 1, "user1", "node1")
		owned.MachineKey = mk
		tagged := createTestNode(3, 3, "user3", "node3")
		tagged.MachineKey = mk
		tagged.UserID = nil
		tagged.User = nil
		tagged.Tags = []string{"tag:foo"}

		store.PutNode(owned)
		store.PutNode(tagged)

		all := store.GetNodesByMachineKeyAllUsers(mk)
		require.Len(t, all, 2)
		require.Equal(t, types.NodeID(1), all[types.UserID(1)].ID())
		require.True(t, all[types.UserID(0)].IsTagged())
		require.Equal(t, types.NodeID(3), all[types.UserID(0)].ID())
	})
}

// TestPeerIrrelevantWriteReusesPeerMap ensures writes that cannot alter peer
// visibility neither run peersFunc nor copy the immutable adjacency map.
//
// peersByNode is derived from addresses, ownership, routes, tags, and exit-node
// status. LastSeen and node keys are payload/index data, so neither can change
// adjacency.
func TestPeerIrrelevantWriteReusesPeerMap(t *testing.T) {
	var peersCalls atomic.Int64

	countingPeersFunc := func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
		peersCalls.Add(1)

		return allowAllPeersFunc(nodes)
	}

	node1 := createTestNode(1, 1, "user1", "node1")
	node2 := createTestNode(2, 2, "user2", "node2")

	store := NewNodeStore(
		types.Nodes{&node1, &node2},
		countingPeersFunc,
		TestBatchSize,
		TestBatchTimeout,
	)
	store.Start()

	defer store.Stop()

	// Ignore the initial snapshot build.
	peersCalls.Store(0)

	before := store.data.Load()
	require.NotEmpty(t, before.peersByNode[1])

	now := time.Now()
	_, ok := store.UpdateNode(1, func(n *types.Node) {
		n.LastSeen = &now
	})
	require.True(t, ok, "update should apply")

	newNodeKey := key.NewNode().Public()
	_, ok = store.UpdateNode(1, func(n *types.Node) {
		n.NodeKey = newNodeKey
	})
	require.True(t, ok, "key rotation should apply")

	indexed, ok := store.GetNodeByNodeKey(newNodeKey)
	require.True(t, ok, "rotated key must be present in the rebuilt key index")
	require.Equal(t, types.NodeID(1), indexed.ID())

	peersOf2 := store.ListPeers(2)
	require.Equal(
		t,
		1,
		peersOf2.Len(),
	)
	require.Equal(
		t,
		newNodeKey,
		peersOf2.At(0).NodeKey(),
		"reused adjacency must resolve to the fresh view",
	)

	require.Equalf(
		t,
		int64(0),
		peersCalls.Load(),
		"payload/index-only writes must not recompute the peer map, got %d recomputations",
		peersCalls.Load(),
	)

	_, ok = store.UpdateNode(1, func(n *types.Node) {
		n.User = nil
	})
	require.True(t, ok, "user association update should apply")
	require.Equal(
		t,
		int64(1),
		peersCalls.Load(),
		"a BuildPeerMap input must recompute peer adjacency",
	)
}

// TestHealthOnlyWriteReusesPeerMap ensures a health flip re-elects routes
// without recomputing peer adjacency.
func TestHealthOnlyWriteReusesPeerMap(t *testing.T) {
	var peersCalls atomic.Int64

	countingPeersFunc := func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
		peersCalls.Add(1)

		return allowAllPeersFunc(nodes)
	}

	// Set up two HA candidates for the same prefix.
	node1 := createTestNode(1, 1, "user1", "router1")
	node2 := createTestNode(2, 1, "user1", "router2")

	pfx := netip.MustParsePrefix("10.99.0.0/24")
	node1.Hostinfo = &tailcfg.Hostinfo{
		Hostname:    "router1",
		RoutableIPs: []netip.Prefix{pfx},
	}
	node2.Hostinfo = &tailcfg.Hostinfo{
		Hostname:    "router2",
		RoutableIPs: []netip.Prefix{pfx},
	}
	node1.ApprovedRoutes = append(node1.ApprovedRoutes, pfx)
	node2.ApprovedRoutes = append(node2.ApprovedRoutes, pfx)

	online := true
	node1.IsOnline = &online
	node2.IsOnline = &online

	store := NewNodeStore(
		types.Nodes{&node1, &node2},
		countingPeersFunc,
		TestBatchSize,
		TestBatchTimeout,
	)
	store.Start()

	defer store.Stop()

	primary, ok := store.PrimaryRouteFor(pfx)
	require.True(t, ok)
	require.Equal(t, types.NodeID(1), primary)

	peersCalls.Store(0) // ignore initial snapshot build

	// Healthy -> healthy (no-op): no election, no relation rebuild.
	_, ok = store.UpdateNode(1, func(n *types.Node) {
		// Simulate BatchSetNodeHealth setter semantics with the same
		// stored value. healthSetter(healthy=true) sets Unhealthy=false;
		// node already has Unhealthy=false.
		healthSetter(HealthVerdict{Healthy: true})(n)
	})
	require.True(t, ok)

	// Healthy -> unhealthy (real transition): election must run, but
	// relation must NOT be recomputed (Unhealthy is election-relevant,
	// not relation-relevant).
	_, ok = store.UpdateNode(1, healthSetter(HealthVerdict{}))
	require.True(t, ok)
	primary, ok = store.PrimaryRouteFor(pfx)
	require.True(t, ok)
	require.Equal(t, types.NodeID(2), primary)

	// Unhealthy -> unhealthy (no-op): no relation rebuild.
	_, ok = store.UpdateNode(1, healthSetter(HealthVerdict{}))
	require.True(t, ok)

	require.Equal(
		t,
		int64(0),
		peersCalls.Load(),
		"no health-only write may recompute the peer map; got %d recomputations",
		peersCalls.Load(),
	)
}

// TestPrimaryRoutesForNodeSorted checks a router's primaries come back in
// a stable order: they render into its self node, which the mapper resends
// whenever it differs from what the node holds (issue #3502).
func TestPrimaryRoutesForNodeSorted(t *testing.T) {
	node := createTestNode(1, 1, "user1", "router")

	prefixes := make([]netip.Prefix, 0, 8)
	for i := range 8 {
		prefixes = append(
			prefixes,
			netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16),
		)
	}

	node.Hostinfo = &tailcfg.Hostinfo{Hostname: "router", RoutableIPs: prefixes}
	node.ApprovedRoutes = prefixes
	node.IsOnline = new(true)

	store := NewNodeStore(
		types.Nodes{&node},
		allowAllPeersFunc,
		TestBatchSize,
		TestBatchTimeout,
	)

	for range 20 {
		require.Equal(t, prefixes, store.PrimaryRoutesForNode(1))
	}
}

func BenchmarkSnapshotPayloadDense(b *testing.B) {
	const nodeCount = 500

	nodes := make(map[types.NodeID]types.Node, nodeCount)
	for i := 1; i <= nodeCount; i++ {
		//nolint:gosec // bounded benchmark node count
		id := types.NodeID(i)
		//nolint:gosec // bounded benchmark node count
		nodes[id] = createTestNode(id, uint(i), "user", "node")
	}

	initial := snapshotFromNodes(nodes, allowAllPeersFunc, nil, false, false)
	n := nodes[1]
	n.LastSeen = new(time.Now())
	nodes[1] = n

	b.Run("reuse-peer-adjacency", func(b *testing.B) {
		previous := initial

		b.ReportAllocs()
		b.ResetTimer()

		for b.Loop() {
			next := snapshotFromNodes(nodes, allowAllPeersFunc, previous, true, true)
			previous = next
		}
	})

	b.Run("rebuild-peer-adjacency", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()

		for b.Loop() {
			snapshotFromNodes(nodes, allowAllPeersFunc, nil, false, false)
		}
	})
}

// TestRebuildPeerMapsAfterStopReturns ensures a rebuild requested after the
// writer has exited does not block the caller forever.
func TestRebuildPeerMapsAfterStopReturns(t *testing.T) {
	node := createTestNode(1, 1, "user1", "node1")
	store := NewNodeStore(
		types.Nodes{&node},
		allowAllPeersFunc,
		TestBatchSize,
		TestBatchTimeout,
	)
	store.Start()
	store.Stop()

	done := make(chan struct{})

	go func() {
		store.RebuildPeerMaps()
		close(done)
	}()

	require.Eventually(t, func() bool {
		select {
		case <-done:
			return true
		default:
			return false
		}
	}, 5*time.Second, 10*time.Millisecond, "RebuildPeerMaps hung after Stop")
}

// TestUpdateNodeRecomputesPeersOnlyForRelationInputs pins which fields make a
// write recompute peer adjacency: only inputs read by the policy require
// a peer-map rebuild.
func TestUpdateNodeRecomputesPeersOnlyForRelationInputs(t *testing.T) {
	subnet := netip.MustParsePrefix("10.77.0.0/24")

	tests := []struct {
		name          string
		mutate        func(*types.Node)
		wantRecompute bool
	}{
		{
			name:   "last seen",
			mutate: func(n *types.Node) { n.LastSeen = new(time.Now()) },
		},
		{
			name:   "node key",
			mutate: func(n *types.Node) { n.NodeKey = key.NewNode().Public() },
		},
		{
			name:   "expiry",
			mutate: func(n *types.Node) { n.Expiry = new(time.Now()) },
		},
		{
			name:   "online",
			mutate: func(n *types.Node) { n.IsOnline = new(true) },
		},
		{
			name:   "unhealthy",
			mutate: func(n *types.Node) { n.Unhealthy = true },
		},
		{
			name: "endpoints",
			mutate: func(n *types.Node) {
				n.Endpoints = []netip.AddrPort{
					netip.MustParseAddrPort("203.0.113.1:41641"),
				}
			},
		},
		{
			name:          "tags",
			mutate:        func(n *types.Node) { n.Tags = []string{"tag:x"} },
			wantRecompute: true,
		},
		{
			name: "ipv4",
			mutate: func(n *types.Node) {
				ip := netip.MustParseAddr("100.64.9.9")
				n.IPv4 = &ip
			},
			wantRecompute: true,
		},
		{
			name: "announced route",
			mutate: func(n *types.Node) {
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{subnet}}
			},
		},
		{
			name: "announced and approved route",
			mutate: func(n *types.Node) {
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{subnet}}
				n.ApprovedRoutes = []netip.Prefix{subnet}
			},
			wantRecompute: true,
		},
		{
			name:          "user association",
			mutate:        func(n *types.Node) { n.User = nil },
			wantRecompute: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var peersCalls atomic.Int64

			countingPeersFunc := func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
				peersCalls.Add(1)

				return allowAllPeersFunc(nodes)
			}

			node1 := createTestNode(1, 1, "user1", "node1")
			node2 := createTestNode(2, 2, "user2", "node2")

			store := NewNodeStore(
				types.Nodes{&node1, &node2},
				countingPeersFunc,
				TestBatchSize,
				TestBatchTimeout,
			)
			store.Start()

			defer store.Stop()

			peersCalls.Store(0)

			_, ok := store.UpdateNode(1, tt.mutate)
			require.True(t, ok)

			var want int64
			if tt.wantRecompute {
				want = 1
			}

			require.Equal(t, want, peersCalls.Load())
		})
	}
}

// TestUpdateNodeDiff proves the update returns the node the writer replaced
// alongside the result, and an invalid before for a missing node.
func TestUpdateNodeDiff(t *testing.T) {
	node := createTestNode(1, 1, "user1", "node1")
	oldKey := node.NodeKey

	store := NewNodeStore(
		types.Nodes{&node},
		allowAllPeersFunc,
		TestBatchSize,
		TestBatchTimeout,
	)
	store.Start()

	defer store.Stop()

	newKey := key.NewNode().Public()
	before, after, ok := store.UpdateNodeDiff(
		1,
		func(n *types.Node) { n.NodeKey = newKey },
	)
	require.True(t, ok)
	assert.Equal(t, oldKey, before.NodeKey())
	assert.Equal(t, newKey, after.NodeKey())

	before, _, ok = store.UpdateNodeDiff(99, func(*types.Node) {})
	assert.False(t, ok)
	assert.False(t, before.Valid())
}

func TestUpdateNodeDiffSharesUnchangedRoutes(t *testing.T) {
	node := createTestNode(1, 1, "user1", "node1")
	peer := createTestNode(2, 2, "user2", "node2")
	announced := make([]netip.Prefix, 2048)

	ip := netip.MustParseAddr("10.0.0.0")
	for i := range announced {
		announced[i] = netip.PrefixFrom(ip, 32)
		ip = ip.Next()
	}

	node.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: announced}
	node.ApprovedRoutes = []netip.Prefix{announced[0]}
	lastSeen := time.Now().Add(-time.Minute)
	node.LastSeen = &lastSeen

	var peerBuilds atomic.Int64

	store := NewNodeStore(types.Nodes{&node, &peer},
		func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
			peerBuilds.Add(1)

			return allowAllPeersFunc(nodes)
		}, TestBatchSize, TestBatchTimeout)
	store.Start()

	defer store.Stop()

	peerBuilds.Store(0)

	published := store.data.Load()
	now := time.Now()
	before, after, ok := store.UpdateNodeDiff(1, func(n *types.Node) {
		n.LastSeen = &now
	})
	require.True(t, ok)
	assert.Equal(
		t,
		before.AnnouncedRoutes().MapKey(),
		after.AnnouncedRoutes().MapKey(),
	)
	assert.Equal(
		t,
		views.SliceOf(published.nodesByID[1].Hostinfo.RoutableIPs).MapKey(),
		after.AnnouncedRoutes().MapKey(),
	)
	assert.Equal(
		t,
		lastSeen,
		before.LastSeen().Get(),
	)
	assert.Equal(
		t,
		lastSeen,
		*published.nodesByID[1].LastSeen,
	)
	assert.Equal(
		t,
		now,
		after.LastSeen().Get(),
	)
	assert.Zero(t, peerBuilds.Load())
	assert.Same(t, &published.peersByNode[1][0], &store.data.Load().peersByNode[1][0])
	assert.Equal(t, now, store.ListPeers(2).At(0).LastSeen().Get())
}

// TestListPeersExcludesSelf proves a node is never returned among its own
// peers, on both the snapshot path and the explicit peer-ID path.
//
// The explicit path is reached for incremental updates, where the caller
// passes the IDs named by a change batch — a batch that may include the
// recipient. Without the exclusion the recipient reaches the mapper as one of
// its own peers, is emitted in [tailcfg.MapResponse.PeersChanged], and the
// Tailscale client merges it into its peer map next to the self node.
func TestListPeersExcludesSelf(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("peer-user")
	nodes := database.CreateRegisteredNodesForTest(user, 3, "peer-node")
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	allIDs := make([]types.NodeID, 0, len(nodes))
	for _, n := range nodes {
		allIDs = append(allIDs, n.ID)
	}

	for _, self := range allIDs {
		t.Run(self.String(), func(t *testing.T) {
			snapshot := s.ListPeers(self)
			for _, peer := range snapshot.All() {
				require.NotEqual(
					t,
					self,
					peer.ID(),
					"node listed in its own snapshot peers",
				)
			}

			// Every node named, the recipient included.
			named := s.ListPeers(self, allIDs...)
			require.Equal(
				t,
				len(allIDs)-1,
				named.Len(),
				"self must be dropped, every other named node kept",
			)

			for _, peer := range named.All() {
				require.NotEqual(t, self, peer.ID(), "node listed in its own named peers")
			}

			// Naming only the recipient yields nothing.
			require.Zero(
				t,
				s.ListPeers(self, self).Len(),
				"naming only self must yield no peers",
			)
		})
	}
}

// fatalfer is the subset of *testing.T / *testing.B / *rapid.T that the
// NodeStore-against-policy helpers need, so property tests and
// benchmarks can share them.
type fatalfer interface {
	Fatalf(format string, args ...any)
}

// nodeStoreWithPolicy builds a [NodeStore] whose [PeersFunc] runs a real
// [policyv2.PolicyManager], mirroring how [State] wires the two together.
func nodeStoreWithPolicy(
	t fatalfer,
	pol string,
	users []types.User,
	nodes types.Nodes,
) (*NodeStore, *policyv2.PolicyManager) {
	pm, err := policyv2.NewPolicyManager([]byte(pol), users, nodes.ViewSlice())
	if err != nil {
		t.Fatalf("policy: %v", err)
	}

	store := NewNodeStore(nodes, policyPeersFunc(pm), TestBatchSize, TestBatchTimeout)
	store.Start()

	return store, pm
}

// syncPolicy does what [State.updatePolicyManagerNodes] does after a
// NodeStore write: feed the policy manager the current nodes, and rebuild
// the peer maps only if it reports a policy-affecting change.
func syncPolicy(t fatalfer, store *NodeStore, pm *policyv2.PolicyManager) {
	changed, err := pm.SetNodes(store.ListNodes())
	if err != nil {
		t.Fatalf("SetNodes: %v", err)
	}

	if changed {
		store.RebuildPeerMaps()
	}
}

// checkAdjacencyMatchesFullBuild compares the NodeStore's current
// adjacency — however it got there, including the reused-from-previous-
// snapshot path taken for payload-only writes — against
// [policyv2.PolicyManager.BuildPeerMap] from a fresh policy manager over
// the same nodes. The fresh manager keeps the oracle independent of the
// one the NodeStore writer updates. Divergence means the store served
// stale adjacency.
func checkAdjacencyMatchesFullBuild(
	t fatalfer,
	store *NodeStore,
	pol string,
	users []types.User,
) {
	snap := store.data.Load()
	nodes := views.SliceOf(snap.allNodes)

	fresh, err := policyv2.NewPolicyManager([]byte(pol), users, nodes)
	if err != nil {
		t.Fatalf("fresh policy: %v", err)
	}

	approved := slices.DeleteFunc(
		slices.Clone(snap.allNodes),
		func(n types.NodeView) bool { return !n.Approved() },
	)
	want := fresh.BuildPeerMap(views.SliceOf(approved))

	for id := range snap.nodesByID {
		got := slices.Sorted(slices.Values(snap.peersByNode[id]))

		exp := slices.Sorted(slices.Values(want[id]))
		if !slices.Equal(got, exp) {
			t.Fatalf("node %d: adjacency %v, full build %v", id, got, exp)
		}
	}
}

// Policy shapes shared by TestRapidNodeStoreAdjacencyMatchesFullBuild and the
// NodeStore write benchmarks below: a global ACL, autogroup:self, and a
// via grant. hscontrol/policy/v2/policy_test.go keeps its own copy since
// test packages can't share one.
const (
	policyGlobal = `{
		"groups": {"group:a": ["u1@"]},
		"tagOwners": {"tag:srv": ["u1@"]},
		"acls": [
			{"action": "accept", "src": ["group:a"], "dst": ["tag:srv:*"]},
			{"action": "accept", "src": ["u2@"], "dst": ["10.33.0.0/24:*"]}
		]}`

	policyAutogroupSelf = `{
		"acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}]}`

	policyVia = `{
		"tagOwners": {"tag:router": ["u1@"]},
		"grants": [{"src": ["u2@"], "dst": ["10.33.0.0/24"], "ip": ["*"], "via": ["tag:router"]}]}`
)

// TestRapidNodeStoreAdjacencyMatchesFullBuild drives random node mutations
// through a real [NodeStore] wired to a real [policyv2.PolicyManager] and
// checks, after every step, that the resulting adjacency — including
// whatever [NodeStore] served from its reused-peers path — matches a
// fresh [policyv2.PolicyManager.BuildPeerMap] over the same nodes. This is
// the safety net for later NodeStore/policy changes: divergence here is a
// real bug in the shipped reuse path.
func TestRapidNodeStoreAdjacencyMatchesFullBuild(t *testing.T) {
	users := []types.User{
		{ID: 1, Name: "u1"},
		{ID: 2, Name: "u2"},
	}
	subnet := netip.MustParsePrefix("10.33.0.0/24")

	for _, tc := range []struct {
		name string
		pol  string
	}{
		{name: "global", pol: policyGlobal},
		{name: "autogroup-self", pol: policyAutogroupSelf},
		{name: "via", pol: policyVia},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rapid.Check(t, func(rt *rapid.T) {
				nodes := make(types.Nodes, 0, 6)

				for i := 1; i <= 6; i++ {
					n := createTestNode(
						types.NodeID(i),
						uint(1+i%2),
						fmt.Sprintf("u%d", 1+i%2),
						fmt.Sprintf("n%d", i),
					)
					ip4 := netip.AddrFrom4([4]byte{100, 64, 0, byte(i)})
					n.IPv4 = &ip4
					n.IPv6 = nil
					n.User = &users[i%2]
					nodes = append(nodes, &n)
				}

				store, pm := nodeStoreWithPolicy(rt, tc.pol, users, nodes)
				defer store.Stop()

				steps := rapid.IntRange(1, 20).Draw(rt, "steps")
				for range steps {
					//nolint:gosec // safe conversion in test
					id := types.NodeID(rapid.IntRange(1, 6).Draw(rt, "id"))
					switch rapid.IntRange(0, 6).Draw(rt, "op") {
					case 0: // payload only
						store.UpdateNode(
							id,
							func(n *types.Node) { n.LastSeen = new(time.Now()) },
						)
					case 1: // tag
						tag := rapid.SampledFrom([]string{"tag:srv", "tag:router"}).
							Draw(rt, "tag")

						store.UpdateNode(id, func(n *types.Node) {
							n.Tags = []string{tag}
							n.UserID, n.User = nil, nil
						})
					case 2: // announce + approve subnet
						store.UpdateNode(id, func(n *types.Node) {
							n.Hostinfo = &tailcfg.Hostinfo{
								RoutableIPs: []netip.Prefix{subnet},
							}
							n.ApprovedRoutes = []netip.Prefix{subnet}
						})
					case 3: // drop routes
						store.UpdateNode(
							id,
							func(n *types.Node) { n.ApprovedRoutes = nil },
						)
					case 4: // online flip
						store.UpdateNode(
							id,
							func(n *types.Node) { n.IsOnline = new(!n.Online()) },
						)
					case 5: // endpoint
						store.UpdateNode(id, func(n *types.Node) {
							n.Endpoints = []netip.AddrPort{
								netip.MustParseAddrPort("192.0.2.1:41641"),
							}
						})
					case 6:
						store.UpdateNode(
							id,
							func(n *types.Node) { n.Approved = !n.Approved },
						)
					}

					// Check before syncPolicy: the write's own snapshot must
					// already be right, both on the reuse path (updateChanges
					// said payload-only) and on the recompute path (the
					// peersFunc refreshed pm before building). Checking only
					// after syncPolicy would let either mistake hide behind a
					// RebuildPeerMaps.
					checkAdjacencyMatchesFullBuild(rt, store, tc.pol, users)

					syncPolicy(rt, store, pm)
					checkAdjacencyMatchesFullBuild(rt, store, tc.pol, users)
				}
			})
		})
	}
}

// nodeFieldImpact classifies what NodeStore work a change to each
// exported types.Node field requires:
//   - "relation": policy (hscontrol/policy/v2) or BuildPeerMap reads it,
//     so a write must recompute peer adjacency.
//   - "election": affects route election (online/health) but not who
//     sees whom.
//   - "payload": neither; a write can reuse the previous peer adjacency.
//
// A field missing here fails TestUpdateChangesCoversEveryNodeField:
// classify it, and if it is a relation input, teach HasPolicyChange
// about it before updateChanges can let NodeStore reuse peer adjacency
// across the write.
var nodeFieldImpact = map[string]string{
	"ID":                 "relation",
	"IPv4":               "relation",
	"IPv6":               "relation",
	"UserID":             "relation",
	"User":               "relation",
	"Tags":               "relation",
	"ApprovedRoutes":     "relation",
	"Hostinfo":           "relation",
	"Approved":           "relation",
	"AutoApprovedRoutes": "payload",
	"IsOnline":           "election",
	"Unhealthy":          "election",
	"MachineKey":         "payload",
	"NodeKey":            "payload",
	"DiscoKey":           "payload",
	"Endpoints":          "payload",
	"Hostname":           "payload",
	"GivenName":          "payload",
	"LastControlAddress": "payload",
	"RegisterMethod":     "payload",
	"AuthKeyID":          "payload",
	"AuthKey":            "payload",
	"CreatedByUserID":    "payload",
	"Ephemeral":          "payload",
	"Expiry":             "election",
	"KeyExpiryDisabled":  "election",
	"LastSeen":           "payload",
	"CreatedAt":          "payload",
	"UpdatedAt":          "payload",
	"DeletedAt":          "payload",
	"ActiveSessions":     "payload",
	"SessionEpoch":       "payload",
	"SessionStart":       "election",
	"CapVer":             "payload",
}

// TestUpdateChangesCoversEveryNodeField guards against a new types.Node
// field going unclassified in nodeFieldImpact. An unclassified field
// means nobody has decided whether updateChanges needs to know about
// it, which is exactly how a relation input goes silently unrebuilt.
func TestUpdateChangesCoversEveryNodeField(t *testing.T) {
	typ := reflect.TypeFor[types.Node]()
	for f := range typ.Fields() {
		if !f.IsExported() {
			continue
		}

		if _, ok := nodeFieldImpact[f.Name]; !ok {
			t.Errorf("types.Node.%s is not classified in nodeFieldImpact", f.Name)
		}
	}
}

// TestUpdateChangesReportsRelationFields pins what updateChanges reports
// for a mutation to each relation/election field in nodeFieldImpact,
// against a real pre/post pair rather than the classification map alone.
func TestUpdateChangesReportsRelationFields(t *testing.T) {
	pfx := netip.MustParsePrefix("10.44.0.0/24")
	ip := netip.MustParseAddr("100.64.9.9")

	tests := []struct {
		name         string
		mutate       func(*types.Node)
		wantRelation bool
		wantElection bool
	}{
		{
			name:         "ipv4",
			mutate:       func(n *types.Node) { n.IPv4 = &ip },
			wantRelation: true,
			wantElection: true,
		},
		{
			name:         "tags",
			mutate:       func(n *types.Node) { n.Tags = []string{"tag:x"}; n.UserID, n.User = nil, nil },
			wantRelation: true,
			wantElection: true,
		},
		{
			name:         "user",
			mutate:       func(n *types.Node) { n.UserID = new(uint(99)) },
			wantRelation: true,
			wantElection: true,
		},
		{
			name: "approved route",
			mutate: func(n *types.Node) {
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{pfx}}
				n.ApprovedRoutes = []netip.Prefix{pfx}
			},
			wantRelation: true,
			wantElection: true,
		},
		{
			// Policy reads served routes; a later approval triggers its own rebuild.
			name: "announced but not approved route",
			mutate: func(n *types.Node) {
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{pfx}}
			},
		},
		{
			name:         "online",
			mutate:       func(n *types.Node) { n.IsOnline = new(true) },
			wantElection: true,
		},
		{
			name:         "unhealthy",
			mutate:       func(n *types.Node) { n.Unhealthy = true },
			wantElection: true,
		},
		{
			name:         "expiry",
			mutate:       func(n *types.Node) { n.Expiry = new(time.Now().Add(-time.Minute)) },
			wantElection: true,
		},
		{
			name:         "session start",
			mutate:       func(n *types.Node) { n.SessionStart = time.Now() },
			wantElection: true,
		},
		{
			name:   "endpoint",
			mutate: func(n *types.Node) { n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1")} },
		},
		{
			name:   "lastseen",
			mutate: func(n *types.Node) { n.LastSeen = new(time.Now()) },
		},
		{
			name:   "last control address",
			mutate: func(n *types.Node) { n.LastControlAddress = new(netip.MustParseAddr("203.0.113.10")) },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pre := createTestNode(1, 1, "u", "n")
			post := *pre.Clone()
			tt.mutate(&post)

			relation, election := updateChanges(&pre, &post)
			require.Equal(t, tt.wantRelation, relation, "relation")
			require.Equal(t, tt.wantElection, election, "election")
		})
	}
}

// benchNodes builds n nodes spread across 10 users for
// BenchmarkNodeStoreWrite: ~10% tagged tag:srv, ~5% carrying an
// approved and announced 10.x.0.0/24 route, each with a unique IPv4.
// hscontrol/policy/v2/policy_test.go keeps its own copy since test
// packages can't share one.
func benchNodes(n int) ([]types.User, types.Nodes) {
	users := make([]types.User, 10)
	for i := range users {
		users[i] = types.User{ID: uint(i + 1), Name: fmt.Sprintf("u%d", i+1)}
	}

	nodes := make(types.Nodes, 0, n)
	for i := range n {
		u := users[i%len(users)]
		nd := createTestNode(types.NodeID(i+1), u.ID, u.Name, fmt.Sprintf("n%d", i+1))

		//nolint:gosec
		ip := netip.AddrFrom4([4]byte{100, 64, byte(i / 256), byte(i % 256)})
		nd.IPv4, nd.IPv6 = &ip, nil

		if i%10 == 0 {
			nd.Tags = []string{"tag:srv"}
		} else {
			nd.User = &u
		}

		if i%20 == 0 {
			//nolint:gosec
			subnet := netip.PrefixFrom(
				netip.AddrFrom4([4]byte{10, byte((i / 20) % 256), 0, 0}),
				24,
			)
			nd.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{subnet}}
			nd.ApprovedRoutes = []netip.Prefix{subnet}
		}

		nodes = append(nodes, &nd)
	}

	return users, nodes
}

// BenchmarkNodeStoreWrite drives one UpdateNode of the named kind
// followed by syncPolicy against a started NodeStore wired to a real
// PolicyManager, over a realistic node count. peer-builds/op counts
// calls into the wrapped peersFunc, the baseline later NodeStore
// write-path changes are compared against: a payload-only write
// (lastseen) should cost far fewer builds than a relation-changing one
// (route, tag).
func BenchmarkNodeStoreWrite(b *testing.B) {
	for _, kind := range []struct {
		name      string
		announced int
		mutate    func(i int, n *types.Node)
	}{
		{
			name: "lastseen",
			mutate: func(_ int, n *types.Node) {
				n.LastSeen = new(time.Now())
			},
		},
		{
			name:      "lastseen-many-routes",
			announced: 4096,
			mutate: func(_ int, n *types.Node) {
				n.LastSeen = new(time.Now())
			},
		},
		{
			name: "route",
			mutate: func(i int, n *types.Node) {
				//nolint:gosec
				subnet := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(200 + i%50), 0, 0}), 24)
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{subnet}}
				n.ApprovedRoutes = []netip.Prefix{subnet}
			},
		},
		{
			name: "tag",
			mutate: func(i int, n *types.Node) {
				tag := "tag:srv"
				if i%2 == 0 {
					tag = "tag:web"
				}

				n.Tags = []string{tag}
				n.UserID, n.User = nil, nil
			},
		},
	} {
		users, nodes := benchNodes(617)
		if kind.announced > 0 {
			nodes[0].Hostinfo.RoutableIPs = make([]netip.Prefix, kind.announced)

			ip := netip.MustParseAddr("10.0.0.0")
			for i := range kind.announced {
				nodes[0].Hostinfo.RoutableIPs[i] = netip.PrefixFrom(ip, 32)
				ip = ip.Next()
			}
		}

		b.Run(fmt.Sprintf("%s/n=%d", kind.name, len(nodes)), func(b *testing.B) {
			var calls atomic.Int64

			pm, err := policyv2.NewPolicyManager(
				[]byte(policyGlobal),
				users,
				nodes.ViewSlice(),
			)
			require.NoError(b, err)

			inner := policyPeersFunc(pm)
			peersFunc := func(ns []types.NodeView) map[types.NodeID][]types.NodeID {
				calls.Add(1)

				return inner(ns)
			}

			store := NewNodeStore(nodes, peersFunc, TestBatchSize, TestBatchTimeout)

			store.Start()
			defer store.Stop()

			targetID := nodes[0].ID

			// NewNodeStore's own initial build is setup, not a per-write cost.
			calls.Store(0)

			b.ReportAllocs()

			i := 0
			for b.Loop() {
				i++

				store.UpdateNode(targetID, func(n *types.Node) { kind.mutate(i, n) })
				syncPolicy(b, store, pm)
			}

			b.ReportMetric(float64(calls.Load())/float64(b.N), "peer-builds/op")
		})
	}
}

// countStatePeerBuilds swaps s's NodeStore for one wired the same way
// but counting peersFunc runs, so a test can see how many O(n^2) peer
// builds a State write costs. Call before anything else uses s.
func countStatePeerBuilds(t *testing.T, s *State) *atomic.Int64 {
	t.Helper()

	nodes := make(types.Nodes, 0, s.nodeStore.ListNodes().Len())
	for _, nv := range s.nodeStore.ListNodes().All() {
		nodes = append(nodes, nv.AsStruct())
	}

	s.nodeStore.Stop()

	var calls atomic.Int64

	inner := policyPeersFunc(s.polMan)
	s.nodeStore = NewNodeStore(
		nodes,
		func(ns []types.NodeView) map[types.NodeID][]types.NodeID {
			calls.Add(1)

			return inner(ns)
		},
		TestBatchSize,
		TestBatchTimeout,
	)
	s.nodeStore.Start()

	calls.Store(0)

	return &calls
}

// peerBuildTestPolicy is the policy newPeerBuildTestState installs.
const peerBuildTestPolicy = `{
	"tagOwners": {"tag:a": ["pb-user@"], "tag:b": ["pb-user@"]},
	"acls": [
		{"action": "accept", "src": ["tag:a"], "dst": ["tag:b:*"]},
		{"action": "accept", "src": ["pb-user@"], "dst": ["10.55.0.0/24:*"]}
	]}`

// checkStateAdjacencyMatchesFullBuild is checkAdjacencyMatchesFullBuild
// for a State from newPeerBuildTestState.
func checkStateAdjacencyMatchesFullBuild(t *testing.T, s *State) {
	t.Helper()

	users, err := s.ListAllUsers()
	require.NoError(t, err)

	checkAdjacencyMatchesFullBuild(t, s.nodeStore, peerBuildTestPolicy, users)
}

// newPeerBuildTestState returns a State over three user-owned nodes, the
// first announcing a subnet, under a policy where both a tag and that
// subnet decide who sees whom.
func newPeerBuildTestState(t *testing.T) (*State, []types.NodeID, *atomic.Int64) {
	t.Helper()

	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("pb-user")
	nodes := database.CreateRegisteredNodesForTest(user, 3, "pb-node")
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	_, err = s.SetPolicy([]byte(peerBuildTestPolicy))
	require.NoError(t, err)

	ids := make([]types.NodeID, 0, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.ID)
	}

	_, ok := s.nodeStore.UpdateNode(ids[0], func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{
			RoutableIPs: []netip.Prefix{netip.MustParsePrefix("10.55.0.0/24")},
		}
	})
	require.True(t, ok)

	return s, ids, countStatePeerBuilds(t, s)
}

// TestStatePolicyWriteBuildsPeersOnce pins that a policy-relevant State
// write costs one peer build: the NodeStore writer's own build must
// already use the matchers the written node implies, not the old ones
// followed by a second rebuild once the policy manager catches up.
func TestStatePolicyWriteBuildsPeersOnce(t *testing.T) {
	tests := []struct {
		name  string
		write func(t *testing.T, s *State, id types.NodeID) change.Change
	}{
		{
			name: "tag",
			write: func(t *testing.T, s *State, id types.NodeID) change.Change {
				t.Helper()

				_, c, err := s.SetNodeTags(id, []string{"tag:a"})
				require.NoError(t, err)

				return c
			},
		},
		{
			name: "route",
			write: func(t *testing.T, s *State, id types.NodeID) change.Change {
				t.Helper()

				_, c, err := s.SetApprovedRoutes(
					id,
					[]netip.Prefix{netip.MustParsePrefix("10.55.0.0/24")},
				)
				require.NoError(t, err)

				return c
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, ids, builds := newPeerBuildTestState(t)

			c := tt.write(t, s, ids[0])

			assert.Equal(
				t,
				"policy",
				c.Type(),
				"a policy-relevant write must still report a policy change",
			)
			assert.Equal(
				t,
				int64(1),
				builds.Load(),
				"peer builds for one policy-relevant write",
			)

			checkStateAdjacencyMatchesFullBuild(t, s)
		})
	}
}

// TestStateRefreshDoesNotMovePolicyBack replays a writer that has already
// moved the policy manager to the batch it is building, a snapshot not yet
// published, when a caller whose write landed earlier refreshes the policy
// from the published one. The caller must not move the policy manager back:
// that recompiles, and the peer map rebuild it forces recompiles forward
// again, so under churn every write paid for three compiles.
func TestStateRefreshDoesNotMovePolicyBack(t *testing.T) {
	s, ids, builds := newPeerBuildTestState(t)

	genBefore := s.polMan.NodesGeneration()

	_, ok := s.nodeStore.UpdateNode(
		ids[1],
		func(n *types.Node) { n.Tags = []string{"tag:a"} },
	)
	require.True(t, ok)

	// The next batch, built but not yet published.
	ahead := make(types.Nodes, 0, s.nodeStore.ListNodes().Len())
	for _, nv := range s.nodeStore.ListNodes().All() {
		ahead = append(ahead, nv.AsStruct())
	}

	for _, n := range ahead {
		if n.ID == ids[2] {
			n.Tags = []string{"tag:b"}
		}
	}

	changed, err := s.polMan.SetNodes(ahead.ViewSlice())
	require.NoError(t, err)
	require.True(t, changed, "test sanity: the batch in flight moves the policy")

	genAhead := s.polMan.NodesGeneration()

	builds.Store(0)

	c, err := s.updatePolicyManagerNodes(genBefore)
	require.NoError(t, err)

	assert.Equal(
		t,
		"policy",
		c.Type(),
		"the caller's write still moved the policy",
	)
	assert.Equal(
		t,
		genAhead,
		s.polMan.NodesGeneration(),
		"the caller's refresh must not recompile",
	)
	assert.Equal(
		t,
		int64(0),
		builds.Load(),
		"the caller's refresh must not force a peer map rebuild",
	)
}

// TestStateConcurrentTagWritesEachReportPolicyChange runs two SetNodeTags
// on different nodes at once. The NodeStore may apply both in one batch,
// so the policy manager sees both tags in a single SetNodes; each caller
// must still report a policy change for its own write, and adjacency
// must end up matching a full build. A report from only one of them could
// be sent before the other's snapshot is published.
func TestStateConcurrentTagWritesEachReportPolicyChange(t *testing.T) {
	s, ids, _ := newPeerBuildTestState(t)

	tags := [2]string{"tag:a", "tag:b"}

	for round := range 20 {
		var (
			wg      sync.WaitGroup
			changes [2]change.Change
			errs    [2]error
		)

		for i := range 2 {
			wg.Go(func() {
				tag := tags[(i+round)%2]
				_, changes[i], errs[i] = s.SetNodeTags(ids[1+i], []string{tag})
			})
		}

		wg.Wait()

		for i := range 2 {
			require.NoError(t, errs[i])
			require.True(
				t,
				changes[i].RequiresRuntimePeerComputation,
				"round %d writer %d: %s must report a policy change",
				round,
				i,
				changes[i].Type(),
			)
			require.Equal(
				t,
				ids[1+i],
				changes[i].OriginNode,
				"round %d writer %d",
				round,
				i,
			)
		}

		checkStateAdjacencyMatchesFullBuild(t, s)
	}
}

// TestPolicyWriteReportsAfterPublish holds the NodeStore writer between the
// policy manager's SetNodes and the snapshot swap, and lets another caller
// report in that window. The writer's own caller must still report a policy
// change: one reported in the window is computed against the old snapshot,
// so peers would keep the adjacency the write replaced.
func TestPolicyWriteReportsAfterPublish(t *testing.T) {
	s, ids, _ := newPeerBuildTestState(t)

	nodes := make(types.Nodes, 0, s.nodeStore.ListNodes().Len())
	for _, nv := range s.nodeStore.ListNodes().All() {
		nodes = append(nodes, nv.AsStruct())
	}

	s.nodeStore.Stop()

	var (
		armed   atomic.Bool
		reached = make(chan struct{})
		release = make(chan struct{})
	)

	inner := policyPeersFunc(s.polMan)
	s.nodeStore = NewNodeStore(
		nodes,
		func(ns []types.NodeView) map[types.NodeID][]types.NodeID {
			if armed.CompareAndSwap(true, false) {
				_, err := s.polMan.SetNodes(views.SliceOf(ns))
				assert.NoError(t, err)
				close(reached)
				<-release
			}

			return inner(ns)
		},
		TestBatchSize,
		TestBatchTimeout,
	)
	s.nodeStore.Start()

	other := s.polMan.NodesGeneration()

	armed.Store(true)

	var (
		wg   sync.WaitGroup
		tagC change.Change
		err  error
	)

	wg.Go(func() {
		_, tagC, err = s.SetNodeTags(ids[1], []string{"tag:a"})
	})

	<-reached

	published, ok := s.GetNodeByID(ids[1])
	require.True(t, ok)
	require.False(t, published.IsTagged(), "the tag must not be published yet")

	otherC := s.policyChangeSince(other)

	close(release)
	wg.Wait()

	require.NoError(t, err)
	assert.True(
		t,
		otherC.IncludePolicy,
		"a caller whose window saw the move may report it early",
	)
	assert.True(
		t,
		tagC.IncludePolicy,
		"the writer must report the policy change once its snapshot is published",
	)
	assert.Equal(t, ids[1], tagC.OriginNode)
}

// TestBackfillNodeIPsReportsPolicyChange pins that assigning a missing
// address reports a policy change: the address is a policy input, and
// without the change clients only learned it from whichever unrelated
// write next refreshed the policy.
func TestBackfillNodeIPsReportsPolicyChange(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("bf-user")
	nodes := database.CreateRegisteredNodesForTest(user, 2, "bf-node")
	require.NoError(
		t,
		database.DB.Model(&types.Node{}).
			Where("id = ?", nodes[0].ID).
			Update("ipv4", nil).
			Error,
	)
	// Backfill copies the stored Hostinfo, which a registered client always has.
	require.NoError(
		t,
		database.DB.Model(&types.Node{}).Where("1 = 1").Update("host_info", "{}").Error,
	)
	require.NoError(
		t,
		database.Close(),
	)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	backfilled, cs, err := s.BackfillNodeIPs()
	require.NoError(t, err)
	require.NotEmpty(t, backfilled)
	assert.True(
		t,
		slices.ContainsFunc(cs, change.Change.IsBroadcastPolicyChange),
		"backfill must report a policy change: %v",
		cs,
	)
}

// TestPolicyCachesSurviveOldViewDuringBuild covers the window between the
// writer's SetNodes and the snapshot swap: a mapper still holding the
// written node's old view can ask for its filter or SSH policy then. The
// answer for that old view must not be cached under the node's ID, or
// the node keeps it after the swap, since nothing invalidates it again.
func TestPolicyCachesSurviveOldViewDuringBuild(t *testing.T) {
	users := []types.User{{ID: 1, Name: "u1"}, {ID: 2, Name: "u2"}}
	subnet := netip.MustParsePrefix("10.33.0.0/24")

	pol := `{
		"tagOwners": {"tag:srv": ["u1@"]},
		"acls": [{"action": "accept", "src": ["u2@"], "dst": ["10.33.0.0/24:*"]}],
		"ssh": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self"], "users": ["root"]}]
	}`

	tests := []struct {
		name   string
		mutate func(n *types.Node)
		// probe reports a property of node 1's cached artefact that the
		// write flips from !want to want. It takes no *testing.T because it
		// also runs on the NodeStore writer, where FailNow would hang.
		probe func(pm *policyv2.PolicyManager, view types.NodeView) (bool, error)
		want  bool
	}{
		{
			name: "filter after route approval",
			mutate: func(n *types.Node) {
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{subnet}}
				n.ApprovedRoutes = []netip.Prefix{subnet}
			},
			probe: func(pm *policyv2.PolicyManager, view types.NodeView) (bool, error) {
				rules, err := pm.FilterForNode(view)
				if err != nil {
					return false, err
				}

				for _, r := range rules {
					for _, d := range r.DstPorts {
						if d.IP == subnet.String() {
							return true, nil
						}
					}
				}

				return false, nil
			},
			want: true,
		},
		{
			// A tagged node is outside autogroup:self, so tagging it must
			// drop its SSH rules.
			name: "ssh after tagging",
			mutate: func(n *types.Node) {
				n.Tags = []string{"tag:srv"}
				n.UserID, n.User = nil, nil
			},
			probe: func(pm *policyv2.PolicyManager, view types.NodeView) (bool, error) {
				sshPol, err := pm.SSHPolicy("", view)
				if err != nil {
					return false, err
				}

				return sshPol != nil && len(sshPol.Rules) > 0, nil
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Node 3 shares node 1's user so autogroup:self has a source
			// for node 1 once node 1 itself is tagged away.
			owners := []int{0, 1, 0}
			nodes := make(types.Nodes, 0, len(owners))

			for i, o := range owners {
				id := i + 1
				//nolint:gosec
				n := createTestNode(
					types.NodeID(id),
					users[o].ID,
					users[o].Name,
					fmt.Sprintf("n%d", id),
				)
				//nolint:gosec
				ip4 := netip.AddrFrom4([4]byte{100, 64, 0, byte(id)})
				n.IPv4, n.IPv6 = &ip4, nil
				n.User = &users[o]
				nodes = append(nodes, &n)
			}

			pm, err := policyv2.NewPolicyManager([]byte(pol), users, nodes.ViewSlice())
			require.NoError(t, err)

			var (
				oldView  atomic.Pointer[types.NodeView]
				buildErr atomic.Pointer[error]
			)

			inner := policyPeersFunc(pm)
			store := NewNodeStore(
				nodes,
				func(ns []types.NodeView) map[types.NodeID][]types.NodeID {
					// Stand in for a mapper that read the snapshot just before
					// this write and asks between SetNodes and the swap.
					if v := oldView.Load(); v != nil {
						_, err := pm.SetNodes(views.SliceOf(ns))
						if err == nil {
							_, err = tt.probe(pm, *v)
						}

						if err != nil {
							buildErr.CompareAndSwap(nil, &err)
						}
					}

					return inner(ns)
				},
				TestBatchSize,
				TestBatchTimeout,
			)
			store.Start()

			defer store.Stop()

			before, ok := store.GetNode(1)
			require.True(t, ok)

			got, err := tt.probe(pm, before)
			require.NoError(t, err)
			require.NotEqual(
				t,
				tt.want,
				got,
				"precondition: the write must flip the probed artefact",
			)

			oldView.Store(&before)

			after, ok := store.UpdateNode(1, tt.mutate)
			require.True(t, ok)
			oldView.Store(nil)

			if e := buildErr.Load(); e != nil {
				require.NoError(t, *e, "probe during peer map build")
			}

			got, err = tt.probe(pm, after)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got, "cached artefact must reflect the written node")
		})
	}
}

// nodeKeyIndexMismatch describes where snap's NodeKey index disagrees with its
// node list, or returns "" when every listed node, and nothing else, is indexed.
func nodeKeyIndexMismatch(snap *Snapshot) string {
	if len(snap.nodesByNodeKey) != len(snap.allNodes) {
		return fmt.Sprintf(
			"index holds %d keys, list holds %d nodes",
			len(snap.nodesByNodeKey),
			len(snap.allNodes),
		)
	}

	for _, nv := range snap.allNodes {
		// A missing key yields the zero view, whose ID() panics.
		got, ok := snap.nodesByNodeKey[nv.NodeKey()]
		if !ok {
			return fmt.Sprintf("node %d: key not indexed", nv.ID())
		}

		if got.ID() != nv.ID() {
			return fmt.Sprintf("node %d: key indexed to node %d", nv.ID(), got.ID())
		}
	}

	return ""
}

// TestNodeStoreNodeKeyIndexMatchesNodes pins the index DERP admission reads:
// every published snapshot indexes exactly its listed nodes' keys, and a key
// rotated away or deleted stops resolving, also on writes that reuse the
// previous peer map.
func TestNodeStoreNodeKeyIndexMatchesNodes(t *testing.T) {
	var peersCalls atomic.Int64

	countingPeersFunc := func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
		peersCalls.Add(1)

		return allowAllPeersFunc(nodes)
	}

	store := NewNodeStore(nil, countingPeersFunc, TestBatchSize, TestBatchTimeout)
	store.Start()

	defer store.Stop()

	// Readers load snapshots while the writes below publish them, so a torn
	// or stale index surfaces here and under -race.
	var (
		firstMismatch atomic.Pointer[string]
		stop          atomic.Bool
		readers       sync.WaitGroup
	)

	for range 4 {
		readers.Go(func() {
			for !stop.Load() {
				msg := nodeKeyIndexMismatch(store.data.Load())
				if msg != "" {
					firstMismatch.CompareAndSwap(nil, &msg)
				}

				// A tight reader can starve the writer on one CPU.
				runtime.Gosched()
			}
		})
	}

	stopReaders := func() {
		stop.Store(true)
		readers.Wait()
	}
	t.Cleanup(stopReaders)

	requireResolves := func(t *testing.T, k key.NodePublic, want types.NodeID) {
		t.Helper()

		nv, ok := store.GetNodeByNodeKey(k)
		require.True(t, ok, "key of node %d must resolve", want)
		require.True(t, nv.Valid())
		require.Equal(t, want, nv.ID())
	}

	requireRefused := func(t *testing.T, k key.NodePublic) {
		t.Helper()

		_, ok := store.GetNodeByNodeKey(k)
		require.False(t, ok, "key must not resolve")
	}

	n1 := createTestNode(1, 1, "user1", "node1")
	n2 := createTestNode(2, 1, "user1", "node2")
	n3 := createTestNode(3, 2, "user2", "node3")

	for _, n := range []types.Node{n1, n2, n3} {
		store.PutNode(n)
	}

	requireResolves(t, n1.NodeKey, 1)
	requireResolves(t, n2.NodeKey, 2)
	requireResolves(t, n3.NodeKey, 3)

	peersCalls.Store(0)

	// Rotation is not a peer-map input, so it takes the reuse path; repeat it
	// so the readers overlap many publishes.
	current := n1.NodeKey
	for range 50 {
		prev := current
		current = key.NewNode().Public()

		_, ok := store.UpdateNode(1, func(n *types.Node) { n.NodeKey = current })
		require.True(t, ok)

		requireRefused(t, prev)
		requireResolves(t, current, 1)
	}

	store.UpdateNode(2, func(n *types.Node) { n.Hostname = "node2-renamed" })

	nv, ok := store.GetNodeByNodeKey(n2.NodeKey)
	require.True(t, ok)
	require.Equal(
		t,
		"node2-renamed",
		nv.Hostname(),
		"payload-only write must republish the indexed view",
	)

	require.Zero(
		t,
		peersCalls.Load(),
		"rotation and payload writes must take the peer-map reuse path",
	)

	store.DeleteNode(3)
	requireRefused(t, n3.NodeKey)
	requireResolves(t, current, 1)
	requireResolves(t, n2.NodeKey, 2)

	stopReaders()

	msg := firstMismatch.Load()
	if msg != nil {
		t.Fatalf("snapshot index disagreed with node list: %s", *msg)
	}

	require.Empty(t, nodeKeyIndexMismatch(store.data.Load()))
}

// TestDeleteNodeReturnsPeersOfReplacedSnapshot pins that a delete reports the
// node's peers in the snapshot it replaces: every node that may have been sent
// it, read in the same write as the delete.
func TestDeleteNodeReturnsPeersOfReplacedSnapshot(t *testing.T) {
	nodes := types.Nodes{}

	for id := types.NodeID(1); id <= 5; id++ {
		n := createTestNode(id, 1, "user", fmt.Sprintf("node%d", id))
		nodes = append(nodes, &n)
	}

	store := NewNodeStore(nodes, oddEvenPeersFunc, TestBatchSize, TestBatchTimeout)

	store.Start()
	defer store.Stop()

	peers := store.DeleteNode(3)
	slices.Sort(peers)
	assert.Equal(t, []types.NodeID{1, 5}, peers, "odd node 3 is seen only by odd nodes")

	assert.Equal(t, []types.NodeID{4}, store.DeleteNode(2))
	assert.Empty(t, store.DeleteNode(42), "an unknown node has no peers")
}

var errStale = errors.New("stale")

// TestNodeStoreGuardedWrites holds UpdateNodeIf and the claimed delete: a
// check or a revision that refuses writes nothing, a name another node holds
// is refused unless asked to bump, and a missing or claimed node is
// ErrNodeNotFound.
func TestNodeStoreGuardedWrites(t *testing.T) {
	a, b := createTestNode(1, 1, "alice", "a"), createTestNode(2, 1, "alice", "b")
	store := NewNodeStore(
		types.Nodes{&a, &b},
		allowAllPeersFunc,
		TestBatchSize,
		TestBatchTimeout,
	)

	store.Start()
	defer store.Stop()

	_, err := store.UpdateNodeIf(1, "", false, func(n *types.Node) error {
		n.GivenName = "changed"

		return errStale
	})
	require.ErrorIs(t, err, errStale)

	got, _ := store.GetNode(1)
	assert.Equal(t, "a", got.GivenName(), "a refused update writes nothing")

	ran := false
	_, err = store.UpdateNodeIf(1, "0000000000000000", false, func(*types.Node) error {
		ran = true

		return nil
	})
	require.ErrorIs(t, err, ErrNodeRevisionChanged)
	assert.False(t, ran, "an old revision does not run the update")

	_, err = store.UpdateNodeIf(1, got.Revision(), false, func(n *types.Node) error {
		n.GivenName = "b"

		return nil
	})
	require.ErrorIs(t, err, ErrGivenNameTaken)

	nv, err := store.UpdateNodeIf(1, got.Revision(), true, func(n *types.Node) error {
		n.GivenName = "b"

		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, "b-1", nv.GivenName(), "bumped when asked")

	_, err = store.UpdateNodeIf(9, "", false, func(*types.Node) error { return nil })
	require.ErrorIs(t, err, ErrNodeNotFound)

	_, err = store.BeginDeleteIf(2, "0000000000000000")
	require.ErrorIs(t, err, ErrNodeRevisionChanged)

	two, _ := store.GetNode(2)

	claimed, err := store.BeginDeleteIf(2, two.Revision())
	require.NoError(t, err)
	assert.Equal(t, types.NodeID(2), claimed.ID())

	_, err = store.BeginDeleteIf(2, "")
	require.ErrorIs(t, err, ErrNodeNotFound, "claimed once")

	_, err = store.UpdateNodeIf(2, "", false, func(*types.Node) error { return nil })
	require.ErrorIs(t, err, ErrNodeNotFound, "an admin write to a claimed node")

	_, err = store.SetGivenName(2, "renamed")
	require.ErrorIs(t, err, ErrNodeNotFound, "a rename of a claimed node")

	// What the node reports about itself still lands.
	store.UpdateNode(2, func(n *types.Node) { n.Hostname = "reported" })

	store.CancelDelete(2)

	back, ok := store.GetNode(2)
	require.True(t, ok)
	assert.Equal(t, "reported", back.Hostname())
	assert.Equal(t, "b", back.GivenName(), "given back with its name")

	_, err = store.UpdateNodeIf(2, "", false, func(*types.Node) error { return nil })
	require.NoError(t, err, "given back, it takes writes again")

	_, err = store.BeginDeleteIf(2, "")
	require.NoError(t, err)
	assert.Equal(t, []types.NodeID{1}, store.DeleteNode(2))

	_, err = store.BeginDeleteIf(2, "")
	require.ErrorIs(t, err, ErrNodeNotFound)
}

// TestNodeStoreUpdateIfDeletedInBatch: a guarded update that a delete later
// in its batch removed is not a success with nothing in it.
func TestNodeStoreUpdateIfDeletedInBatch(t *testing.T) {
	a := createTestNode(1, 1, "alice", "a")
	store := NewNodeStore(types.Nodes{&a}, allowAllPeersFunc, 2, time.Hour)

	store.Start()
	defer store.Stop()

	errs := make(chan error, 1)

	go func() {
		_, err := store.UpdateNodeIf(1, "", false, func(*types.Node) error { return nil })
		errs <- err
	}()

	// The batch of two runs once both are in, the update first.
	waitHeldByWriter(t)
	store.DeleteNode(1)

	require.ErrorIs(t, <-errs, ErrNodeNotFound)
}

// TestNodeStoreClaimRemovedInBatch: a delete's claim that another delete's
// removal follows in the same batch is ErrNodeNotFound, never a node that
// is not there with no error.
func TestNodeStoreClaimRemovedInBatch(t *testing.T) {
	a := createTestNode(1, 1, "alice", "a")
	store := NewNodeStore(types.Nodes{&a}, allowAllPeersFunc, 2, time.Hour)

	store.Start()
	defer store.Stop()

	errs := make(chan error, 1)

	go func() {
		nv, err := store.BeginDeleteIf(1, "")
		if err == nil && !nv.Valid() {
			err = errors.New("no error and no node") //nolint:err113 // the fault itself
		}

		errs <- err
	}()

	// The batch of two runs once both are in, the claim first.
	waitHeldByWriter(t)
	store.DeleteNode(1)

	// A claim after the removal is held in TestNodeStoreGuardedWrites.
	require.ErrorIs(t, <-errs, ErrNodeNotFound)
}

// waitHeldByWriter waits until a guarded write is queued in the writer's
// batch, waiting for its result.
func waitHeldByWriter(t *testing.T) {
	t.Helper()

	buf := make([]byte, 1<<20)

	require.Eventually(t, func() bool {
		for g := range strings.SplitSeq(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			if strings.Contains(g, "[chan receive") &&
				strings.Contains(g, "(*NodeStore).writeIf(") {
				return true
			}
		}

		return false
	}, 5*time.Second, time.Millisecond)
}

func TestWriteIfLabel(t *testing.T) {
	assert.Equal(
		t,
		"update",
		writeIfLabel(work{op: updateIf}),
		"an unguarded write keeps its label",
	)
	assert.Equal(
		t,
		"update_if",
		writeIfLabel(work{op: updateIf, revision: "r"}),
	)
	assert.Equal(
		t,
		"delete_if",
		writeIfLabel(work{op: beginDelIf}),
	)
	assert.Equal(
		t,
		"delete_cancel",
		writeIfLabel(work{op: cancelDel}),
		"a failed delete counts once under delete_if",
	)
}

// TestSnapshotReadsOneMoment: a snapshot keeps its nodes and primaries
// while later writes publish new ones, and lists its nodes in ID order.
func TestSnapshotReadsOneMoment(t *testing.T) {
	route := netip.MustParsePrefix("10.0.0.0/8")

	nodes := make(types.Nodes, 0, 3)

	for _, id := range []types.NodeID{3, 1, 2} {
		n := createTestNode(id, 1, "alice", "n"+id.String())
		n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
		n.ApprovedRoutes = []netip.Prefix{route}
		n.IsOnline = new(true)
		nodes = append(nodes, &n)
	}

	store := NewNodeStore(nodes, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)

	store.Start()
	defer store.Stop()

	idx := store.Index()
	snap := idx.Snapshot

	ids := func(nvs []types.NodeView) []types.NodeID {
		out := make([]types.NodeID, 0, len(nvs))
		for _, nv := range nvs {
			out = append(out, nv.ID())
		}

		return out
	}

	require.Equal(t, []types.NodeID{1, 2, 3}, ids(idx.NodesAfter(0)))
	require.Equal(t, []types.NodeID{2, 3}, ids(idx.NodesAfter(1)))
	require.Empty(t, idx.NodesAfter(3))
	require.Same(t, idx, store.Index(), "one snapshot, one index")

	primary, ok := store.PrimaryRouteFor(route)
	require.True(t, ok)
	require.Equal(t, []netip.Prefix{route}, snap.PrimaryRoutesForNode(primary))

	store.UpdateNode(primary, func(n *types.Node) { n.IsOnline = new(false) })
	store.UpdateNode(1, func(n *types.Node) { n.GivenName = "renamed" })

	require.NotEqual(
		t,
		primary,
		func() types.NodeID { id, _ := store.PrimaryRouteFor(route); return id }(),
		"the primary moved",
	)
	require.Equal(
		t,
		[]netip.Prefix{route},
		snap.PrimaryRoutesForNode(primary),
		"the old snapshot keeps its primary",
	)

	old, ok := snap.Node(1)
	require.True(t, ok)
	require.Equal(t, "n1", old.GivenName())

	require.NotSame(t, idx, store.Index(), "a new snapshot, a new index")
	require.Equal(
		t,
		"n1",
		idx.NodesAfter(0)[0].GivenName(),
		"the old index keeps its moment",
	)

	store.UpdateNode(2, func(n *types.Node) { n.Tags = []string{"tag:b", "tag:a"} })
	store.UpdateNode(3, func(n *types.Node) { n.Tags = []string{"tag:a"} })

	idx = store.Index()
	require.Equal(t, []string{"tag:a", "tag:b"}, idx.Tags())
	require.Equal(t, []types.NodeID{2, 3}, ids(idx.NodesWithTag("tag:a")))
}

// TestIndexDoesNotPinOldSnapshot: once a list's snapshot is replaced and
// nobody reads it, it and its index can be collected; the store keeps no
// index of a snapshot that is not current.
func TestIndexDoesNotPinOldSnapshot(t *testing.T) {
	a := createTestNode(1, 1, "alice", "a")
	store := NewNodeStore(
		types.Nodes{&a},
		allowAllPeersFunc,
		TestBatchSize,
		TestBatchTimeout,
	)

	store.Start()
	defer store.Stop()

	old := weak.Make(store.Index().Snapshot)

	store.UpdateNode(1, func(n *types.Node) { n.GivenName = "renamed" })

	require.Eventually(t, func() bool {
		runtime.GC()

		return old.Value() == nil
	}, 5*time.Second, 10*time.Millisecond)
}

// The mean write time counts every queued write once, whichever method
// queued it.
func TestNodeStoreTimesEachWriteOnce(t *testing.T) {
	store := NewNodeStore(nil, allowAllPeersFunc, 1, TestBatchTimeout)

	store.Start()
	defer store.Stop()

	writes := func() float64 {
		return sumMetric(
			t,
			"headscale_nodestore_operation_duration_seconds",
			func(op string) bool {
				return !strings.HasPrefix(op, "get") && !strings.HasPrefix(op, "list")
			},
		)
	}

	rename := func(n *types.Node) { n.Hostname = "renamed" }

	for _, tt := range []struct {
		name  string
		write func()
		want  float64
	}{
		{
			name:  "PutNode",
			write: func() { store.PutNode(types.Node{ID: 1}) },
			want:  1,
		},
		{
			name:  "UpdateNode",
			write: func() { store.UpdateNode(1, rename) },
			want:  1,
		},
		{
			name:  "UpdateNodeDiff",
			write: func() { store.UpdateNodeDiff(1, rename) },
			want:  1,
		},
		{
			name:  "UpdateNodes",
			write: func() { store.UpdateNodes(map[types.NodeID]UpdateNodeFunc{1: rename}) },
			want:  1,
		},
		{
			name:  "UpdateNodes of none",
			write: func() { store.UpdateNodes(nil) },
		},
		{
			name:  "RebuildPeerMaps",
			write: store.RebuildPeerMaps,
			want:  1,
		},
	} {
		before := writes()

		tt.write()
		require.InDelta(t, tt.want, writes()-before, 0, tt.name)
	}
}

// A policy change that hangs in the rebuild may be the only queued write, so
// HeadscaleWritesStuck has only this to see it by.
func TestNodeStoreRebuildCountsAsQueued(t *testing.T) {
	building, release := make(chan struct{}), make(chan struct{})

	var hold atomic.Bool

	store := NewNodeStore(
		nil,
		func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
			if hold.Load() {
				building <- struct{}{}

				<-release
			}

			return allowAllPeersFunc(nodes)
		},
		1,
		TestBatchTimeout,
	)

	store.Start()
	defer store.Stop()

	depth := func() float64 {
		return sumMetric(t, "headscale_nodestore_queue_depth", nil)
	}
	before := depth()
	done := make(chan struct{})

	hold.Store(true)

	go func() {
		store.RebuildPeerMaps()
		close(done)
	}()

	<-building
	require.InDelta(t, 1, depth()-before, 0)

	hold.Store(false)
	close(release)
	<-done
	require.InDelta(t, before, depth(), 0)
}

// A store that has stopped applies nothing, so it counts nothing as applied.
func TestNodeStoreCountsAppliedUpdates(t *testing.T) {
	store := NewNodeStore(
		types.Nodes{{ID: 1}},
		allowAllPeersFunc,
		1,
		TestBatchTimeout,
	)

	applied := func(label string) float64 {
		return sumMetric(
			t,
			"headscale_nodestore_operations_total",
			func(op string) bool { return op == label },
		)
	}

	ran := 0
	run := func(*types.Node) { ran++ }

	check := func(want int) {
		t.Helper()

		multi := applied("update_multi")

		for _, tt := range []struct {
			label  string
			update func()
		}{
			{
				label:  "update",
				update: func() { store.UpdateNode(1, run) },
			},
			{
				label:  "update",
				update: func() { store.UpdateNodeDiff(1, run) },
			},
			{
				label: "update_multi",
				update: func() {
					store.UpdateNodes(map[types.NodeID]UpdateNodeFunc{1: run})
				},
			},
		} {
			before := applied(tt.label)
			ran = 0

			tt.update()
			require.Equal(t, want, ran)
			require.InDelta(t, want, applied(tt.label)-before, 0, tt.label)
		}

		require.InDelta(
			t,
			want,
			applied("update_multi")-multi,
			0,
			"single updates are not multi",
		)
	}

	store.Start()
	check(1)

	store.Stop()
	check(0)
}

// sumMetric adds the series of a metric as a scrape sees them, a histogram by
// its sample count, for the operations op accepts, or all when it is nil.
func sumMetric(t *testing.T, name string, op func(string) bool) float64 {
	t.Helper()

	families, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)

	var sum float64

	for _, f := range families {
		if f.GetName() != name {
			continue
		}

		for _, m := range f.GetMetric() {
			if op == nil || op(m.GetLabel()[0].GetValue()) {
				sum += m.GetCounter().GetValue() + m.GetGauge().GetValue() +
					float64(m.GetHistogram().GetSampleCount())
			}
		}
	}

	return sum
}
