package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

func TestApproveRoutesWithPolicy_NeverRemovesApprovedRoutes(t *testing.T) {
	user1 := types.User{
		ID:   1,
		Name: "testuser",
	}
	user2 := types.User{
		ID:   2,
		Name: "otheruser",
	}
	users := []types.User{user1, user2}

	node1 := &types.Node{
		ID:             1,
		MachineKey:     key.NewMachine().Public(),
		NodeKey:        key.NewNode().Public(),
		Hostname:       "test-node",
		UserID:         new(user1.ID),
		User:           new(user1),
		RegisterMethod: util.RegisterMethodAuthKey,
		IPv4:           new(netip.MustParseAddr("100.64.0.1")),
		Tags:           []string{"tag:test"},
	}

	node2 := &types.Node{
		ID:             2,
		MachineKey:     key.NewMachine().Public(),
		NodeKey:        key.NewNode().Public(),
		Hostname:       "other-node",
		UserID:         new(user2.ID),
		User:           new(user2),
		RegisterMethod: util.RegisterMethodAuthKey,
		IPv4:           new(netip.MustParseAddr("100.64.0.2")),
	}

	// Create a policy that auto-approves specific routes
	policyJSON := `{
		"groups": {
			"group:test": ["testuser@"]
		},
		"tagOwners": {
			"tag:test": ["testuser@"]
		},
		"acls": [
			{
				"action": "accept",
				"src": ["*"],
				"dst": ["*:*"]
			}
		],
		"autoApprovers": {
			"routes": {
				"10.0.0.0/8": ["testuser@", "tag:test"],
				"10.1.0.0/24": ["testuser@"],
				"10.2.0.0/24": ["testuser@"],
				"192.168.0.0/24": ["tag:test"]
			}
		}
	}`

	pm, err := policyv2.NewPolicyManager(
		[]byte(policyJSON),
		users,
		views.SliceOf([]types.NodeView{node1.View(), node2.View()}),
	)
	require.NoError(t, err)

	tests := []struct {
		name            string
		node            *types.Node
		currentApproved []netip.Prefix
		announcedRoutes []netip.Prefix
		wantApproved    []netip.Prefix
		wantChanged     bool
		description     string
	}{
		{
			name: "previously_approved_route_no_longer_advertised_should_remain",
			node: node1,
			currentApproved: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
				netip.MustParsePrefix("192.168.0.0/24"),
			},
			announcedRoutes: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"), // Only this one is still advertised
			},
			wantApproved: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
				netip.MustParsePrefix("192.168.0.0/24"), // Should still be here!
			},
			wantChanged: false,
			description: "Previously approved routes should never be removed even when no longer advertised",
		},
		{
			name: "add_new_auto_approved_route_keeps_old_approved",
			node: node1,
			currentApproved: []netip.Prefix{
				netip.MustParsePrefix("10.5.0.0/24"), // This was manually approved
			},
			announcedRoutes: []netip.Prefix{
				// New route that should be auto-approved
				netip.MustParsePrefix("10.1.0.0/24"),
			},
			wantApproved: []netip.Prefix{
				// New auto-approved route (subset of 10.0.0.0/8)
				netip.MustParsePrefix("10.1.0.0/24"),
				netip.MustParsePrefix("10.5.0.0/24"), // Old approved route kept
			},
			wantChanged: true,
			description: "New auto-approved routes should be added while keeping old approved routes",
		},
		{
			name: "no_announced_routes_keeps_all_approved",
			node: node1,
			currentApproved: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
				netip.MustParsePrefix("192.168.0.0/24"),
				netip.MustParsePrefix("172.16.0.0/16"),
			},
			announcedRoutes: []netip.Prefix{}, // No routes announced
			wantApproved: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
				netip.MustParsePrefix("172.16.0.0/16"),
				netip.MustParsePrefix("192.168.0.0/24"),
			},
			wantChanged: false,
			description: "All approved routes should remain when no routes are announced",
		},
		{
			name: "no_changes_when_announced_equals_approved",
			node: node1,
			currentApproved: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
			},
			announcedRoutes: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
			},
			wantApproved: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
			},
			wantChanged: false,
			description: "No changes should occur when announced routes match approved routes",
		},
		{
			name: "auto_approve_multiple_new_routes",
			node: node1,
			currentApproved: []netip.Prefix{
				netip.MustParsePrefix("172.16.0.0/24"), // This was manually approved
			},
			announcedRoutes: []netip.Prefix{
				// Should be auto-approved (subset of 10.0.0.0/8)
				netip.MustParsePrefix("10.2.0.0/24"),
				// Should be auto-approved for tag:test
				netip.MustParsePrefix("192.168.0.0/24"),
			},
			wantApproved: []netip.Prefix{
				netip.MustParsePrefix("10.2.0.0/24"),    // New auto-approved
				netip.MustParsePrefix("172.16.0.0/24"),  // Original kept
				netip.MustParsePrefix("192.168.0.0/24"), // New auto-approved
			},
			wantChanged: true,
			description: "Multiple new routes should be auto-approved while keeping existing approved routes",
		},
		{
			name: "node_without_permission_no_auto_approval",
			node: node2, // Different node without the tag
			currentApproved: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
			},
			announcedRoutes: []netip.Prefix{
				netip.MustParsePrefix("192.168.0.0/24"), // This requires tag:test
			},
			wantApproved: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"), // Only the original approved route
			},
			wantChanged: false,
			description: "Routes should not be auto-approved for nodes without proper permissions",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotApproved, gotChanged := ApproveRoutesWithPolicy(
				pm,
				tt.node.View(),
				tt.currentApproved,
				views.SliceOf(tt.announcedRoutes),
			)

			assert.Equal(
				t,
				tt.wantChanged,
				gotChanged,
				"changed flag mismatch: %s",
				tt.description,
			)

			// Sort for comparison since ApproveRoutesWithPolicy sorts the results
			slices.SortFunc(tt.wantApproved, netip.Prefix.Compare)
			assert.Equal(
				t,
				tt.wantApproved,
				gotApproved,
				"approved routes mismatch: %s",
				tt.description,
			)

			// Verify that all previously approved routes are still present
			for _, prevRoute := range tt.currentApproved {
				assert.Contains(
					t,
					gotApproved,
					prevRoute,
					"previously approved route %s was removed - this should never happen",
					prevRoute,
				)
			}
		})
	}
}

func TestApproveRoutesWithPolicy_NilAndEmptyCases(t *testing.T) {
	// Create a basic policy for edge case testing
	aclPolicy := `
{
	"acls": [
		{"action": "accept", "src": ["*"], "dst": ["*:*"]},
	],
	"autoApprovers": {
		"routes": {
			"10.1.0.0/24": ["test@"],
		},
	},
}`

	pmfs := PolicyManagerFuncsForTest([]byte(aclPolicy))

	tests := []struct {
		name            string
		currentApproved []netip.Prefix
		announcedRoutes []netip.Prefix
		wantApproved    []netip.Prefix
		wantChanged     bool
	}{
		{
			name: "nil_policy_manager",
			currentApproved: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
			},
			announcedRoutes: []netip.Prefix{
				netip.MustParsePrefix("192.168.0.0/24"),
			},
			wantApproved: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
			},
			wantChanged: false,
		},
		{
			name:            "nil_current_approved",
			currentApproved: nil,
			announcedRoutes: []netip.Prefix{
				netip.MustParsePrefix("10.1.0.0/24"),
			},
			wantApproved: []netip.Prefix{
				netip.MustParsePrefix("10.1.0.0/24"),
			},
			wantChanged: true,
		},
		{
			name: "nil_announced_routes",
			currentApproved: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
			},
			announcedRoutes: nil,
			wantApproved: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
			},
			wantChanged: false,
		},
		{
			name: "duplicate_approved_routes",
			currentApproved: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
				netip.MustParsePrefix("10.0.0.0/24"), // Duplicate
			},
			announcedRoutes: []netip.Prefix{
				netip.MustParsePrefix("10.1.0.0/24"),
			},
			wantApproved: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
				netip.MustParsePrefix("10.1.0.0/24"),
			},
			wantChanged: true,
		},
		{
			name:            "empty_slices",
			currentApproved: []netip.Prefix{},
			announcedRoutes: []netip.Prefix{},
			wantApproved:    []netip.Prefix{},
			wantChanged:     false,
		},
	}

	for _, tt := range tests {
		for i, pmf := range pmfs {
			t.Run(fmt.Sprintf("%s-policy-index%d", tt.name, i), func(t *testing.T) {
				// Create test user
				user := types.User{
					ID:   1,
					Name: "test",
				}
				users := []types.User{user}

				// Create test node
				node := types.Node{
					ID:             1,
					MachineKey:     key.NewMachine().Public(),
					NodeKey:        key.NewNode().Public(),
					Hostname:       "testnode",
					UserID:         new(user.ID),
					User:           new(user),
					RegisterMethod: util.RegisterMethodAuthKey,
					IPv4:           new(netip.MustParseAddr("100.64.0.1")),
					ApprovedRoutes: tt.currentApproved,
				}
				nodes := types.Nodes{&node}

				// Create policy manager or use nil if specified
				var (
					pm  PolicyManager
					err error
				)

				if tt.name != "nil_policy_manager" {
					pm, err = pmf(users, nodes.ViewSlice())
					require.NoError(t, err)
				} else {
					pm = nil
				}

				gotApproved, gotChanged := ApproveRoutesWithPolicy(
					pm,
					node.View(),
					tt.currentApproved,
					views.SliceOf(tt.announcedRoutes),
				)

				assert.Equal(t, tt.wantChanged, gotChanged, "changed flag mismatch")

				// Handle nil vs empty slice comparison
				if tt.wantApproved == nil {
					assert.Nil(t, gotApproved, "expected nil approved routes")
				} else {
					slices.SortFunc(tt.wantApproved, netip.Prefix.Compare)
					assert.Equal(
						t,
						tt.wantApproved,
						gotApproved,
						"approved routes mismatch",
					)
				}
			})
		}
	}
}

func TestApproveRoutesWithPolicyLargeRouteSet(t *testing.T) {
	routes := make([]netip.Prefix, 16*1024)

	ip := netip.MustParseAddr("10.0.0.0")
	for i := range routes {
		routes[i] = netip.PrefixFrom(ip, 32)
		ip = ip.Next()
	}

	unannounced := netip.MustParsePrefix("192.0.2.0/24")
	refused := netip.MustParsePrefix("203.0.113.0/24")

	current := append(slices.Clone(routes[:len(routes)/2]), unannounced)
	announced := append(slices.Clone(routes), routes[len(routes)-1], refused)
	currentBefore := slices.Clone(current)
	announcedBefore := slices.Clone(announced)
	want := append(slices.Clone(routes), unannounced)
	user := types.User{ID: 1, Name: "router"}
	n := &types.Node{
		ID:             1,
		IPv4:           new(netip.MustParseAddr("100.64.0.1")),
		UserID:         new(user.ID),
		User:           new(user),
		ApprovedRoutes: current,
	}
	pm, err := policyv2.NewPolicyManager(
		[]byte(`{
		"acls": [],
		"autoApprovers": {"routes": {"10.0.0.0/8": ["router@"]}}
	}`),
		[]types.User{user},
		types.Nodes{n}.ViewSlice(),
	)
	require.NoError(t, err)

	approved, changed := ApproveRoutesWithPolicy(
		pm,
		n.View(),
		current,
		views.SliceOf(announced),
	)
	require.True(t, changed)
	require.Equal(t, want, approved)
	require.Equal(t, currentBefore, current, "existing approvals must remain immutable")
	require.Equal(t, announcedBefore, announced, "announcements must remain immutable")

	again, changed := ApproveRoutesWithPolicy(
		pm,
		n.View(),
		approved,
		views.SliceOf(announced),
	)
	require.False(t, changed)
	require.Equal(t, want, again)
}

func BenchmarkApproveRoutesWithPolicyLargeRouteSet(b *testing.B) {
	routes := make([]netip.Prefix, 16*1024)

	ip := netip.MustParseAddr("10.0.0.0")
	for i := range routes {
		routes[i] = netip.PrefixFrom(ip, 32)
		ip = ip.Next()
	}

	user := types.User{ID: 1, Name: "router"}
	n := &types.Node{
		ID:     1,
		IPv4:   new(netip.MustParseAddr("100.64.0.1")),
		UserID: new(user.ID),
		User:   new(user),
	}
	pm, err := policyv2.NewPolicyManager(
		[]byte(`{
		"acls": [],
		"autoApprovers": {"routes": {"10.0.0.0/8": ["router@"]}}
	}`),
		[]types.User{user},
		types.Nodes{n}.ViewSlice(),
	)
	require.NoError(b, err)

	for _, retained := range []int{0, len(routes) / 2, len(routes)} {
		b.Run(fmt.Sprintf("retained=%d", retained), func(b *testing.B) {
			current := routes[:retained]

			var (
				approved []netip.Prefix
				changed  bool
			)

			b.ReportAllocs()

			for b.Loop() {
				approved, changed = ApproveRoutesWithPolicy(
					pm,
					n.View(),
					current,
					views.SliceOf(routes),
				)
			}

			if len(approved) != len(routes) || changed != (retained < len(routes)) {
				b.Fatal("unexpected approval result")
			}
		})
	}
}

// countingApprover counts how often the approvers are resolved.
type countingApprover struct{ resolves int }

func (c *countingApprover) RouteApprover(types.NodeView) func(netip.Prefix) bool {
	c.resolves++

	return func(netip.Prefix) bool { return true }
}

// A client chooses how many routes it announces: the policy is resolved once
// for all of them, not once per route.
func TestApproveRoutesWithPolicyResolvesOnce(t *testing.T) {
	routes := make([]netip.Prefix, 256)
	for i := range routes {
		routes[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i), 0}), 24)
	}

	n := &types.Node{ID: 1, IPv4: new(netip.MustParseAddr("100.64.0.1"))}

	var c countingApprover

	approved, changed := ApproveRoutesWithPolicy(&c, n.View(), nil, views.SliceOf(routes))
	require.True(t, changed)
	require.Len(t, approved, len(routes))
	require.Equal(t, 1, c.resolves)

	_, changed = ApproveRoutesWithPolicy(&c, n.View(), approved, views.SliceOf(routes))
	require.False(t, changed)
	require.Equal(t, 1, c.resolves, "nothing to approve, nothing to resolve")
}

// BenchmarkApproveRoutesForNewOwner approves many routes for a node whose
// owner the compile does not know yet, as a login or a retag does, with a
// large group in the autoApprovers.
func BenchmarkApproveRoutesForNewOwner(b *testing.B) {
	users := make([]types.User, 200)
	members := make([]string, len(users))

	for i := range users {
		users[i] = types.User{ID: uint(i + 1), Name: fmt.Sprintf("u%d", i)}
		members[i] = fmt.Sprintf("%q", users[i].Name+"@")
	}

	approvers := make([]string, 0, 40)
	for i := range 20 {
		approvers = append(
			approvers,
			fmt.Sprintf(`"172.%d.0.0/16": ["group:net"]`, 16+i),
			fmt.Sprintf(`"192.168.%d.0/24": ["group:net"]`, i),
		)
	}

	pm, err := policyv2.NewPolicyManager(
		fmt.Appendf(
			nil,
			`{"groups": {"group:net": [%s]}, "acls": [],
			"autoApprovers": {"routes": {%s}}}`,
			strings.Join(members, ","),
			strings.Join(approvers, ","),
		),
		users,
		views.Slice[types.NodeView]{},
	)
	require.NoError(b, err)

	routes := make([]netip.Prefix, 1024)
	for i := range routes {
		routes[i] = netip.PrefixFrom(
			netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}),
			24,
		)
	}

	n := &types.Node{
		ID:     1,
		IPv4:   new(netip.MustParseAddr("100.64.0.1")),
		UserID: new(users[0].ID),
		User:   new(users[0]),
	}

	b.ReportAllocs()

	for b.Loop() {
		ApproveRoutesWithPolicy(pm, n.View(), nil, views.SliceOf(routes))
	}
}
