package state

import (
	"net/netip"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
)

var (
	testExitV4   = tsaddr.AllIPv4()
	testExitV6   = tsaddr.AllIPv6()
	testSubnetV4 = netip.MustParsePrefix("10.20.30.0/24")
)

func TestClearRevokedExitRoutes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		hostinfo    *tailcfg.Hostinfo
		oldApproved []netip.Prefix
		newApproved []netip.Prefix
		want        []netip.Prefix
	}{
		{
			name:        "nil hostinfo is untouched",
			hostinfo:    nil,
			oldApproved: []netip.Prefix{testExitV4, testExitV6},
			newApproved: nil,
			want:        nil,
		},
		{
			name: "full exit revocation clears stale exit advertisements",
			hostinfo: &tailcfg.Hostinfo{
				Hostname:    "router",
				RoutableIPs: []netip.Prefix{testExitV4, testExitV6, testSubnetV4},
			},
			oldApproved: []netip.Prefix{testExitV4, testExitV6},
			newApproved: nil,
			want:        []netip.Prefix{testSubnetV4},
		},
		{
			name: "partial exit revocation keeps remaining routes",
			hostinfo: &tailcfg.Hostinfo{
				Hostname:    "router",
				RoutableIPs: []netip.Prefix{testExitV4, testExitV6, testSubnetV4},
			},
			oldApproved: []netip.Prefix{testExitV4, testExitV6, testSubnetV4},
			newApproved: []netip.Prefix{testExitV6, testSubnetV4},
			want:        []netip.Prefix{testExitV6, testSubnetV4},
		},
		{
			name: "revoking a subnet route does not clear advertised exits",
			hostinfo: &tailcfg.Hostinfo{
				Hostname:    "router",
				RoutableIPs: []netip.Prefix{testExitV4, testExitV6, testSubnetV4},
			},
			oldApproved: []netip.Prefix{testExitV4, testExitV6, testSubnetV4},
			newApproved: []netip.Prefix{testExitV4, testExitV6},
			want:        []netip.Prefix{testExitV4, testExitV6, testSubnetV4},
		},
		{
			name: "no revoked exit prefixes is a no-op",
			hostinfo: &tailcfg.Hostinfo{
				Hostname:    "router",
				RoutableIPs: []netip.Prefix{testSubnetV4},
			},
			oldApproved: []netip.Prefix{testSubnetV4},
			newApproved: nil,
			want:        []netip.Prefix{testSubnetV4},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			node := &types.Node{Hostinfo: tt.hostinfo.Clone()}
			original := tt.hostinfo.Clone()

			clearRevokedExitRoutes(node, tt.oldApproved, tt.newApproved)

			if tt.hostinfo == nil {
				require.Nil(t, node.Hostinfo)
				return
			}

			require.NotNil(t, node.Hostinfo)
			assert.Equal(t, tt.want, node.Hostinfo.RoutableIPs)
			assert.Equal(t, original, tt.hostinfo, "caller's Hostinfo must not be mutated")
		})
	}
}

// TestSetApprovedRoutesClearsStaleExitAdvertisement reproduces the stale
// "available routes" state after a client turns off "run as exit node" and an
// administrator revokes approval. The client's lite map update carries no
// Hostinfo, so without the fix the withdrawn exit prefixes stay advertised.
func TestSetApprovedRoutesClearsStaleExitAdvertisement(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	req := tailcfg.MapRequest{
		NodeKey:  node.NodeKey(),
		DiscoKey: node.DiscoKey(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "stale-exit-node",
			RoutableIPs: []netip.Prefix{testExitV4, testExitV6, testSubnetV4},
			NetInfo:     &tailcfg.NetInfo{PreferredDERP: 1},
		},
	}
	_, err := s.UpdateNodeFromMapRequest(nodeID, req)
	require.NoError(t, err)

	_, _, err = s.SetApprovedRoutes(nodeID, []netip.Prefix{testExitV4, testExitV6})
	require.NoError(t, err)

	// Endpoint-only update with no Hostinfo, as sent by a client after
	// disabling exit-node advertisement.
	_, err = s.UpdateNodeFromMapRequest(nodeID, tailcfg.MapRequest{
		NodeKey:   node.NodeKey(),
		DiscoKey:  node.DiscoKey(),
		OmitPeers: true,
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641")},
	})
	require.NoError(t, err)

	before, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	require.Contains(t, before.AnnouncedRoutes().AsSlice(), testExitV4)

	// Administrator revokes approval via the v1 API / Headplane.
	_, _, err = s.SetApprovedRoutes(nodeID, nil)
	require.NoError(t, err)

	after, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Empty(t, after.ApprovedRoutes().AsSlice())
	assert.Equal(t, []netip.Prefix{testSubnetV4}, after.AnnouncedRoutes().AsSlice())

	// The cleanup must survive a restart (database persistence).
	reopened := persistTestReopen(t, dbPath)
	restored, ok := reopened.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Empty(t, restored.ApprovedRoutes().AsSlice())
	assert.Equal(t, []netip.Prefix{testSubnetV4}, restored.AnnouncedRoutes().AsSlice())

	// A client that genuinely still advertises the exit route re-advertises
	// it on its next full Hostinfo report.
	_, err = reopened.UpdateNodeFromMapRequest(nodeID, tailcfg.MapRequest{
		NodeKey:  node.NodeKey(),
		DiscoKey: node.DiscoKey(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "stale-exit-node",
			RoutableIPs: []netip.Prefix{testExitV4, testExitV6, testSubnetV4},
		},
	})
	require.NoError(t, err)

	readvertised, ok := reopened.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Equal(
		t,
		[]netip.Prefix{testExitV4, testExitV6, testSubnetV4},
		readvertised.AnnouncedRoutes().AsSlice(),
	)
	assert.Empty(
		t,
		readvertised.ApprovedRoutes().AsSlice(),
		"re-advertising must not silently re-approve routes",
	)
}

// TestSetApprovedRoutesKeepsActiveExitAdvertisement verifies that revoking an
// unrelated subnet route does not clear a legitimate exit-node advertisement.
func TestSetApprovedRoutesKeepsActiveExitAdvertisement(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	_, err := s.UpdateNodeFromMapRequest(nodeID, tailcfg.MapRequest{
		NodeKey:  node.NodeKey(),
		DiscoKey: node.DiscoKey(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "active-exit-node",
			RoutableIPs: []netip.Prefix{testExitV4, testExitV6, testSubnetV4},
		},
	})
	require.NoError(t, err)

	_, _, err = s.SetApprovedRoutes(
		nodeID,
		[]netip.Prefix{testExitV4, testExitV6, testSubnetV4},
	)
	require.NoError(t, err)

	_, _, err = s.SetApprovedRoutes(nodeID, []netip.Prefix{testExitV4, testExitV6})
	require.NoError(t, err)

	after, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Equal(
		t,
		[]netip.Prefix{testExitV4, testExitV6, testSubnetV4},
		after.AnnouncedRoutes().AsSlice(),
	)
	assert.Equal(t, []netip.Prefix{testExitV4, testExitV6}, after.ApprovedRoutes().AsSlice())
}
