package state

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go4.org/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestMapRequestStaleReport: each map request runs on its own, so one the
// client sent first can come to the write last. It must not put back what a
// newer one replaced: the client has its answer to that and says no more.
func TestMapRequestStaleReport(t *testing.T) {
	const cancelled, lite, stream = "cancelled", "lite", "stream"

	type report struct {
		kind string
		port uint16
	}

	for _, tt := range []struct {
		name    string
		reports []report
		want    uint16
	}{
		{"a cancelled update after a newer one", []report{{lite, 2}, {cancelled, 1}}, 2},
		{"a stream after a newer update", []report{{lite, 2}, {stream, 1}}, 2},
		{"an update after a stream", []report{{stream, 1}, {lite, 2}}, 2},
		{"updates in order", []report{{lite, 1}, {lite, 2}}, 2},
		// A client that only streams has no other way to report.
		{"streams alone", []report{{stream, 1}, {stream, 2}}, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, s, nodeID := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			node, ok := s.GetNodeByID(nodeID)
			require.True(t, ok)

			for _, r := range tt.reports {
				ctx, cancel := context.WithCancel(t.Context())
				if r.kind == cancelled {
					cancel()
				}

				_, err := s.UpdateNodeFromMapRequest(ctx, nodeID, tailcfg.MapRequest{
					Version:   tailcfg.CurrentCapabilityVersion,
					NodeKey:   node.NodeKey(),
					DiscoKey:  discoForPort(r.port),
					Stream:    r.kind == stream,
					OmitPeers: r.kind != stream,
					Endpoints: []netip.AddrPort{
						netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), r.port),
					},
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: node.Hostname(),
						Services: []tailcfg.Service{{Proto: tailcfg.TCP, Port: r.port}},
					},
				})

				cancel()

				if r.kind == cancelled {
					require.ErrorIs(t, err, context.Canceled)
				} else {
					require.NoError(t, err)
				}
			}

			got, ok := s.GetNodeByID(nodeID)
			require.True(t, ok)

			row, err := s.DB().GetNodeByID(nodeID)
			require.NoError(t, err)

			for _, n := range []*types.Node{got.AsStruct(), row} {
				require.Len(t, n.Endpoints, 1)
				assert.Equal(t, tt.want, n.Endpoints[0].Port())
				require.Len(t, n.Hostinfo.Services, 1)
				assert.Equal(t, tt.want, n.Hostinfo.Services[0].Port)
			}

			assert.Equal(t, discoForPort(tt.want), got.DiscoKey())
		})
	}
}

// TestMapRequestStreamReportsAfterLogin: a new login is a new client to the
// server, whose stream counts until its first update.
func TestMapRequestStreamReportsAfterLogin(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	report := func(nodeKey key.NodePublic, stream bool, port uint16) {
		t.Helper()

		_, err := s.UpdateNodeFromMapRequest(t.Context(), nodeID, tailcfg.MapRequest{
			Version:   tailcfg.CurrentCapabilityVersion,
			NodeKey:   nodeKey,
			DiscoKey:  discoForPort(port),
			Stream:    stream,
			OmitPeers: !stream,
		})
		require.NoError(t, err)
	}

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	report(node.NodeKey(), false, 1)

	next := key.NewNode().Public()
	_, ok = s.nodeStore.UpdateNode(nodeID, func(n *types.Node) { n.NodeKey = next })
	require.True(t, ok)
	report(next, true, 2)

	node, ok = s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Equal(t, discoForPort(2), node.DiscoKey())
}

func discoForPort(port uint16) key.DiscoPublic {
	var raw [32]byte

	binary.BigEndian.PutUint16(raw[:], port)

	return key.DiscoPublicFromRaw32(mem.B(raw[:]))
}
