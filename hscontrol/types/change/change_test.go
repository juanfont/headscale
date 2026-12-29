package change

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestChange_FieldSync(t *testing.T) {
	r := Change{}
	fieldNames := r.boolFieldNames()

	typ := reflect.TypeFor[Change]()
	boolCount := 0

	for field := range typ.Fields() {
		if field.Type.Kind() == reflect.Bool {
			boolCount++
		}
	}

	if len(fieldNames) != boolCount {
		t.Fatalf(
			"boolFieldNames() returns %d fields but struct has %d bool fields; "+
				"update boolFieldNames() when adding new bool fields",
			len(fieldNames),
			boolCount,
		)
	}
}

// TestChange_FullUpdateSubsumesAllButPing classifies every [Change] field by
// whether a full update covers it. A full is rendered from state at drain
// time, so it covers anything describing state; a one-shot command is not
// state and must survive the collapse. A new field fails here until it is
// classified.
func TestChange_FullUpdateSubsumesAllButPing(t *testing.T) {
	const self = types.NodeID(1)

	// true: the field carries a command the full cannot re-render.
	carried := map[string]bool{
		"Reason":                         false, // logging only
		"TargetNode":                     false, // routing; the full is queued per node
		"OriginNode":                     false, // self detection; the full includes self
		"IncludeSelf":                    false,
		"IncludeDERPMap":                 false,
		"IncludeDNS":                     false,
		"IncludeDomain":                  false,
		"IncludePolicy":                  false,
		"PeersChanged":                   false, // SendAllPeers re-lists every peer
		"PeersRemoved":                   false, // diffed from the full's peer list
		"PeerPatches":                    false, // peers rendered from current state
		"SendAllPeers":                   false,
		"DeletedNodes":                   false, // torn down in addToBatch before the collapse
		"EndedSessions":                  false, // torn down in addToBatch before the collapse
		"RequiresRuntimePeerComputation": false, // SendAllPeers recomputes visibility
		"PingRequest":                    true,
	}

	typ := reflect.TypeFor[Change]()
	require.Len(t, carried, typ.NumField(), "classify every Change field")

	for field := range typ.Fields() {
		t.Run(field.Name, func(t *testing.T) {
			isCarried, ok := carried[field.Name]
			require.True(t, ok, "field %s is not classified", field.Name)

			// Addressed to self, so only the field under test decides.
			c := Change{TargetNode: self}

			v := reflect.ValueOf(&c).Elem().FieldByIndex(field.Index)
			setNonZero(t, v, self)
			require.False(t, v.IsZero())

			got := CollapseToFull(self, []Change{c, FullUpdate()})

			want := []Change{FullUpdate()}
			if isCarried {
				want = append(want, PingNode(self, c.PingRequest))
			}

			assert.Equal(t, want, got)
		})
	}
}

// setNonZero sets v to a non-zero value; node IDs get id so the change is
// addressed to the node under test.
func setNonZero(t *testing.T, v reflect.Value, id types.NodeID) {
	t.Helper()

	switch v.Kind() { //nolint:exhaustive // only the kinds Change uses; default fails the test
	case reflect.Bool:
		v.SetBool(true)
	case reflect.String:
		v.SetString("set")
	case reflect.Uint64:
		v.SetUint(id.Uint64())
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
	case reflect.Slice:
		s := reflect.MakeSlice(v.Type(), 1, 1)
		setNonZero(t, s.Index(0), id)
		v.Set(s)
	default:
		t.Fatalf("setNonZero: unhandled kind %s", v.Kind())
	}
}

func TestChange_IsEmpty(t *testing.T) {
	tests := []struct {
		name     string
		response Change
		want     bool
	}{
		{
			name:     "zero value is empty",
			response: Change{},
			want:     true,
		},
		{
			name:     "only reason is still empty",
			response: Change{Reason: "test"},
			want:     true,
		},
		{
			name:     "IncludeSelf not empty",
			response: Change{IncludeSelf: true},
			want:     false,
		},
		{
			name:     "IncludeDERPMap not empty",
			response: Change{IncludeDERPMap: true},
			want:     false,
		},
		{
			name:     "IncludeDNS not empty",
			response: Change{IncludeDNS: true},
			want:     false,
		},
		{
			name:     "IncludeDomain not empty",
			response: Change{IncludeDomain: true},
			want:     false,
		},
		{
			name:     "IncludePolicy not empty",
			response: Change{IncludePolicy: true},
			want:     false,
		},
		{
			name:     "SendAllPeers not empty",
			response: Change{SendAllPeers: true},
			want:     false,
		},
		{
			name:     "PeersChanged not empty",
			response: Change{PeersChanged: []types.NodeID{1}},
			want:     false,
		},
		{
			name:     "PeersRemoved not empty",
			response: Change{PeersRemoved: []types.NodeID{1}},
			want:     false,
		},
		{
			name:     "DeletedNodes not empty",
			response: Change{DeletedNodes: []types.NodeID{1}},
			want:     false,
		},
		{
			name:     "PeerPatches not empty",
			response: Change{PeerPatches: []*tailcfg.PeerChange{{}}},
			want:     false,
		},
		{
			name: "PingRequest not empty",
			response: Change{
				PingRequest: &tailcfg.PingRequest{URL: "https://example.com"},
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.response.IsEmpty()
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestChange_IsSelfOnly(t *testing.T) {
	tests := []struct {
		name     string
		response Change
		want     bool
	}{
		{
			name:     "empty is not self only",
			response: Change{},
			want:     false,
		},
		{
			name:     "IncludeSelf without TargetNode is not self only",
			response: Change{IncludeSelf: true},
			want:     false,
		},
		{
			name:     "TargetNode without IncludeSelf is not self only",
			response: Change{TargetNode: 1},
			want:     false,
		},
		{
			name:     "TargetNode with IncludeSelf is self only",
			response: Change{TargetNode: 1, IncludeSelf: true},
			want:     true,
		},
		{
			name:     "self only with SendAllPeers is not self only",
			response: Change{TargetNode: 1, IncludeSelf: true, SendAllPeers: true},
			want:     false,
		},
		{
			name: "self only with PeersChanged is not self only",
			response: Change{
				TargetNode:   1,
				IncludeSelf:  true,
				PeersChanged: []types.NodeID{2},
			},
			want: false,
		},
		{
			name: "self only with PeersRemoved is not self only",
			response: Change{
				TargetNode:   1,
				IncludeSelf:  true,
				PeersRemoved: []types.NodeID{2},
			},
			want: false,
		},
		{
			name: "self only with DeletedNodes is not self only",
			response: Change{
				TargetNode:   1,
				IncludeSelf:  true,
				DeletedNodes: []types.NodeID{2},
			},
			want: false,
		},
		{
			name: "self only with PeerPatches is not self only",
			response: Change{
				TargetNode:  1,
				IncludeSelf: true,
				PeerPatches: []*tailcfg.PeerChange{{}},
			},
			want: false,
		},
		{
			name: "self only with other include flags is still self only",
			response: Change{
				TargetNode:    1,
				IncludeSelf:   true,
				IncludePolicy: true,
				IncludeDNS:    true,
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.response.IsSelfOnly()
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestChange_Merge(t *testing.T) {
	tests := []struct {
		name string
		r1   Change
		r2   Change
		want Change
	}{
		{
			name: "empty merge",
			r1:   Change{},
			r2:   Change{},
			want: Change{},
		},
		{
			name: "bool fields OR together",
			r1:   Change{IncludeSelf: true, IncludePolicy: true},
			r2:   Change{IncludeDERPMap: true, IncludePolicy: true},
			want: Change{IncludeSelf: true, IncludeDERPMap: true, IncludePolicy: true},
		},
		{
			name: "all bool fields merge",
			r1:   Change{IncludeSelf: true, IncludeDNS: true, IncludePolicy: true},
			r2:   Change{IncludeDERPMap: true, IncludeDomain: true, SendAllPeers: true},
			want: Change{
				IncludeSelf:    true,
				IncludeDERPMap: true,
				IncludeDNS:     true,
				IncludeDomain:  true,
				IncludePolicy:  true,
				SendAllPeers:   true,
			},
		},
		{
			name: "peers deduplicated and sorted",
			r1:   Change{PeersChanged: []types.NodeID{3, 1}},
			r2:   Change{PeersChanged: []types.NodeID{2, 1}},
			want: Change{PeersChanged: []types.NodeID{1, 2, 3}},
		},
		{
			name: "peers removed deduplicated",
			r1:   Change{PeersRemoved: []types.NodeID{1, 2}},
			r2:   Change{PeersRemoved: []types.NodeID{2, 3}},
			want: Change{PeersRemoved: []types.NodeID{1, 2, 3}},
		},
		{
			name: "deleted nodes deduplicated",
			r1:   Change{DeletedNodes: []types.NodeID{1, 2}},
			r2:   Change{DeletedNodes: []types.NodeID{2, 3}},
			want: Change{DeletedNodes: []types.NodeID{1, 2, 3}},
		},
		{
			name: "peer patches concatenated",
			r1:   Change{PeerPatches: []*tailcfg.PeerChange{{NodeID: 1}}},
			r2:   Change{PeerPatches: []*tailcfg.PeerChange{{NodeID: 2}}},
			want: Change{PeerPatches: []*tailcfg.PeerChange{{NodeID: 1}, {NodeID: 2}}},
		},
		{
			name: "reasons combined when different",
			r1:   Change{Reason: "route change"},
			r2:   Change{Reason: "tag change"},
			want: Change{Reason: "route change; tag change"},
		},
		{
			name: "same reason not duplicated",
			r1:   Change{Reason: "policy"},
			r2:   Change{Reason: "policy"},
			want: Change{Reason: "policy"},
		},
		{
			name: "empty reason takes other",
			r1:   Change{},
			r2:   Change{Reason: "update"},
			want: Change{Reason: "update"},
		},
		{
			name: "OriginNode preserved from first",
			r1:   Change{OriginNode: 42},
			r2:   Change{IncludePolicy: true},
			want: Change{OriginNode: 42, IncludePolicy: true},
		},
		{
			name: "OriginNode preserved from second when first is zero",
			r1:   Change{IncludePolicy: true},
			r2:   Change{OriginNode: 42},
			want: Change{OriginNode: 42, IncludePolicy: true},
		},
		{
			name: "OriginNode first wins when both set",
			r1:   Change{OriginNode: 1},
			r2:   Change{OriginNode: 2},
			want: Change{OriginNode: 1},
		},
		{
			name: "TargetNode preserved from first",
			r1:   Change{TargetNode: 42},
			r2:   Change{IncludeSelf: true},
			want: Change{TargetNode: 42, IncludeSelf: true},
		},
		{
			name: "TargetNode preserved from second when first is zero",
			r1:   Change{IncludeSelf: true},
			r2:   Change{TargetNode: 42},
			want: Change{TargetNode: 42, IncludeSelf: true},
		},
		{
			name: "PingRequest preserved from first",
			r1:   Change{PingRequest: &tailcfg.PingRequest{URL: "first"}},
			r2:   Change{IncludeSelf: true},
			want: Change{
				PingRequest: &tailcfg.PingRequest{URL: "first"},
				IncludeSelf: true,
			},
		},
		{
			name: "PingRequest preserved from second when first is nil",
			r1:   Change{IncludeSelf: true},
			r2:   Change{PingRequest: &tailcfg.PingRequest{URL: "second"}},
			want: Change{
				PingRequest: &tailcfg.PingRequest{URL: "second"},
				IncludeSelf: true,
			},
		},
		{
			name: "PingRequest first wins when both set",
			r1:   Change{PingRequest: &tailcfg.PingRequest{URL: "first"}},
			r2:   Change{PingRequest: &tailcfg.PingRequest{URL: "second"}},
			want: Change{PingRequest: &tailcfg.PingRequest{URL: "first"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.r1.Merge(tt.r2)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestChange_IsBroadcastPolicyChange(t *testing.T) {
	originUpdate := PolicyChange()
	originUpdate.OriginNode = 7

	targeted := PolicyChange()
	targeted.TargetNode = 7

	tests := []struct {
		name string
		c    Change
		want bool
	}{
		{name: "policy change", c: PolicyChange(), want: true},
		{name: "self-update recompute", c: originUpdate, want: true},
		{name: "targeted recompute", c: targeted, want: false},
		{name: "online patch", c: NodeOnline(1), want: false},
		{name: "full update", c: FullUpdate(), want: false},
		{name: "derp map", c: DERPMap(), want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.c.IsBroadcastPolicyChange())
		})
	}
}

func TestDedupePolicyChanges(t *testing.T) {
	// originRecompute is a runtime recompute stamped with the node that caused
	// it, as a tag write returns it. The mapper renders it like any other
	// recompute, so it must coalesce like any other.
	originRecompute := PolicyChange()
	originRecompute.OriginNode = 7

	tests := []struct {
		name    string
		changes []Change
		want    []Change
	}{
		{
			name:    "nil is a no-op",
			changes: nil,
			want:    nil,
		},
		{
			name:    "single policy change is unchanged",
			changes: []Change{PolicyChange()},
			want:    []Change{PolicyChange()},
		},
		{
			name:    "identical policy changes collapse to one",
			changes: []Change{PolicyChange(), PolicyChange(), PolicyChange()},
			want:    []Change{PolicyChange()},
		},
		{
			name: "peer patches survive between collapsed policy changes",
			changes: []Change{
				NodeOnline(
					1,
				),
				PolicyChange(),
				NodeOnline(2),
				PolicyChange(),
				NodeOffline(3, time.Time{}),
			},
			want: []Change{
				NodeOnline(1), PolicyChange(), NodeOnline(2), NodeOffline(3, time.Time{}),
			},
		},
		{
			name:    "NodeAdded is preserved, not treated as a recompute",
			changes: []Change{PolicyChange(), NodeAdded(5), PolicyChange()},
			want:    []Change{PolicyChange(), NodeAdded(5)},
		},
		{
			name:    "recompute carrying OriginNode collapses into the canonical one",
			changes: []Change{PolicyChange(), originRecompute, PolicyChange()},
			want:    []Change{PolicyChange()},
		},
		{
			name:    "recomputes carrying OriginNode collapse to one",
			changes: []Change{originRecompute, originRecompute},
			want:    []Change{originRecompute},
		},
		{
			name:    "changes without any recompute are unchanged",
			changes: []Change{NodeOnline(1), DERPMap()},
			want:    []Change{NodeOnline(1), DERPMap()},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := DedupePolicyChanges(tt.changes)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCoalescePeerDeltas(t *testing.T) {
	const self types.NodeID = 1

	merged := func(peers []types.NodeID, patches ...*tailcfg.PeerChange) Change {
		return Change{
			Reason:       "coalesced peer changes",
			PeersChanged: peers,
			PeerPatches:  patches,
		}
	}
	patch := func(c Change) *tailcfg.PeerChange { return c.PeerPatches[0] }

	ping := PingNode(self, &tailcfg.PingRequest{URL: "https://example.com/ping"})

	tests := []struct {
		name    string
		changes []Change
		want    []Change
	}{
		{
			name:    "single delta is unchanged",
			changes: []Change{NodeAdded(2)},
			want:    []Change{NodeAdded(2)},
		},
		{
			name:    "join storm folds into one change",
			changes: []Change{NodeAdded(3), NodeOnline(3), NodeAdded(2), NodeOnline(2)},
			want:    []Change{merged([]types.NodeID{2, 3})},
		},
		{
			name: "patches for peers sent whole are dropped, others kept in order",
			changes: []Change{
				NodeOnline(4),
				NodeAdded(2),
				NodeOffline(4, time.Time{}),
				NodeOnline(2),
			},
			want: []Change{
				merged(
					[]types.NodeID{2},
					patch(NodeOnline(4)),
					patch(NodeOffline(4, time.Time{})),
				),
			},
		},
		{
			name: "runs do not cross other changes",
			changes: []Change{
				NodeAdded(
					2,
				),
				NodeOnline(2),
				PolicyChange(),
				NodeAdded(3),
				PeersRemoved(4),
				NodeOnline(5),
				ping,
				NodeOnline(6),
			},
			want: []Change{
				merged(
					[]types.NodeID{2},
				),
				PolicyChange(),
				NodeAdded(3),
				PeersRemoved(4),
				NodeOnline(5),
				ping,
				NodeOnline(6),
			},
		},
		{
			name: "deletions fold into one removal ahead of the tick",
			changes: []Change{
				NodeAdded(
					2,
				),
				NodeRemoved(5, self)[1],
				NodeOnline(3),
				PolicyChange(),
				NodeRemoved(4, self)[1],
				NodeAdded(6),
			},
			want: []Change{
				{
					Reason:       "node removed",
					PeersRemoved: []types.NodeID{4, 5},
					DeletedNodes: []types.NodeID{4, 5},
				},
				merged(
					[]types.NodeID{2},
					patch(NodeOnline(3)),
				),
				PolicyChange(),
				NodeAdded(6),
			},
		},
		{
			name:    "the node's own change is a self update, not a peer delta",
			changes: []Change{NodeAdded(2), NodeAdded(self), NodeAdded(3)},
			want:    []Change{NodeAdded(2), NodeAdded(self), NodeAdded(3)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, CoalescePeerDeltas(self, tt.changes))
		})
	}
}

// TestCoalescePeerDeltasClassifiesEveryField classifies every [Change] field
// by whether a change setting it may fold into a run of peer deltas. A new
// field fails here until it is classified.
func TestCoalescePeerDeltasClassifiesEveryField(t *testing.T) {
	const self = types.NodeID(1)

	folds := map[string]bool{
		"Reason":                         true,  // logging only
		"TargetNode":                     true,  // a node's pending only holds its own
		"OriginNode":                     false, // set to self: a self update
		"IncludeSelf":                    false,
		"IncludeDERPMap":                 false,
		"IncludeDNS":                     false,
		"IncludeDomain":                  false,
		"IncludePolicy":                  false,
		"PeersChanged":                   true,
		"PeersRemoved":                   false, // must stay ordered against re-adds
		"PeerPatches":                    true,
		"SendAllPeers":                   false,
		"DeletedNodes":                   false,
		"EndedSessions":                  true, // torn down in addToBatch before the fold
		"RequiresRuntimePeerComputation": false,
		"PingRequest":                    false,
	}

	typ := reflect.TypeFor[Change]()
	require.Len(t, folds, typ.NumField(), "classify every Change field")

	for field := range typ.Fields() {
		t.Run(field.Name, func(t *testing.T) {
			want, ok := folds[field.Name]
			require.True(t, ok, "field %s is not classified", field.Name)

			c := Change{PeersChanged: []types.NodeID{2}}
			setNonZero(t, reflect.ValueOf(&c).Elem().FieldByIndex(field.Index), self)

			assert.Equal(t, want, c.isPeerDelta(self))
		})
	}
}

// TestCoalescePeerDeltasHoistsOnlyDeletions classifies every [Change] field
// by whether a deletion setting it may still be hoisted ahead of the tick. A
// new field fails here until it is classified.
func TestCoalescePeerDeltasHoistsOnlyDeletions(t *testing.T) {
	const self = types.NodeID(1)

	hoists := map[string]bool{
		"Reason":                         true,
		"TargetNode":                     true,
		"OriginNode":                     false,
		"IncludeSelf":                    false,
		"IncludeDERPMap":                 false,
		"IncludeDNS":                     false,
		"IncludeDomain":                  false,
		"IncludePolicy":                  false,
		"PeersChanged":                   false,
		"PeersRemoved":                   true,
		"PeerPatches":                    false,
		"SendAllPeers":                   false,
		"DeletedNodes":                   true,
		"EndedSessions":                  false,
		"RequiresRuntimePeerComputation": false,
		"PingRequest":                    false,
	}

	typ := reflect.TypeFor[Change]()
	require.Len(t, hoists, typ.NumField(), "classify every Change field")

	for field := range typ.Fields() {
		t.Run(field.Name, func(t *testing.T) {
			want, ok := hoists[field.Name]
			require.True(t, ok, "field %s is not classified", field.Name)

			c := NodeRemoved(2, self)[1]
			setNonZero(t, reflect.ValueOf(&c).Elem().FieldByIndex(field.Index), self)

			assert.Equal(t, want, c.isDeletion())
		})
	}
}

func TestChange_Constructors(t *testing.T) {
	tests := []struct {
		name        string
		constructor func() Change
		wantReason  string
		want        Change
	}{
		{
			name:        "FullUpdateResponse",
			constructor: FullUpdate,
			wantReason:  "full update",
			want: Change{
				Reason:         "full update",
				IncludeSelf:    true,
				IncludeDERPMap: true,
				IncludeDNS:     true,
				IncludeDomain:  true,
				IncludePolicy:  true,
				SendAllPeers:   true,
			},
		},
		{
			name:        "PolicyOnlyResponse",
			constructor: PolicyOnly,
			wantReason:  "policy update",
			want: Change{
				Reason:        "policy update",
				IncludePolicy: true,
			},
		},
		{
			name:        "DERPMapResponse",
			constructor: DERPMap,
			wantReason:  "DERP map update",
			want: Change{
				Reason:         "DERP map update",
				IncludeDERPMap: true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := tt.constructor()
			assert.Equal(t, tt.wantReason, r.Reason)
			assert.Equal(t, tt.want, r)
		})
	}
}

func TestSelfUpdate(t *testing.T) {
	r := SelfUpdate(42)
	assert.Equal(t, "self update", r.Reason)
	assert.Equal(t, types.NodeID(42), r.TargetNode)
	assert.True(
		t,
		r.IncludeSelf,
	)
	assert.True(
		t,
		r.IncludeDNS,
		"DNS config derives from the node's own CapMap and Hostinfo",
	)
	assert.True(
		t,
		r.IsSelfOnly(),
	)
}

func TestPolicyAndPeers(t *testing.T) {
	r := PolicyAndPeers(1, 2, 3)
	assert.Equal(t, "policy and peers update", r.Reason)
	assert.True(t, r.IncludePolicy)
	assert.Equal(t, []types.NodeID{1, 2, 3}, r.PeersChanged)
}

func TestPeersChanged(t *testing.T) {
	r := PeersChanged("routes approved", 1, 2)
	assert.Equal(t, "routes approved", r.Reason)
	assert.Equal(t, []types.NodeID{1, 2}, r.PeersChanged)
	assert.False(t, r.IncludePolicy)
}

func TestPeersRemoved(t *testing.T) {
	r := PeersRemoved(1, 2, 3)
	assert.Equal(t, "peers removed", r.Reason)
	assert.Equal(t, []types.NodeID{1, 2, 3}, r.PeersRemoved)
}

func TestNodeRemoved(t *testing.T) {
	rs := NodeRemoved(42, 7, 9)
	require.Len(t, rs, 3)
	assert.Equal(
		t,
		"node removed",
		rs[0].Reason,
	)
	assert.Equal(
		t,
		types.NodeID(42),
		rs[0].TargetNode,
		"the teardown reaches no other node",
	)
	assert.Empty(t, rs[0].PeersRemoved)
	assert.Equal(t, []types.NodeID{42}, rs[0].DeletedNodes)

	for i, peer := range []types.NodeID{7, 9} {
		assert.Equal(
			t,
			peer,
			rs[i+1].TargetNode,
		)
		assert.Equal(
			t,
			[]types.NodeID{42},
			rs[i+1].PeersRemoved,
		)
		assert.Equal(
			t,
			[]types.NodeID{42},
			rs[i+1].DeletedNodes,
			"a peer's removal folds with the tick's other deletions",
		)
		assert.True(t, rs[i+1].isDeletion())
	}
}

func TestPeerPatched(t *testing.T) {
	patch := &tailcfg.PeerChange{NodeID: 1}
	r := PeerPatched("endpoint change", patch)
	assert.Equal(t, "endpoint change", r.Reason)
	assert.Equal(t, []*tailcfg.PeerChange{patch}, r.PeerPatches)
}

func TestChange_Type(t *testing.T) {
	tests := []struct {
		name     string
		response Change
		want     string
	}{
		{
			name:     "full update",
			response: FullUpdate(),
			want:     "full",
		},
		{
			name:     "self only",
			response: SelfUpdate(1),
			want:     "self",
		},
		{
			name:     "policy with runtime computation",
			response: PolicyChange(),
			want:     "policy",
		},
		{
			name:     "patch only",
			response: PeerPatched("test", &tailcfg.PeerChange{NodeID: 1}),
			want:     "patch",
		},
		{
			name:     "peers changed",
			response: PeersChanged("test", 1, 2),
			want:     "peers",
		},
		{
			name:     "peers removed",
			response: PeersRemoved(1, 2),
			want:     "peers",
		},
		{
			name:     "config - DERP map",
			response: DERPMap(),
			want:     "config",
		},
		{
			name:     "config - DNS",
			response: DNSConfig(),
			want:     "config",
		},
		{
			name:     "config - policy only (no runtime)",
			response: PolicyOnly(),
			want:     "config",
		},
		{
			name: "ping request",
			response: Change{
				PingRequest: &tailcfg.PingRequest{URL: "https://example.com"},
				TargetNode:  1,
			},
			want: "ping",
		},
		{
			name:     "empty",
			response: Change{},
			want:     "empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.response.Type()
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestPingNode(t *testing.T) {
	pr := &tailcfg.PingRequest{
		URL:        "https://example.com/ping",
		URLIsNoise: true,
		Log:        true,
	}
	r := PingNode(42, pr)
	assert.Equal(t, "ping node", r.Reason)
	assert.Equal(t, types.NodeID(42), r.TargetNode)
	assert.Equal(t, pr, r.PingRequest)
	assert.True(t, r.IsTargetedToNode())
	assert.False(t, r.IsEmpty())
	assert.Equal(t, "ping", r.Type())
}

func TestCollapseToFullKeepsPings(t *testing.T) {
	const self = types.NodeID(1)

	prA := &tailcfg.PingRequest{URL: "https://example.com/ping/a"}
	prB := &tailcfg.PingRequest{URL: "https://example.com/ping/b"}
	prOther := &tailcfg.PingRequest{URL: "https://example.com/ping/other"}

	tests := []struct {
		name    string
		changes []Change
		want    []Change
	}{
		{
			name:    "nil yields a lone full",
			changes: nil,
			want:    []Change{FullUpdate()},
		},
		{
			name: "state changes are subsumed",
			changes: []Change{
				NodeOnline(2),
				PolicyChange(),
				SelfUpdate(self),
				UserRemoved(),
			},
			want: []Change{FullUpdate()},
		},
		{
			name:    "pings follow the full in order",
			changes: []Change{PingNode(self, prA), NodeOnline(2), PingNode(self, prB)},
			want:    []Change{FullUpdate(), PingNode(self, prA), PingNode(self, prB)},
		},
		{
			name:    "ping for another node is not taken",
			changes: []Change{PingNode(2, prOther), PingNode(self, prA)},
			want:    []Change{FullUpdate(), PingNode(self, prA)},
		},
		{
			name: "merged ping is rescued ping-only",
			changes: []Change{
				PingNode(self, prA).Merge(NodeOnline(3)).Merge(SelfUpdate(self)),
			},
			want: []Change{FullUpdate(), PingNode(self, prA)},
		},
		{
			name:    "untargeted ping is dropped",
			changes: []Change{{Reason: "broadcast ping", PingRequest: prA}},
			want:    []Change{FullUpdate()},
		},
		{
			name: "fulls never stack",
			changes: []Change{
				FullUpdate(),
				PingNode(self, prA),
				UserAdded(),
				FullUpdate(),
			},
			want: []Change{FullUpdate(), PingNode(self, prA)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CollapseToFull(self, tt.changes)
			assert.Equal(t, tt.want, got)

			require.NotEmpty(t, got)
			assert.True(t, got[0].IsFull(), "first entry must be the full")

			for _, c := range got[1:] {
				assert.False(t, c.IsFull(), "only one full per collapse")
				assert.Equal(
					t,
					PingNode(self, c.PingRequest),
					c,
					"rescued entries are ping-only",
				)
			}
		})
	}
}

func TestUniqueNodeIDs(t *testing.T) {
	tests := []struct {
		name  string
		input []types.NodeID
		want  []types.NodeID
	}{
		{
			name:  "nil input",
			input: nil,
			want:  nil,
		},
		{
			name:  "empty input",
			input: []types.NodeID{},
			want:  nil,
		},
		{
			name:  "single element",
			input: []types.NodeID{1},
			want:  []types.NodeID{1},
		},
		{
			name:  "no duplicates",
			input: []types.NodeID{1, 2, 3},
			want:  []types.NodeID{1, 2, 3},
		},
		{
			name:  "with duplicates",
			input: []types.NodeID{3, 1, 2, 1, 3},
			want:  []types.NodeID{1, 2, 3},
		},
		{
			name:  "all same",
			input: []types.NodeID{5, 5, 5, 5},
			want:  []types.NodeID{5},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := uniqueNodeIDs(tt.input)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestNodeOnlineOfflineForSubnetRouter(t *testing.T) {
	route := netip.MustParsePrefix("10.0.0.0/24")
	router := types.Node{
		ID:             1,
		Hostinfo:       &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}},
		ApprovedRoutes: []netip.Prefix{route},
	}
	view := router.View()
	require.True(t, view.IsSubnetRouter(), "test node must be a subnet router")

	seen := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)

	tests := []struct {
		name       string
		got        Change
		wantOnline bool
		wantSeen   *time.Time
	}{
		{
			name:       "online",
			got:        NodeOnline(view.ID()),
			wantOnline: true,
		},
		{
			name:       "offline",
			got:        NodeOffline(view.ID(), seen),
			wantOnline: false,
			wantSeen:   &seen,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// A subnet router's online/offline transition rides the lightweight
			// peer patch, not a full update: the gated PolicyChange that
			// State.Connect/Disconnect emit owns the netmap recompute.
			assert.False(
				t,
				tt.got.IsFull(),
				"subnet router online/offline must be a peer patch, not a full update",
			)

			require.NotEmpty(
				t,
				tt.got.PeerPatches,
				"expected an online/offline peer patch",
			)

			patch := tt.got.PeerPatches[0]
			assert.Equal(t, view.ID().NodeID(), patch.NodeID)

			require.NotNil(t, patch.Online)
			assert.Equal(t, tt.wantOnline, *patch.Online)
			assert.Equal(t, tt.wantSeen, patch.LastSeen)
		})
	}
}

// TestNodeKeyRotatedEmitsPatchNotWholeNode proves a relogin is delivered to
// peers as an incremental peer patch, not a whole-node add. A whole-node add is
// non-patchifiable on the tailscale client whenever Hostinfo changed (which it
// does on relogin), forcing the broken NodeMutationAdd path that strands a
// re-keyed, momentarily-endpoint-less peer.
func TestNodeKeyRotatedEmitsPatchNotWholeNode(t *testing.T) {
	expiry := time.Now().Add(24 * time.Hour).UTC()
	node := types.Node{
		ID:        7,
		NodeKey:   key.NewNode().Public(),
		DiscoKey:  key.NewDisco().Public(),
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.168.1.9:41641")},
		Expiry:    &expiry,
	}
	view := node.View()

	c := NodeKeyRotated(view)

	assert.False(t, c.IsFull(), "relogin must be a peer patch, not a full update")
	assert.Empty(t, c.PeersChanged, "relogin must not emit a whole-node PeersChanged")
	require.Len(t, c.PeerPatches, 1, "relogin must emit exactly one peer patch")

	patch := c.PeerPatches[0]
	assert.Equal(t, view.ID().NodeID(), patch.NodeID)
	require.NotNil(t, patch.Key, "patch must carry the rotated NodeKey")
	assert.Equal(t, node.NodeKey, *patch.Key)
	require.NotNil(
		t,
		patch.KeyExpiry,
		"patch must carry KeyExpiry to (un)expire the peer",
	)
	assert.Equal(
		t,
		expiry,
		*patch.KeyExpiry,
	)
	assert.Equal(
		t,
		[]netip.AddrPort(node.Endpoints),
		patch.Endpoints,
		"patch must carry endpoints",
	)
}

// TestNodeKeyRotatedSendsExpiryInUTC proves the patch carries the expiry in
// UTC, as [types.NodeView.TailNode] does. PostgreSQL loads it in the server's
// zone, where an expiry late in 9999 is already in the year 10000, which
// json.Marshal refuses.
func TestNodeKeyRotatedSendsExpiryInUTC(t *testing.T) {
	latest := time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
	loaded := latest.In(time.FixedZone("", 60*60))

	c := NodeKeyRotated((&types.Node{ID: 7, Expiry: &loaded}).View())
	require.Len(t, c.PeerPatches, 1)

	_, err := json.Marshal(c.PeerPatches[0])
	require.NoError(t, err)
	assert.True(t, latest.Equal(*c.PeerPatches[0].KeyExpiry))
}
