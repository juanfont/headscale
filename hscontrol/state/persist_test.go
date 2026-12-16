package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/policy"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
	"zombiezen.com/go/postgrestest"
)

// persistTestSetup pre-creates a sqlite database on disk with a single
// registered node, then constructs a State that loads it. The on-disk
// path is returned so the test can close the State and re-open one
// against the same file to simulate a server restart. The State is
// closed when the test ends, and may be closed before for the restart;
// persistTestReopen handles the second State's lifecycle.
func persistTestSetup(t *testing.T) (string, *State, types.NodeID) {
	t.Helper()

	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	// Each close is registered as its part is made; both are safe to repeat.
	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	user := database.CreateUserForTest("persist-user")
	node := database.CreateRegisteredNodeForTest(user, "persist-node")

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	return dbPath, s, node.ID
}

// persistTestReopen constructs a fresh State pointed at the same
// sqlite file and registers a cleanup to close it at the end of the
// test. Use it to simulate a server restart after the first State has
// been explicitly closed by the caller.
func persistTestReopen(t *testing.T, dbPath string) *State {
	t.Helper()

	s, err := NewState(t.Context(), persistTestConfig(dbPath))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	return s
}

func persistTestConfig(dbPath string) *types.Config {
	prefixV4 := netip.MustParsePrefix("100.64.0.0/10")
	prefixV6 := netip.MustParsePrefix("fd7a:115c:a1e0::/48")

	return &types.Config{
		Database: types.DatabaseConfig{
			Type: types.DatabaseSqlite,
			Sqlite: types.SqliteConfig{
				Path: dbPath,
				// WAL as in production: a commit then needs no fsync.
				WriteAheadLog: true,
			},
		},
		Prefixes:  types.PrefixesConfig{V4: &prefixV4, V6: &prefixV6, Allocation: types.IPAllocationStrategySequential},
		DNSConfig: types.DNSConfig{BaseDomain: "headscale.test"},
		Policy: types.PolicyConfig{
			Mode: types.PolicyModeDB,
		},
		Tuning: types.Tuning{
			NodeStoreBatchSize:    TestBatchSize,
			NodeStoreBatchTimeout: TestBatchTimeout,
		},
	}
}

func TestLoadedDuplicateNamesAreResolvedInMemory(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)
	cfg.DNSConfig.ExtraRecords = []tailcfg.DNSRecord{
		{Name: "grafana." + cfg.DNSConfig.BaseDomain, Type: "A", Value: "100.64.0.100"},
	}
	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("loaded-name-user")
	long := strings.Repeat("a", 63)
	stored := []string{"db", "db", "DB", "", "grafana", "db-1", "x", "x", "x-1", long, strings.ToUpper(long)}
	want := []string{"db", "db-2", "DB-3", "", "grafana", "db-1", "x", "x-2", "x-1", long, strings.ToUpper(long[:61]) + "-1"}

	ids := make([]types.NodeID, 0, len(stored))
	for _, name := range stored {
		node := database.CreateRegisteredNodeForTest(user)
		require.NoError(t, database.DB.Model(&types.Node{}).Where("id = ?", node.ID).
			Update("given_name", name).Error)
		ids = append(ids, node.ID)
	}

	require.NoError(t, database.Close())

	for range 2 {
		s, err := NewState(t.Context(), cfg)
		require.NoError(t, err)

		for i, id := range ids {
			node, ok := s.GetNodeByID(id)
			require.True(t, ok)
			assert.Equal(t, want[i], node.GivenName())

			row, err := s.db.GetNodeByID(id)
			require.NoError(t, err)
			assert.Equal(t, stored[i], row.GivenName,
				"startup must not write the repair")
		}

		require.NoError(t, s.Close())
	}
}

// TestUserReadsTakeTheirContext: a read of users whose request ended does not
// wait for the database connection: with SQLite's one connection held, it
// returns at once.
func TestUserReadsTakeTheirContext(t *testing.T) {
	s, err := NewState(t.Context(), persistTestConfig(t.TempDir()+"/headscale.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("alice")

	held := s.db.DB.Begin()
	require.NoError(t, held.Error)

	defer held.Rollback()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	for name, read := range map[string]func() error{
		"page": func() error {
			_, err := s.ListUsersPage(ctx, &types.User{}, 0, 10)
			return err
		},
		"by ID": func() error {
			_, err := s.GetUserByIDContext(ctx, types.UserID(user.ID))
			return err
		},
	} {
		done := make(chan error, 1)

		go func() { done <- read() }()

		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled, name)
		case <-time.After(5 * time.Second):
			t.Fatalf("%s waited for the connection", name)
		}
	}
}

// TestPersistEmptyApprovedRoutes covers the State.SetApprovedRoutes
// path. The gRPC handler builds the slice via append from a nil
// declaration, so when the operator passes `-r ""` the persist layer
// receives a nil []netip.Prefix. GORM's struct Updates skips nil
// slices, so the column would stay populated with the previously
// approved routes and a restart would re-apply them.
func TestPersistEmptyApprovedRoutes(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)

	route := netip.MustParsePrefix("10.0.0.0/8")

	_, _, err := s.SetApprovedRoutes(nodeID, []netip.Prefix{route})
	require.NoError(t, err)

	gotAfterApprove, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	require.Equal(t, []netip.Prefix{route}, gotAfterApprove.ApprovedRoutes.List(),
		"approved_routes should hold the seeded route")

	var noRoutes []netip.Prefix

	_, _, err = s.SetApprovedRoutes(nodeID, noRoutes)
	require.NoError(t, err)

	gotAfterClear, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	assert.Empty(t, gotAfterClear.ApprovedRoutes,
		"approved_routes should be empty after rejecting all routes, got %v",
		gotAfterClear.ApprovedRoutes)

	require.NoError(t, s.Close())

	s2 := persistTestReopen(t, dbPath)

	nv, ok := s2.GetNodeByID(nodeID)
	require.True(t, ok, "node should be loaded from DB after restart")
	assert.Empty(t, nv.AsStruct().ApprovedRoutes,
		"after restart, NodeStore should reflect the cleared routes")
}

// TestPersistEmptyTags exercises the same persist path for the tags
// column. State.SetNodeTags rejects an empty slice at the API level
// (tags are one-way), so the test drives the bug surface directly via
// NodeStore + persistNodeAndRefreshPolicy, which is the same code path the public
// SetApprovedRoutes call exercises.
func TestPersistEmptyTags(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)

	_, ok := s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.Tags = []string{"tag:test"}
	})
	require.True(t, ok)

	seeded, ok := s.nodeStore.GetNode(nodeID)
	require.True(t, ok)

	_, _, err := s.persistNodeAndRefreshPolicy(seeded, s.polMan.NodesGeneration())
	require.NoError(t, err)

	gotAfterSeed, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	require.Equal(t, []string{"tag:test"}, gotAfterSeed.Tags.List(),
		"tags should hold the seeded value")

	cleared, ok := s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.Tags = nil
	})
	require.True(t, ok)

	_, _, err = s.persistNodeAndRefreshPolicy(cleared, s.polMan.NodesGeneration())
	require.NoError(t, err)

	gotAfterClear, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	assert.Empty(t, gotAfterClear.Tags,
		"tags should be empty after clear, got %v", gotAfterClear.Tags)

	require.NoError(t, s.Close())

	s2 := persistTestReopen(t, dbPath)

	nv, ok := s2.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Empty(t, nv.AsStruct().Tags,
		"after restart, NodeStore should reflect the cleared tags")
}

// TestPersistEmptyEndpoints covers the endpoints column. Endpoints
// arrive via MapRequest in production; the test reaches the persist
// layer directly because the bug is in serialization, not in
// upstream parsing.
func TestPersistEmptyEndpoints(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)

	endpoint := netip.MustParseAddrPort("198.51.100.1:41641")

	_, ok := s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.Endpoints = []netip.AddrPort{endpoint}
	})
	require.True(t, ok)

	seeded, ok := s.nodeStore.GetNode(nodeID)
	require.True(t, ok)

	_, _, err := s.persistNodeAndRefreshPolicy(seeded, s.polMan.NodesGeneration())
	require.NoError(t, err)

	gotAfterSeed, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	require.Equal(t, []netip.AddrPort{endpoint}, gotAfterSeed.Endpoints.List(),
		"endpoints should hold the seeded value")

	cleared, ok := s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.Endpoints = nil
	})
	require.True(t, ok)

	_, _, err = s.persistNodeAndRefreshPolicy(cleared, s.polMan.NodesGeneration())
	require.NoError(t, err)

	gotAfterClear, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	assert.Empty(t, gotAfterClear.Endpoints,
		"endpoints should be empty after clear, got %v", gotAfterClear.Endpoints)

	require.NoError(t, s.Close())

	s2 := persistTestReopen(t, dbPath)

	nv, ok := s2.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Empty(t, nv.AsStruct().Endpoints,
		"after restart, NodeStore should reflect the cleared endpoints")
}

func TestSetLastControlAddressPersists(t *testing.T) {
	for _, test := range []struct {
		name string
		addr string
		want string
	}{
		{name: "IPv4", addr: "203.0.113.10", want: "203.0.113.10"},
		{name: "IPv6", addr: "2001:db8::10", want: "2001:db8::10"},
		{name: "IPv4-mapped", addr: "::ffff:203.0.113.44", want: "203.0.113.44"},
		{name: "zoned", addr: "fe80::1%eth0", want: "fe80::1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dbPath, s, nodeID := persistTestSetup(t)
			want := netip.MustParseAddr(test.want)

			require.NoError(t, s.SetLastControlAddress(nodeID, netip.MustParseAddr(test.addr)))
			require.NoError(t, s.SetLastControlAddress(nodeID, netip.MustParseAddr(test.addr)))

			nv, ok := s.GetNodeByID(nodeID)
			require.True(t, ok)
			assert.Equal(t, want, nv.LastControlAddress().Get())

			_, err := s.UpdateNodeFromMapRequest(nodeID, tailcfg.MapRequest{
				NodeKey:  nv.NodeKey(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "updated-after-control-address"},
			})
			require.NoError(t, err)

			stored, err := s.DB().GetNodeByID(nodeID)
			require.NoError(t, err)
			require.NotNil(t, stored.LastControlAddress)
			assert.Equal(t, want, *stored.LastControlAddress,
				"an unrelated node update must preserve the address")

			require.NoError(t, s.Close())
			s2 := persistTestReopen(t, dbPath)

			reloaded, ok := s2.GetNodeByID(nodeID)
			require.True(t, ok)
			require.True(t, reloaded.LastControlAddress().Valid())
			assert.Equal(t, want, reloaded.LastControlAddress().Get())
		})
	}
}

func TestSetLastControlAddressRejects(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)

	require.ErrorIs(t, s.SetLastControlAddress(nodeID, netip.Addr{}),
		ErrInvalidLastControlAddress)
	require.ErrorIs(t, s.SetLastControlAddress(nodeID+999, netip.MustParseAddr("192.0.2.1")),
		ErrNodeNotInNodeStore)

	stored, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err, "a rejected address must leave the node readable")
	assert.Nil(t, stored.LastControlAddress)
}

// TestRegistrationRejectsNodeKeyClaimedByAnotherMachine proves a new
// registration cannot claim a NodeKey already bound to a different machine.
// NodeKeys are public (peers learn them from the netmap), so without this
// check an authenticated party can register a node carrying a victim's
// NodeKey. That poisons the NodeStore NodeKey index (a map keyed on NodeKey,
// last writer wins), so the victim's MapRequest resolves to the attacker's
// node and is rejected by getAndValidateNode's MachineKey check (noise.go) —
// a denial of service against the victim. getAndValidateNode already enforces
// a 1:1 NodeKey<->MachineKey binding at poll time; this enforces the same
// invariant at registration time.
func TestRegistrationRejectsNodeKeyClaimedByAnotherMachine(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("nk-user")
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	sharedNodeKey := key.NewNode()

	_, err = s.createAndSaveNewNode(newNodeParams{
		User:           *user,
		MachineKey:     key.NewMachine().Public(),
		NodeKey:        sharedNodeKey.Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       "victim",
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)

	// A different machine tries to register carrying the victim's NodeKey.
	_, err = s.createAndSaveNewNode(newNodeParams{
		User:           *user,
		MachineKey:     key.NewMachine().Public(),
		NodeKey:        sharedNodeKey.Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       "attacker",
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.Error(t, err,
		"registering a NodeKey already bound to another machine must be rejected")
}

// TestRegistrationKeepsRequestTagsIntact guards the node's reported
// Hostinfo.RequestTags against the in-place sort/compact that derives the
// approved tag set: the two must not share a backing array.
func TestRegistrationKeepsRequestTagsIntact(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("tagger")
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	_, err = s.SetPolicy([]byte(`{"tagOwners":{"tag:a":["tagger@"],"tag:b":["tagger@"]}}`))
	require.NoError(t, err)

	node, err := s.createAndSaveNewNode(newNodeParams{
		User:           *user,
		MachineKey:     key.NewMachine().Public(),
		NodeKey:        key.NewNode().Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       "node",
		Hostinfo:       &tailcfg.Hostinfo{RequestTags: []string{"tag:b", "tag:a", "tag:a"}},
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)

	assert.Equal(t, []string{"tag:a", "tag:b"}, node.Tags().AsSlice())
	assert.Equal(t, []string{"tag:b", "tag:a", "tag:a"}, node.Hostinfo().RequestTags().AsSlice(),
		"reported RequestTags rewritten by tag approval")
}

// TestReauthRejectsNodeKeyClaimedByAnotherMachine proves the re-auth/update
// path enforces the same 1:1 NodeKey<->MachineKey binding as the create path
// (TestRegistrationRejectsNodeKeyClaimedByAnotherMachine) and the poll path
// (getAndValidateNode). Without it, a node re-authenticating could rotate its
// NodeKey to a victim's, poisoning the NodeStore NodeKey index so the victim's
// MapRequest resolves to the attacker's node and is rejected — a DoS.
func TestReauthRejectsNodeKeyClaimedByAnotherMachine(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	attacker := database.CreateUserForTest("attacker")
	victim := database.CreateUserForTest("victim")
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	victimNodeKey := key.NewNode()
	attackerMachine := key.NewMachine()

	// Victim's node holds victimNodeKey.
	_, err = s.createAndSaveNewNode(newNodeParams{
		User:           *victim,
		MachineKey:     key.NewMachine().Public(),
		NodeKey:        victimNodeKey.Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       "victim",
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)

	// Attacker registers its own node.
	attackerNode, err := s.createAndSaveNewNode(newNodeParams{
		User:           *attacker,
		MachineKey:     attackerMachine.Public(),
		NodeKey:        key.NewNode().Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       "attacker",
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)

	// Attacker re-authenticates its own node but supplies the victim's NodeKey.
	_, _, err = s.applyAuthNodeUpdate(authNodeUpdateParams{
		ExistingNode: attackerNode,
		RegData: &types.RegistrationData{
			MachineKey: attackerMachine.Public(),
			NodeKey:    victimNodeKey.Public(),
			Hostname:   "attacker",
			Hostinfo:   &tailcfg.Hostinfo{},
		},
		Hostname:       "attacker",
		User:           attacker,
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.Error(t, err,
		"re-auth claiming a NodeKey bound to another machine must be rejected")
}

// TestReauthPreservesEndpointsWhenClientOmitsThem proves the re-auth/update
// path keeps a node's live WireGuard endpoints when the originating
// RegisterRequest carried none. Web/OIDC relogins report endpoints via
// MapRequest, not register, so RegData.Endpoints is empty; wiping the stored
// endpoints would advertise the re-keyed node to peers endpoint-less, which
// drives head/unstable tailscale clients into one-way disco-deafness.
func TestReauthPreservesEndpointsWhenClientOmitsThem(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("user")
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	machine := key.NewMachine()
	endpoints := []netip.AddrPort{
		netip.MustParseAddrPort("192.168.1.5:41641"),
		netip.MustParseAddrPort("10.0.0.5:41641"),
	}

	// Node is registered and has reported live endpoints (as after its first
	// MapRequest).
	node, err := s.createAndSaveNewNode(newNodeParams{
		User:           *user,
		MachineKey:     machine.Public(),
		NodeKey:        key.NewNode().Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       "node",
		Endpoints:      endpoints,
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)
	require.Equal(t, endpoints, node.Endpoints().AsSlice(),
		"precondition: node has live endpoints")

	// Node re-authenticates, rotating its NodeKey. The RegisterRequest carries
	// no endpoints.
	updated, _, err := s.applyAuthNodeUpdate(authNodeUpdateParams{
		ExistingNode: node,
		RegData: &types.RegistrationData{
			MachineKey: machine.Public(),
			NodeKey:    key.NewNode().Public(),
			Hostname:   "node",
			Hostinfo:   &tailcfg.Hostinfo{},
			Endpoints:  nil,
		},
		Hostname:       "node",
		User:           user,
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)

	assert.Equal(t, endpoints, updated.Endpoints().AsSlice(),
		"re-auth without reported endpoints must preserve the node's live endpoints")
}

// TestReauthChange covers the decision both re-auth paths share: a keys-only
// relogin must be an incremental peer patch (so the tailscale client takes its
// fast patch path), never a whole-node add (which strands a re-keyed,
// momentarily-endpoint-less peer disco-deaf); a relogin peers read as before
// sends nothing; a policy change forces a full recompute; a new node is a
// whole-node add.
func TestReauthChange(t *testing.T) {
	n := types.Node{
		ID:       7,
		NodeKey:  key.NewNode().Public(),
		DiscoKey: key.NewDisco().Public(),
	}
	node := n.View()

	keys := reauthChange(node, reloginKeys, false)
	assert.Len(t, keys.PeerPatches, 1, "relogin must be a peer patch")
	assert.Empty(t, keys.PeersChanged, "relogin must not be a whole-node add")

	assert.True(t, reauthChange(node, reloginNone, false).IsEmpty(),
		"a relogin peers read as before must send nothing")

	added := reauthChange(node, reloginWhole, false)
	assert.Empty(t, added.PeerPatches)
	assert.Len(t, added.PeersChanged, 1, "a new node must be a whole-node add")

	pol := reauthChange(node, reloginKeys, true)
	assert.Empty(t, pol.PeerPatches, "a policy change must not be a peer patch")
	assert.Empty(t, pol.PeersChanged)
	assert.False(t, pol.IsEmpty(), "a policy change must be non-empty")
}

// TestReloginChanged covers which relogins may ride the key-rotation patch:
// one that flips Expired or changes Hostinfo peers read must not, as
// [tailcfg.PeerChange] carries neither (#3531); one on the same keys and
// expiry needs nothing at all.
func TestReloginChanged(t *testing.T) {
	now := time.Now()
	past, future := now.Add(-time.Minute), now.Add(time.Hour)

	node := func(expiry time.Time, hi tailcfg.Hostinfo) types.NodeView {
		n := types.Node{
			NodeKey:  key.NewNode().Public(),
			DiscoKey: key.NewDisco().Public(),
			Expiry:   &expiry,
			Hostinfo: &hi,
		}

		return n.View()
	}

	hi := tailcfg.Hostinfo{Hostname: "node", OS: "linux"}
	withOSVersion, withService := hi, hi
	withOSVersion.OSVersion = "6.1"
	withService.Services = []tailcfg.Service{{Proto: tailcfg.PeerAPI4, Port: 4242}}

	same := node(future, hi)
	renewedNode := same.AsStruct()
	renewedNode.Expiry = new(future.Add(time.Hour))
	renewed := renewedNode.View()

	tests := []struct {
		name          string
		before, after types.NodeView
		want          relogin
	}{
		{name: "keys", before: node(future, hi), after: node(future, hi), want: reloginKeys},
		{name: "hostinfo peers do not read", before: node(future, hi), after: node(future, withOSVersion), want: reloginKeys},
		{name: "un-expired", before: node(past, hi), after: node(future, hi), want: reloginWhole},
		{name: "hostinfo peers read", before: node(future, hi), after: node(future, withService), want: reloginWhole},
		{name: "same keys", before: same, after: same, want: reloginNone},
		{name: "same keys, new expiry", before: same, after: renewed, want: reloginKeys},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, reloginChanged(tt.before, tt.after, now))
		})
	}
}

// TestPreAuthKeyReauthRejectsNodeKeyClaimedByAnotherMachine is the pre-auth-key
// analogue of TestReauthRejectsNodeKeyClaimedByAnotherMachine: re-registering
// via a pre-auth key must enforce the same 1:1 NodeKey<->MachineKey binding the
// auth path and poll-time validation enforce, so a node cannot rotate its key
// to a victim's and poison the NodeStore NodeKey index.
func TestPreAuthKeyReauthRejectsNodeKeyClaimedByAnotherMachine(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	attacker := s.CreateUserForTest("attacker")
	victim := s.CreateUserForTest("victim")

	victimMachine := key.NewMachine()
	victimNodeKey := key.NewNode()
	_, err = s.createAndSaveNewNode(newNodeParams{
		User:           *victim,
		MachineKey:     victimMachine.Public(),
		NodeKey:        victimNodeKey.Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       "victim",
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)

	// Attacker registers its own node with a reusable pre-auth key.
	pak, err := s.CreatePreAuthKey(attacker.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	attackerMachine := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "attacker"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}
	_, _, err = s.HandleNodeFromPreAuthKey(regReq, attackerMachine.Public())
	require.NoError(t, err)

	// Attacker re-registers its own node but supplies the victim's NodeKey.
	attack := regReq
	attack.NodeKey = victimNodeKey.Public()
	_, _, err = s.HandleNodeFromPreAuthKey(attack, attackerMachine.Public())
	require.ErrorIs(t, err, ErrNodeKeyInUse,
		"pre-auth-key re-registration claiming another machine's NodeKey must be rejected")

	// The victim still owns its NodeKey.
	owner, ok := s.GetNodeByNodeKey(victimNodeKey.Public())
	require.True(t, ok)
	require.Equal(t, victimMachine.Public(), owner.MachineKey(),
		"victim's NodeKey index entry must be untouched")
}

var (
	errInjectedNodeUpdate       = errors.New("injected node update failure")
	errInjectedNodeDelete       = errors.New("injected node delete failure")
	errInjectedPolicyNodeUpdate = errors.New("injected policy node update failure")
)

type failingSetNodesPolicyManager struct {
	policy.PolicyManager
}

func (failingSetNodesPolicyManager) SetNodes(views.Slice[types.NodeView]) (bool, error) {
	return false, errInjectedPolicyNodeUpdate
}

func TestDeleteNodeTwiceReleasesAddressOnce(t *testing.T) {
	prefix := netip.MustParsePrefix("100.64.0.0/30")
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	cfg.Prefixes.V4 = &prefix
	cfg.Prefixes.V6 = nil
	cfg.Prefixes.Allocation = types.IPAllocationStrategyRandom

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("delete-user")
	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)
	node, _, err := s.HandleNodeFromPreAuthKey(tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "delete-node"},
	}, key.NewMachine().Public())
	require.NoError(t, err)

	stale := node

	_, _, err = s.ipAlloc.Next()
	require.NoError(t, err)
	_, err = s.DeleteNode(node)
	require.NoError(t, err)
	reissued, _, err := s.ipAlloc.Next()
	require.NoError(t, err)
	require.Equal(t, node.IPv4().Get(), *reissued)

	changes, err := s.DeleteNode(stale)
	require.ErrorIs(t, err, ErrNodeNotInNodeStore)
	assert.Empty(t, changes)

	_, _, err = s.ipAlloc.Next()
	require.ErrorIs(t, err, db.ErrCouldNotAllocateIP)
}

func TestPersistDuringDeleteDoesNotResurrectNode(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	s.nodeStore.Stop()

	entered, release := make(chan struct{}), make(chan struct{})

	var enteredOnce sync.Once

	s.nodeStore = NewNodeStore(
		types.Nodes{node.AsStruct()},
		func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
			if len(nodes) == 0 {
				enteredOnce.Do(func() { close(entered) })
				<-release
			}

			return nil
		},
		TestBatchSize,
		TestBatchTimeout,
	)
	s.nodeStore.Start()

	var releaseOnce sync.Once

	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })

	deleteDone := make(chan error, 1)

	go func() {
		_, err := s.DeleteNode(node)
		deleteDone <- err
	}()

	<-entered

	persistDone := make(chan error, 1)

	go func() {
		_, err := s.persistNode(node)
		persistDone <- err
	}()

	select {
	case err := <-persistDone:
		require.ErrorIs(t, err, ErrNodeNotInNodeStore, "the row is gone")
	case <-time.After(time.Second):
		t.Error("persist blocked behind the NodeStore delete")
	}

	_, err := s.db.GetNodeByID(nodeID)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)
	releaseOnce.Do(func() { close(release) })
	require.NoError(t, <-deleteDone)
}

// TestPersistOfAGoneRowFails: a write whose row was deleted after it read
// the NodeStore, as by the delete of the node's user before the NodeStore
// learns, says the node is gone; it once said it had written.
func TestPersistOfAGoneRowFails(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	require.NoError(t, s.db.DB.Unscoped().Delete(&types.Node{}, nodeID).Error)

	_, _, err := s.SetNodeExpiry(nodeID, new(time.Now().Add(time.Hour)))
	require.ErrorIs(t, err, ErrNodeNotInNodeStore)

	_, err = s.db.GetNodeByID(nodeID)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound, "and wrote nothing")
}

func TestDeleteNodeKeepsStoreOnDBFailure(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	require.NoError(t, s.db.DB.Callback().Delete().Before("gorm:delete").
		Register("fail_node_delete", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				_ = tx.AddError(errInjectedNodeDelete)
			}
		}))
	t.Cleanup(func() { _ = s.db.DB.Callback().Delete().Remove("fail_node_delete") })

	c, err := s.DeleteNode(node)
	require.NoError(t, s.db.DB.Callback().Delete().Remove("fail_node_delete"))
	require.ErrorIs(t, err, errInjectedNodeDelete)
	assert.Empty(t, c, "an uncommitted deletion must not stop the node's session")

	_, ok = s.GetNodeByID(nodeID)
	assert.True(t, ok, "a database failure must leave the in-memory node available")

	_, err = s.db.GetNodeByID(nodeID)
	assert.NoError(t, err, "a failed deletion must leave the durable node row available")
}

func TestDeleteNodeReturnsRemovalOnPolicyFailure(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("persist-user")
	nodeID := database.CreateRegisteredNodeForTest(user, "persist-node").ID
	peerID := database.CreateRegisteredNodeForTest(user, "persist-peer").ID

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	// Fail the writer's refresh too: it shares the policy manager, and a
	// refresh it applied is not retried by the caller.
	nodes := make(types.Nodes, 0, s.nodeStore.ListNodes().Len())
	for _, nv := range s.nodeStore.ListNodes().All() {
		nodes = append(nodes, nv.AsStruct())
	}

	s.nodeStore.Stop()
	s.polMan = failingSetNodesPolicyManager{PolicyManager: s.polMan}
	s.nodeStore = NewNodeStore(nodes, policyPeersFunc(s.polMan), TestBatchSize, TestBatchTimeout)
	s.nodeStore.Start()

	cs, err := s.DeleteNode(node)
	require.ErrorIs(t, err, errInjectedPolicyNodeUpdate)
	require.GreaterOrEqual(t, len(cs), 2)
	assert.Equal(t, []types.NodeID{nodeID}, cs[0].DeletedNodes,
		"a committed deletion must identify the session to stop")
	assert.Equal(t, peerID, cs[1].TargetNode,
		"a committed deletion must still notify peers")
	assert.Equal(t, []types.NodeID{nodeID}, cs[1].PeersRemoved,
		"a committed deletion must still notify peers")

	_, ok = s.GetNodeByID(nodeID)
	assert.False(t, ok, "a committed deletion must remove the in-memory node")

	_, err = s.db.GetNodeByID(nodeID)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound,
		"a committed deletion must remove the durable node row")
}

// TestPreAuthKeyReauthRevertsNodeStoreOnDBFailure ensures a failed database
// write during pre-auth-key re-registration does not leave the NodeStore
// holding a node key that was never persisted: a restart would reload the old
// row and the client's current key would no longer resolve, locking it out.
// TestConcurrentDeleteNodesShareNodeStoreBatch deletes two nodes at once with
// a NodeStore that applies a batch only when it holds two writes. Holding
// persistMu across the NodeStore write gave every delete a batch, and so a
// peer map build, of its own; under churn that serialised deletion behind one
// rebuild each.
func TestConcurrentDeleteNodesShareNodeStoreBatch(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	cfg.Tuning.NodeStoreBatchSize = 2
	cfg.Tuning.NodeStoreBatchTimeout = time.Hour

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("delete-batch-user")
	nodes := database.CreateRegisteredNodesForTest(user, 2, "delete-batch-node")

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	var wg sync.WaitGroup

	for _, n := range nodes {
		node, ok := s.GetNodeByID(n.ID)
		require.True(t, ok)

		wg.Go(func() {
			_, err := s.DeleteNode(node)
			assert.NoError(t, err)
		})
	}

	done := make(chan struct{})

	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("concurrent deletes must be able to share a NodeStore batch")
	}

	for _, n := range nodes {
		_, ok := s.GetNodeByID(n.ID)
		assert.False(t, ok, "deleted node must be gone from the NodeStore")
	}
}

func TestPreAuthKeyReauthRevertsNodeStoreOnDBFailure(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("reauth-user")

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "reauth-node"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}
	node, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)

	origNodeKey := node.NodeKey()

	// Fail the node row update so the re-registration's database write errors
	// after the NodeStore has already been mutated. A session connects during
	// the write; the rollback must not undo it.
	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("fail_node_update", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				s.Connect(node.ID())

				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))

	reReg := regReq
	reReg.NodeKey = key.NewNode().Public() // rotate -> NodeStore mutation, then DB write fails
	_, _, err = s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, s.db.DB.Callback().Update().Remove("fail_node_update"))
	require.Error(t, err, "re-registration must fail when the database write fails")

	got, ok := s.nodeStore.GetNode(node.ID())
	require.True(t, ok)
	require.Equal(t, origNodeKey, got.NodeKey(),
		"NodeStore must revert to the persisted node key when the write fails")

	online, known := got.IsOnline().GetOk()
	require.True(t, known)
	require.True(t, online, "rollback dropped the session that connected during the write")
}

// TestConcurrentPreAuthKeyRegistrationSameMachineKey ensures concurrent
// registrations of the same machine key resolve to a single node. Without
// serialising the find-then-create section, each request sees "no existing
// node" and creates its own, leaving duplicate nodes and IP allocations for
// one machine.
func TestConcurrentPreAuthKeyRegistrationSameMachineKey(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("concurrent-user")

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()

	const n = 12

	var wg sync.WaitGroup

	start := make(chan struct{})
	errs := make(chan error, n)

	for range n {
		wg.Go(func() {
			regReq := tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "concurrent-node"},
				Expiry:   time.Now().Add(24 * time.Hour),
			}

			<-start

			_, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
			errs <- err
		})
	}

	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}

	require.Equal(t, 1, s.ListNodes().Len(),
		"concurrent registrations of one machine key must yield a single node")
	require.Zero(t, s.registerLocks.Size(),
		"registration locks must not outlive the registrations using them")
}

// TestRejectedRegistrationLeavesNoRegisterLock pins that a refused
// registration keeps nothing. The lock is taken before the pre-auth key is
// checked, so a client without a credential reaches it with as many machine
// keys as it likes.
func TestRejectedRegistrationLeavesNoRegisterLock(t *testing.T) {
	s, err := NewState(t.Context(), persistTestConfig(t.TempDir()+"/headscale.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	for range 100 {
		_, _, err := s.HandleNodeFromPreAuthKey(tailcfg.RegisterRequest{
			Auth:    &tailcfg.RegisterResponseAuth{AuthKey: "not-a-key"},
			NodeKey: key.NewNode().Public(),
		}, key.NewMachine().Public())
		require.Error(t, err)
	}

	require.Zero(t, s.registerLocks.Size())
}

// TestLockRegistrationSerialisesSameMachineKey pins that dropping unused
// locks never lets two registrations of one machine key run at once.
func TestLockRegistrationSerialisesSameMachineKey(t *testing.T) {
	s, err := NewState(t.Context(), persistTestConfig(t.TempDir()+"/headscale.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	machineKey := key.NewMachine().Public()

	var (
		wg      sync.WaitGroup
		holders atomic.Int32
		overlap atomic.Bool
	)

	for range 64 {
		wg.Go(func() {
			defer s.lockRegistration(machineKey)()

			if holders.Add(1) != 1 {
				overlap.Store(true)
			}

			runtime.Gosched()
			holders.Add(-1)
		})
	}

	wg.Wait()

	require.False(t, overlap.Load(), "two registrations held the lock at once")
	require.Zero(t, s.registerLocks.Size())
}

// TestUpdatePolicyManagerUsersUnchangedKeepsSnapshot ensures re-sending the
// same user list does not rebuild peer adjacency, while a real user change
// does.
func TestUpdatePolicyManagerUsersUnchangedKeepsSnapshot(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	before := s.nodeStore.data.Load()

	require.NoError(t, s.UpdatePolicyManagerUsersForTest())
	require.Same(t, before, s.nodeStore.data.Load(),
		"unchanged users must not rebuild the peer map")

	_, _, err := s.CreateUser(types.User{Name: "second"})
	require.NoError(t, err)
	require.NotSame(t, before, s.nodeStore.data.Load(),
		"a user change must rebuild the peer map")
}

// TestSingleUsePreAuthKeyUsedInNodeStore asserts that consuming a single-use
// key marks it used in both the database and the node's cached AuthKey, on
// first registration and when re-registering with a fresh single-use key.
func TestSingleUsePreAuthKeyUsedInNodeStore(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"

	s, err := NewState(t.Context(), persistTestConfig(dbPath))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("single-use")
	machine := key.NewMachine()

	register := func(t *testing.T) types.NodeView {
		t.Helper()

		pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		node, _, err := s.HandleNodeFromPreAuthKey(tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "single-use"},
			Expiry:   time.Now().Add(24 * time.Hour),
		}, machine.Public())
		require.NoError(t, err)

		cached, ok := s.GetNodeByID(node.ID())
		require.True(t, ok)
		require.True(t, cached.AuthKey().Valid())
		assert.Equal(t, pak.ID, cached.AuthKey().ID())
		assert.True(t, cached.AuthKey().Used(), "NodeStore copy must be marked used")

		stored, err := s.db.GetPreAuthKeyByID(pak.ID)
		require.NoError(t, err)
		assert.True(t, stored.Used, "database row must be marked used")

		return cached
	}

	first := register(t)
	second := register(t)
	assert.Equal(t, first.ID(), second.ID(), "second key re-registers the same node")
}

// TestPersistNodeAndRefreshPolicyEmptyForPayloadOnlyChange proves
// persistNodeAndRefreshPolicy returns an empty change when the write did not
// touch anything policy reads, so each caller can tell a genuinely empty
// write apart and pick its own wire change (see
// TestPersistCallerChangeDecisions).
func TestPersistNodeAndRefreshPolicyEmptyForPayloadOnlyChange(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	genBefore := s.polMan.NodesGeneration()

	view, ok := s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{Hostname: "payload-only"}
	})
	require.True(t, ok)

	_, c, err := s.persistNodeAndRefreshPolicy(view, genBefore)
	require.NoError(t, err)
	assert.True(t, c.IsEmpty(), "a payload-only write must not fabricate a change")
}

// TestPersistCallerChangeDecisions proves each persistNodeAndRefreshPolicy
// caller picks its own wire change when persist reports none. A caller that
// returns nothing silently stops a node's peers from learning about it, so
// every case here checks the exact change, not just that persist succeeded.
func TestPersistCallerChangeDecisions(t *testing.T) {
	taggingPolicy := `{
		"tagOwners": {"tag:ci": ["persist-user@"]},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`

	tests := []struct {
		name             string
		policy           string
		setup            func(t *testing.T, s *State, nodeID types.NodeID)
		run              func(t *testing.T, s *State, nodeID types.NodeID) change.Change
		wantType         string
		wantOriginNode   bool
		wantPeersChanged bool
	}{
		{
			name: "RenameNode resends the whole node when the rename does not affect policy",
			run: func(t *testing.T, s *State, nodeID types.NodeID) change.Change {
				t.Helper()

				_, c, err := s.RenameNode(nodeID, "renamed")
				require.NoError(t, err)

				return c
			},
			wantType:         "peers",
			wantOriginNode:   true,
			wantPeersChanged: true,
		},
		{
			name:   "SetNodeTags reports a policy change for a real tag assignment",
			policy: taggingPolicy,
			run: func(t *testing.T, s *State, nodeID types.NodeID) change.Change {
				t.Helper()

				_, c, err := s.SetNodeTags(nodeID, []string{"tag:ci"})
				require.NoError(t, err)

				return c
			},
			wantType:         "policy",
			wantOriginNode:   true,
			wantPeersChanged: false,
		},
		{
			name:   "SetNodeTags resends the whole node when re-applying identical tags",
			policy: taggingPolicy,
			setup: func(t *testing.T, s *State, nodeID types.NodeID) {
				t.Helper()

				_, _, err := s.SetNodeTags(nodeID, []string{"tag:ci"})
				require.NoError(t, err)
			},
			run: func(t *testing.T, s *State, nodeID types.NodeID) change.Change {
				t.Helper()

				_, c, err := s.SetNodeTags(nodeID, []string{"tag:ci"})
				require.NoError(t, err)

				return c
			},
			wantType:         "peers",
			wantOriginNode:   true,
			wantPeersChanged: true,
		},
		{
			name: "SetApprovedRoutes of an unannounced route resends only the node",
			run: func(t *testing.T, s *State, nodeID types.NodeID) change.Change {
				t.Helper()

				_, c, err := s.SetApprovedRoutes(nodeID, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
				require.NoError(t, err)

				return c
			},
			wantType:         "peers",
			wantOriginNode:   true,
			wantPeersChanged: true,
		},
		{
			name: "SaveNode reports no change for a payload-only save",
			run: func(t *testing.T, s *State, nodeID types.NodeID) change.Change {
				t.Helper()

				current, ok := s.nodeStore.GetNode(nodeID)
				require.True(t, ok)

				n := current.AsStruct()
				n.Hostinfo = &tailcfg.Hostinfo{Hostname: "saved-payload"}

				_, c, err := s.SaveNode(n.View())
				require.NoError(t, err)

				return c
			},
			wantType:         "empty",
			wantOriginNode:   false,
			wantPeersChanged: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, s, nodeID := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			if tt.policy != "" {
				_, err := s.SetPolicy([]byte(tt.policy))
				require.NoError(t, err)
			}

			if tt.setup != nil {
				tt.setup(t, s, nodeID)
			}

			c := tt.run(t, s, nodeID)

			assert.Equal(t, tt.wantType, c.Type())

			if tt.wantOriginNode {
				assert.Equal(t, nodeID, c.OriginNode)
			} else {
				assert.Zero(t, c.OriginNode)
			}

			if tt.wantPeersChanged {
				assert.Equal(t, []types.NodeID{nodeID}, c.PeersChanged)
			} else {
				assert.Empty(t, c.PeersChanged)
			}
		})
	}
}

// TestRetryAfterFailedPersistReportsPolicyChange proves a policy move made by
// a write whose database persist failed is still reported. The NodeStore write
// already fed the policy manager, so an identical retry sees nothing new; if
// neither call reported the move, clients would keep the filter and SSH
// policy the write revoked.
func TestRetryAfterFailedPersistReportsPolicyChange(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{
		"tagOwners": {"tag:ci": ["persist-user@"]},
		"acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}]
	}`))
	require.NoError(t, err)

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("fail_node_update", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))
	t.Cleanup(func() { _ = s.db.DB.Callback().Update().Remove("fail_node_update") })

	_, failedC, err := s.SetNodeTags(nodeID, []string{"tag:ci"})
	require.ErrorIs(t, err, errInjectedNodeUpdate)
	require.NoError(t, s.db.DB.Callback().Update().Remove("fail_node_update"))

	_, c, err := s.SetNodeTags(nodeID, []string{"tag:ci"})
	require.NoError(t, err)
	assert.True(t, failedC.IncludePolicy || c.IncludePolicy,
		"the failed call or its retry must report the policy move: failed %s, retry %s",
		failedC.Type(), c.Type())
	assert.Equal(t, nodeID, c.OriginNode)

	if !failedC.IsEmpty() {
		assert.Equal(t, nodeID, failedC.OriginNode,
			"a failed call's change must still refresh the tagged node's self view")
	}
}

// TestFailedPersistPolicyChangeSurvivesDroppedChange covers a policy move
// whose write failed to persist, followed by an unrelated map request whose
// change never reaches the batcher (its initial map failed) and then a
// successful retry. The changes that do get published must still carry the
// policy, or clients keep the filter and SSH policy the write revoked.
func TestFailedPersistPolicyChangeSurvivesDroppedChange(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{
		"tagOwners": {"tag:ci": ["persist-user@"]},
		"acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}]
	}`))
	require.NoError(t, err)

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("fail_node_update", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))
	t.Cleanup(func() { _ = s.db.DB.Callback().Update().Remove("fail_node_update") })

	_, failedC, err := s.SetNodeTags(nodeID, []string{"tag:ci"})
	require.ErrorIs(t, err, errInjectedNodeUpdate)
	require.NoError(t, s.db.DB.Callback().Update().Remove("fail_node_update"))

	nv, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	// The map request's change is dropped, as when its initial map fails.
	_, err = s.UpdateNodeFromMapRequest(nodeID, tailcfg.MapRequest{
		NodeKey:  nv.NodeKey(),
		DiscoKey: nv.DiscoKey(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: nv.Hostname()},
	})
	require.NoError(t, err)

	_, retryC, err := s.SetNodeTags(nodeID, []string{"tag:ci"})
	require.NoError(t, err)

	assert.True(t, failedC.IncludePolicy || retryC.IncludePolicy,
		"published changes must carry the policy move: failed %s, retry %s",
		failedC.Type(), retryC.Type())
}

// TestReloadPolicyOverlappingWrites has a second policy write complete after
// the reload of the first one loaded its document and before it installs it.
// The first reload must not put the older document back over the newer one.
func TestReloadPolicyOverlappingWrites(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	const (
		first  = `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`
		second = `{"acls": [{"action": "accept", "src": ["persist-user@"], "dst": ["persist-user@:22"]}]}`
	)

	_, err := s.SetPolicyInDB(second)
	require.NoError(t, err)
	_, err = s.ReloadPolicy()
	require.NoError(t, err)

	want, _ := s.Filter()

	_, err = s.SetPolicyInDB(first)
	require.NoError(t, err)

	var reads atomic.Int32

	written := make(chan struct{})

	require.NoError(t, s.db.DB.Callback().Query().After("gorm:query").
		Register("write_after_load", func(tx *gorm.DB) {
			if tx.Statement.Table != "policies" || reads.Add(1) != 1 {
				return
			}

			go func() {
				defer close(written)

				_, err := s.SetPolicyInDB(second)
				assert.NoError(t, err)
				_, err = s.ReloadPolicy()
				assert.NoError(t, err)
			}()

			// Give the second write time to finish, unless the reload
			// blocks it.
			select {
			case <-written:
			case <-time.After(200 * time.Millisecond):
			}
		}))
	t.Cleanup(func() { _ = s.db.DB.Callback().Query().Remove("write_after_load") })

	_, err = s.ReloadPolicy()
	require.NoError(t, err)
	<-written

	got, _ := s.Filter()
	assert.Equal(t, want, got, "the policy in force must be the one stored last")
}

// TestUpdatePolicyStoreFailure refuses the write at the database and checks
// the live policy was not changed by it.
func TestUpdatePolicyStoreFailure(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	const (
		open = `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`
		ssh  = `{"acls": [{"action": "accept", "src": ["persist-user@"], "dst": ["persist-user@:22"]}]}`
	)

	_, _, err := s.UpdatePolicy([]byte(ssh))
	require.NoError(t, err)

	before, _ := s.Filter()

	require.NoError(t,
		s.db.DB.Exec("ALTER TABLE policies RENAME TO policies_away").Error)

	_, _, err = s.UpdatePolicy([]byte(open))
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrInvalidPolicy)

	after, _ := s.Filter()
	assert.Equal(t, before, after, "an unstored policy must not be installed")
}

// newPostgresStateForTest is a State on a fresh PostgreSQL database; the
// test is skipped where PostgreSQL cannot start.
func newPostgresStateForTest(t *testing.T) *State {
	t.Helper()

	s, err := NewState(t.Context(), postgresTestConfig(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	return s
}

// postgresTestConfig is [persistTestConfig] on a fresh PostgreSQL database.
func postgresTestConfig(t *testing.T) *types.Config {
	t.Helper()

	srv, err := postgrestest.Start(t.Context())
	if err != nil {
		t.Skipf("start postgres: %s", err)
	}

	t.Cleanup(srv.Cleanup)

	dsn, err := srv.CreateDatabase(t.Context())
	require.NoError(t, err)

	u, err := url.Parse(dsn)
	require.NoError(t, err)

	pass, _ := u.User.Password()
	port, err := strconv.Atoi(u.Port())
	require.NoError(t, err)

	cfg := persistTestConfig("")
	cfg.Database = types.DatabaseConfig{
		Type: types.DatabasePostgres,
		Postgres: types.PostgresConfig{
			Host: u.Hostname(),
			Port: port,
			Name: strings.TrimLeft(u.Path, "/"),
			User: u.User.Username(),
			Pass: types.Secret(pass),
			Ssl:  "disable",
		},
	}

	return cfg
}

// TestPostgresUpdatePolicyConcurrentWrites runs a second write while the
// first one's insert is not yet committed. Pruning cannot see that row, so
// unless writers are serialised up to the install, it outlives the newer one.
func TestPostgresUpdatePolicyConcurrentWrites(t *testing.T) {
	s := newPostgresStateForTest(t)

	const (
		first  = `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`
		second = `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:22"]}]}`
	)

	_, _, err := s.UpdatePolicy([]byte(second))
	require.NoError(t, err)

	want, _ := s.Filter()

	var creates atomic.Int32

	written := make(chan struct{})

	require.NoError(t, s.db.DB.Callback().Create().After("gorm:create").
		Register("write_while_storing", func(tx *gorm.DB) {
			if tx.Statement.Table != "policies" || creates.Add(1) != 1 {
				return
			}

			go func() {
				defer close(written)

				_, _, err := s.UpdatePolicy([]byte(second))
				assert.NoError(t, err)
			}()

			// Give the second write time to finish, unless the first
			// write blocks it.
			select {
			case <-written:
			case <-time.After(200 * time.Millisecond):
			}
		}))
	t.Cleanup(func() {
		_ = s.db.DB.Callback().Create().Remove("write_while_storing")
	})

	_, _, err = s.UpdatePolicy([]byte(first))
	require.NoError(t, err)
	<-written

	var rows int64
	require.NoError(t,
		s.db.DB.Unscoped().Model(&types.Policy{}).Count(&rows).Error)
	assert.Equal(t, int64(1), rows, "only the current policy may be stored")

	stored, err := s.GetPolicy()
	require.NoError(t, err)
	assert.JSONEq(t, second, stored.Data, "the write that ran last is stored")

	got, _ := s.Filter()
	assert.Equal(t, want, got, "the policy in force must be the one stored")
}

// TestReloadPolicyEmpty: with no policy configured a reload has nothing to
// install; an emptied policy file is refused. Both keep the live policy.
func TestReloadPolicyEmpty(t *testing.T) {
	const pol = `{"acls": [{"action": "accept", "src": ["persist-user@"], "dst": ["persist-user@:22"]}]}`

	t.Run("no policy configured", func(t *testing.T) {
		_, s, _ := persistTestSetup(t)
		t.Cleanup(func() { _ = s.Close() })

		_, err := s.SetPolicy([]byte(pol))
		require.NoError(t, err)

		before, _ := s.Filter()

		_, err = s.ReloadPolicy()
		require.NoError(t, err)

		after, _ := s.Filter()
		assert.Equal(t, before, after)
	})

	t.Run("empty policy file", func(t *testing.T) {
		_, s, _ := persistTestSetup(t)
		t.Cleanup(func() { _ = s.Close() })

		s.cfg.Policy = types.PolicyConfig{
			Mode: types.PolicyModeFile,
			Path: filepath.Join(t.TempDir(), "policy.hujson"),
		}

		require.NoError(t, os.WriteFile(s.cfg.Policy.Path, []byte(pol), 0o600))

		_, err := s.ReloadPolicy()
		require.NoError(t, err)

		before, _ := s.Filter()

		// os.ReadFile gives an empty, non-nil slice here.
		require.NoError(t, os.WriteFile(s.cfg.Policy.Path, nil, 0o600))

		_, err = s.ReloadPolicy()
		require.ErrorIs(t, err, policyv2.ErrPolicyEmpty)

		after, _ := s.Filter()
		assert.Equal(t, before, after)
	})
}

// TestNewStateEmptyPolicyFile: startup takes an empty policy file as no
// policy, although a write, a reload and "headscale check policy" refuse it.
func TestNewStateEmptyPolicyFile(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	cfg.Policy = types.PolicyConfig{
		Mode: types.PolicyModeFile,
		Path: filepath.Join(t.TempDir(), "policy.hujson"),
	}

	require.NoError(t, os.WriteFile(cfg.Policy.Path, nil, 0o600))

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	require.NoError(t, s.Close())
}

// refusedPolicyDocuments are documents headscale refuses at validation,
// as the hosted service does: a tag owner or a group member naming every
// user of a domain, and a via grant whose destination is not a prefix, a
// host or autogroup:internet, or lies in the Tailscale address ranges.
// What a refusal means for a stored document is the same for each, so
// the tests below table-drive them.
var refusedPolicyDocuments = map[string]string{
	"tag-owner-wildcard":    `{"tagOwners": {"tag:web": ["user:*@example.com"]}}`,
	"group-member-wildcard": `{"groups": {"group:eng": ["user:*@example.com"]}}`,
	"via-non-ip-dst":        `{"tagOwners": {"tag:web": []}, "grants": [{"src": ["*"], "dst": ["*"], "via": ["tag:web"], "ip": ["*"]}]}`,
	"via-tailscale-ip-dst":  `{"tagOwners": {"tag:web": []}, "grants": [{"src": ["*"], "dst": ["100.64.0.0/10"], "via": ["tag:web"], "ip": ["*"]}]}`,
}

// TestNewStateRefusesStoredRefusedPolicy pins that a document headscale
// refuses at validation stops startup in either policy mode: an upgrade
// that leaves one stored cannot serve. Recovery is a corrected document:
// edit the file, or store one with `headscale policy set
// --bypass-server-and-access-database-directly` while the server is
// stopped.
func TestNewStateRefusesStoredRefusedPolicy(t *testing.T) {
	for name, pol := range refusedPolicyDocuments {
		t.Run(name+"/database", func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")

			// As an upgrade leaves it: stored without validation.
			d, err := db.NewHeadscaleDatabase(t.Context(), cfg)
			require.NoError(t, err)
			_, err = d.SetPolicy(pol)
			require.NoError(t, err)
			require.NoError(t, d.Close())

			_, err = NewState(t.Context(), cfg)
			require.Error(t, err, "a refused document must stop startup")
		})

		t.Run(name+"/file", func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")
			cfg.Policy = types.PolicyConfig{
				Mode: types.PolicyModeFile,
				Path: filepath.Join(t.TempDir(), "policy.hujson"),
			}

			require.NoError(t, os.WriteFile(cfg.Policy.Path, []byte(pol), 0o600))

			_, err := NewState(t.Context(), cfg)
			require.Error(t, err, "a refused document must stop startup")
		})
	}
}

// TestReloadPolicyRefusedKeepsPolicyInForce pins what an operator sees
// when the configured document is one headscale refuses at validation: a
// reload (SIGHUP in either mode) returns the error and keeps the policy
// in force, and so does a set through the API or CLI. The stored
// document is not corrected by either.
func TestReloadPolicyRefusedKeepsPolicyInForce(t *testing.T) {
	const allowAll = `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`

	for name, pol := range refusedPolicyDocuments {
		t.Run(name, func(t *testing.T) {
			_, s, _ := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			_, err := s.SetPolicy([]byte(allowAll))
			require.NoError(t, err)

			before, _ := s.Filter()

			t.Run("set", func(t *testing.T) {
				_, err := s.SetPolicy([]byte(pol))
				require.Error(t, err, "a refused document must not be set")

				after, _ := s.Filter()
				assert.Equal(t, before, after, "the policy in force is unchanged")
			})

			t.Run("reload-from-database", func(t *testing.T) {
				_, err := s.SetPolicyInDB(pol)
				require.NoError(t, err)

				_, err = s.ReloadPolicy()
				require.Error(t, err, "a refused document must not reload")

				after, _ := s.Filter()
				assert.Equal(t, before, after, "the policy in force is unchanged")
			})

			t.Run("reload-from-file", func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "policy.hujson")
				require.NoError(t, os.WriteFile(path, []byte(pol), 0o600))
				s.cfg.Policy = types.PolicyConfig{Mode: types.PolicyModeFile, Path: path}

				_, err := s.ReloadPolicy()
				require.Error(t, err, "a refused document must not reload")

				after, _ := s.Filter()
				assert.Equal(t, before, after, "the policy in force is unchanged")
			})
		})
	}
}

// TestNodeWriteChangeWhenPolicyRefreshFails fails both the NodeStore
// writer's SetNodes and the caller's. The write still reached the
// NodeStore, so the change returned with the error must resend the node to
// itself and its peers rather than be empty.
func TestNodeWriteChangeWhenPolicyRefreshFails(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{
		"tagOwners": {"tag:ci": ["persist-user@"]},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`))
	require.NoError(t, err)

	nodes := make(types.Nodes, 0, s.nodeStore.ListNodes().Len())
	for _, nv := range s.nodeStore.ListNodes().All() {
		nodes = append(nodes, nv.AsStruct())
	}

	s.nodeStore.Stop()
	s.polMan = failingSetNodesPolicyManager{PolicyManager: s.polMan}
	s.nodeStore = NewNodeStore(nodes, policyPeersFunc(s.polMan), TestBatchSize, TestBatchTimeout)
	s.nodeStore.Start()

	tests := []struct {
		name  string
		write func() (change.Change, error)
	}{
		{name: "SetNodeTags", write: func() (change.Change, error) {
			_, c, err := s.SetNodeTags(nodeID, []string{"tag:ci"})
			return c, err
		}},
		{name: "RenameNode", write: func() (change.Change, error) {
			_, c, err := s.RenameNode(nodeID, "renamed")
			return c, err
		}},
		{name: "SetNodeExpiry", write: func() (change.Change, error) {
			_, c, err := s.SetNodeExpiry(nodeID, nil)
			return c, err
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := tt.write()
			require.ErrorIs(t, err, errInjectedPolicyNodeUpdate)
			assert.Equal(t, nodeID, c.OriginNode, "change: %s", c.Type())
			assert.Contains(t, c.PeersChanged, nodeID, "change: %s", c.Type())
		})
	}
}

// TestBackfillNodeIPsSurvivesConcurrentPersist guards the backfill against a
// node persist landing between its database write and the NodeStore reload:
// that persist writes the old addresses back and the backfill is lost.
func TestBackfillNodeIPsSurvivesConcurrentPersist(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)
	require.NoError(t, s.Close())

	// Dropping the IPv6 prefix gives the backfill work to do.
	cfg := persistTestConfig(dbPath)
	cfg.Prefixes.V6 = nil

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	nv, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	require.True(t, nv.IPv6().Valid(), "precondition: node has an IPv6 address")

	// The backfill reads the nodes table twice: inside its write, then to
	// reload NodeStore. Persist the node just before the reload.
	var reads atomic.Int32

	persisted := make(chan struct{})

	require.NoError(t, s.db.DB.Callback().Query().Before("gorm:query").
		Register("persist_before_reload", func(tx *gorm.DB) {
			if tx.Statement.Table != "nodes" || reads.Add(1) != 2 {
				return
			}

			go func() {
				_, _ = s.persistNode(nv)

				close(persisted)
			}()

			// Give an unserialised persist time to land before the reload.
			select {
			case <-persisted:
			case <-time.After(200 * time.Millisecond):
			}
		}))
	t.Cleanup(func() { _ = s.db.DB.Callback().Query().Remove("persist_before_reload") })

	_, _, err = s.BackfillNodeIPs()
	require.NoError(t, err)
	<-persisted

	nv, ok = s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.False(t, nv.IPv6().Valid(), "NodeStore kept the removed IPv6 address")

	dbNode, err := s.db.GetNodeByID(nodeID)
	require.NoError(t, err)
	assert.Nil(t, dbNode.IPv6, "database kept the removed IPv6 address")
}

// nameSkipReasons lists checks of [TestNodeNameReplayCompat] where headscale
// differs from SaaS, keyed <test_id>/<step>/<node or action index>/<check>.
// A listed check that matches fails, so a fix must delete its entry.
var nameSkipReasons = map[string]string{
	"names/N11/pdb/label":   adminNameFollowsHostname,
	"names/N11/pdb/reopen":  adminNameFollowsHostname,
	"names/N11b/pdb/label":  adminNameFollowsHostname,
	"names/N11b/pdb/reopen": adminNameFollowsHostname,
	"names/N12a/pdb/label":  adminNameFollowsHostname,
	"names/N12a/pdb/reopen": adminNameFollowsHostname,
	"names/N12b/pdb/label":  adminNameFollowsHostname,
	"names/N12b/pdb/reopen": adminNameFollowsHostname,
	"names/N13/pdb/label":   adminNameFollowsHostname,
	"names/N13/pdb/reopen":  adminNameFollowsHostname,
}

const (
	adminNameFollowsHostname = "ADMIN_NAME_FOLLOWS_HOSTNAME: an admin name equal to the hostname's label counts as derived from it, so a hostname change replaces it; SaaS keeps an admin name across hostname changes"
)

// TestNodeNameReplayCompat replays the names capture through State: joins by
// pre-auth key with no map request after them, restarts and hostname changes
// as map requests, renames and deletes. After each step every device's label
// must be SaaS's, in the NodeStore and as a restart would load it from the
// database, since SaaS never changes a label without a cause.
//
// Test data source: ../servertest/testdata/steps/names.hujson, loaded by
// name; TestNodeNameCompat in ../servertest replays it with clients.
func TestNodeNameReplayCompat(t *testing.T) {
	c, err := testcapture.Read(filepath.Join("..", "servertest", "testdata", "steps", "names.hujson"))
	require.NoError(t, err)

	s, err := NewState(t.Context(), persistTestConfig(t.TempDir()+"/headscale.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	// SaaS keys and admin calls act as the tailnet's admin.
	adminName, _, _ := strings.Cut(c.Tailnet, "@")
	admin := s.CreateUserForTest(adminName)

	type replayNode struct {
		id       types.NodeID
		machine  key.MachinePublic
		nodeKey  key.NodePublic
		hostinfo *tailcfg.Hostinfo
	}

	keys := map[string]string{}
	nodes := map[string]*replayNode{}
	evaluated := map[string]bool{}

	for _, step := range c.Steps {
		outcomes := map[int]string{}

		for i, a := range step.Actions {
			switch {
			case a.Kind == "policy":
				_, err := s.SetPolicy([]byte(strings.ReplaceAll(string(a.Body), c.Tailnet, adminName+"@")))
				require.NoError(t, err, "%s: policy", step.Name)

			case a.Kind == "api" && a.Method == http.MethodPost && a.Path == "/tailnet/-/keys":
				var body struct {
					Capabilities struct {
						Devices struct {
							Create struct {
								Tags []string `json:"tags"`
							} `json:"create"`
						} `json:"devices"`
					} `json:"capabilities"`
				}
				require.NoError(t, json.Unmarshal(a.Body, &body), "%s: key body", step.Name)

				pak, err := s.CreatePreAuthKey(admin.TypedID(), true, false, nil, body.Capabilities.Devices.Create.Tags)
				require.NoError(t, err, "%s: mint %s", step.Name, a.Key)

				keys[a.Key] = pak.Key

			case a.Kind == "join":
				n := &replayNode{
					machine:  key.NewMachine().Public(),
					nodeKey:  key.NewNode().Public(),
					hostinfo: &tailcfg.Hostinfo{Hostname: a.Hostname},
				}
				if a.RequestTags != nil {
					n.hostinfo.RequestTags = *a.RequestTags
				}

				nv, _, err := s.HandleNodeFromPreAuthKey(tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: keys[a.Key]},
					NodeKey:  n.nodeKey,
					Hostinfo: n.hostinfo.Clone(),
				}, n.machine)
				require.NoError(t, err, "%s: join %s", step.Name, a.Node)

				n.id = nv.ID()
				nodes[a.Node] = n

			case a.Kind == "restart", a.Kind == "set_hostname":
				// A restarted tailscaled polls with a new disco key.
				n := nodes[a.Node]
				if a.Kind == "set_hostname" {
					n.hostinfo.Hostname = a.Hostname
				}

				_, err := s.UpdateNodeFromMapRequest(n.id, tailcfg.MapRequest{
					NodeKey:  n.nodeKey,
					DiscoKey: key.NewDisco().Public(),
					Hostinfo: n.hostinfo.Clone(),
				})
				require.NoError(t, err, "%s: %s %s", step.Name, a.Kind, a.Node)

			case a.Kind == "retire", a.Kind == "api" && a.Method == http.MethodDelete:
				alias := a.Node
				if alias == "" {
					alias = captureDeviceAlias(a.Path)
				}

				nv, ok := s.GetNodeByID(nodes[alias].id)
				require.True(t, ok, "%s: delete of a missing %s", step.Name, alias)

				_, err := s.DeleteNode(nv)
				require.NoError(t, err, "%s: delete %s", step.Name, alias)

			case a.Kind == "api" && strings.HasSuffix(a.Path, "/name"):
				var body struct {
					Name string `json:"name"`
				}
				require.NoError(t, json.Unmarshal(a.Body, &body), "%s: rename body", step.Name)

				_, _, err := s.RenameNode(nodes[captureDeviceAlias(a.Path)].id, body.Name)
				outcomes[i] = renameOutcome(err == nil)

			case a.Kind == "kill", a.Kind == "wait",
				a.Kind == "api" && (a.Method == http.MethodGet || strings.HasPrefix(a.Path, "/tailnet/-/dns/")):
				// A killed daemon only stops polling; reads change nothing,
				// and DNS comes from the config.

			default:
				t.Fatalf("%s: no replay for %s %s %s", step.Name, a.Kind, a.Method, a.Path)
			}
		}

		devices, ok := captureDevices(t, step)
		if !ok {
			continue
		}

		reopened := reopenLabels(t, s)

		t.Run(step.Name, func(t *testing.T) {
			prefix := c.TestID + "/" + step.Name + "/"

			var listed, live []string

			for _, d := range devices {
				alias := captureDeviceAlias(d.ID)
				n, ok := nodes[alias]
				require.True(t, ok, "%s never joined", alias)

				listed = append(listed, alias)
				want, _, _ := strings.Cut(d.Name, ".")

				got := "absent"
				if nv, ok := s.GetNodeByID(n.id); ok {
					got = nv.GivenName()
				}

				reload, ok := reopened[n.id]
				if !ok {
					reload = "absent"
				}

				nameCheck(t, prefix, alias+"/label", want, got, evaluated)
				nameCheck(t, prefix, alias+"/reopen", want, reload, evaluated)
			}

			for alias, n := range nodes {
				if _, ok := s.GetNodeByID(n.id); ok {
					live = append(live, alias)
				}
			}

			slices.Sort(listed)
			slices.Sort(live)
			nameCheck(t, prefix, "devices", strings.Join(listed, " "), strings.Join(live, " "), evaluated)

			for _, i := range slices.Sorted(maps.Keys(outcomes)) {
				want := renameOutcome(step.Actions[i].Status == http.StatusOK)
				nameCheck(t, prefix, strconv.Itoa(i)+"/outcome", want, outcomes[i], evaluated)
			}
		})
	}

	for k := range nameSkipReasons {
		if !evaluated[k] {
			t.Errorf("skip entry %q names no check", k)
		}
	}
}

// nameCheck compares one check against SaaS. A check listed in
// nameSkipReasons is skipped while it differs and fails once it matches.
func nameCheck(t *testing.T, prefix, name, want, got string, evaluated map[string]bool) {
	t.Helper()

	key := prefix + name
	evaluated[key] = true

	t.Run(name, func(t *testing.T) {
		reason, listed := nameSkipReasons[key]

		switch {
		case listed && got == want:
			t.Errorf("matches SaaS; delete the skip entry %q (%s)", key, reason)
		case listed:
			t.Skip(reason)
		default:
			assert.Equal(t, want, got)
		}
	})
}

func renameOutcome(accepted bool) string {
	if accepted {
		return "accepted"
	}

	return "refused"
}

// captureDevices decodes the step's last device-list read.
func captureDevices(t *testing.T, step testcapture.Step) ([]struct{ ID, Name string }, bool) {
	t.Helper()

	for _, a := range slices.Backward(step.Actions) {
		if a.Kind != "api" || a.Method != http.MethodGet || !strings.HasPrefix(a.Path, "/tailnet/-/devices") {
			continue
		}

		var out struct {
			Devices []struct{ ID, Name string } `json:"devices"`
		}
		require.NoError(t, json.Unmarshal(a.Response, &out), "%s: %s", step.Name, a.Path)

		return out.Devices, true
	}

	return nil, false
}

// captureDeviceAlias extracts x from "{device:x}" or "/device/{device:x}/...".
func captureDeviceAlias(s string) string {
	_, rest, _ := strings.Cut(s, "{device:")
	alias, _, _ := strings.Cut(rest, "}")

	return alias
}

// reopenLabels returns each node's label as a restart would load it: from a
// State opened on a copy of s's database.
func reopenLabels(t *testing.T, s *State) map[types.NodeID]string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "copy.db")
	require.NoError(t, s.db.DB.Exec("VACUUM INTO ?", path).Error)

	reopened, err := NewState(t.Context(), persistTestConfig(path))
	require.NoError(t, err)

	defer reopened.Close()

	out := map[types.NodeID]string{}
	for _, nv := range reopened.ListNodes().All() {
		out[nv.ID()] = nv.GivenName()
	}

	return out
}

// TestBringNodeExpiryForwardDecidesInWriter: a client's earlier expiry is
// checked against the node as the writer holds it, so an admin expiry that
// lands after the caller read the node is not pushed back, and a node key
// the node no longer holds changes nothing.
func TestBringNodeExpiryForwardDecidesInWriter(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	read, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	_, _, err := s.SetNodeExpiry(nodeID, nil)
	require.NoError(t, err)

	soon := time.Now().Add(time.Hour).Truncate(time.Second)
	node, _, err := s.BringNodeExpiryForward(nodeID, read.NodeKey(), soon)
	require.NoError(t, err)
	require.True(t, node.Expiry().Valid(), "an earlier expiry turns expiry on")
	assert.True(t, soon.Equal(node.Expiry().Get()))

	_, _, err = s.BringNodeExpiryForward(nodeID, read.NodeKey(), soon.Add(time.Minute))
	require.ErrorIs(t, err, ErrExpiryExtension, "a later expiry")

	_, _, err = s.BringNodeExpiryForward(nodeID, key.NewNode().Public(), soon.Add(-time.Minute))
	require.ErrorIs(t, err, ErrExpiryExtension, "another node key")

	past := time.Now().Add(-time.Minute).Truncate(time.Second)
	_, _, err = s.SetNodeExpiry(nodeID, &past)
	require.NoError(t, err)

	_, _, err = s.BringNodeExpiryForward(nodeID, read.NodeKey(), soon.Add(-time.Minute))
	require.ErrorIs(t, err, ErrExpiryExtension, "the admin expiry is earlier")

	current, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.True(t, current.IsExpired(), "the admin expiry stands")

	stored, err := s.db.GetNodeByID(nodeID)
	require.NoError(t, err)
	require.NotNil(t, stored.Expiry)
	assert.True(t, past.Equal(*stored.Expiry))
}

// TestSetNodeExpiryRejectsUnencodableExpiry proves an admin cannot store a key
// expiry that every map carrying the node would fail to encode.
func TestSetNodeExpiryRejectsUnencodableExpiry(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	beyond, err := time.Parse(time.RFC3339, "9999-12-31T23:59:59-23:59")
	require.NoError(t, err)

	before := s.nodeStore.data.Load()

	_, _, err = s.SetNodeExpiry(nodeID, &beyond)
	require.ErrorIs(t, err, types.ErrExpiryOutOfRange)
	require.Same(t, before, s.nodeStore.data.Load(),
		"a refused expiry must not reach the NodeStore")

	latest := time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
	_, _, err = s.SetNodeExpiry(nodeID, &latest)
	require.NoError(t, err)
}

// TestAuthPathRejectsUnencodableExpiry proves an expiry handed to the auth
// path, such as an OIDC token's, cannot store what SetNodeExpiry refuses.
func TestAuthPathRejectsUnencodableExpiry(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("auth-path-user")
	nodeKey := key.NewNode().Public()
	authID := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: key.NewMachine().Public(),
		NodeKey:    nodeKey,
		Hostname:   "auth-path-node",
	})))

	// How go-oidc reads an exp claim in the year 10000.
	beyond := time.Unix(253402300800, 0)

	_, _, err := s.HandleNodeFromAuthPath(
		authID, types.UserID(user.ID), &beyond, util.RegisterMethodOIDC,
	)
	require.ErrorIs(t, err, types.ErrExpiryOutOfRange)

	_, found := s.GetNodeByNodeKey(nodeKey)
	require.False(t, found, "a refused expiry must not create a node")
}

// TestAcceptedExpirySurvivesRestart proves an accepted expiry that is already in
// the year 10000 in its own zone is stored so SQLite can load it at the next
// start. go-oidc reads a token's exp in the server's zone, east of UTC here.
func TestAcceptedExpirySurvivesRestart(t *testing.T) {
	latest := time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
	east := latest.In(time.FixedZone("", 60*60))

	dbPath, s, adminID := persistTestSetup(t)

	_, _, err := s.SetNodeExpiry(adminID, &east)
	require.NoError(t, err)

	user := s.CreateUserForTest("oidc-user")
	authID := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: key.NewMachine().Public(),
		NodeKey:    key.NewNode().Public(),
		Hostname:   "oidc-node",
	})))

	oidcNode, _, err := s.HandleNodeFromAuthPath(
		authID, types.UserID(user.ID), &east, util.RegisterMethodOIDC,
	)
	require.NoError(t, err)
	require.NoError(t, s.Close())

	s = persistTestReopen(t, dbPath)

	for _, id := range []types.NodeID{adminID, oidcNode.ID()} {
		nv, ok := s.GetNodeByID(id)
		require.True(t, ok)
		assert.True(t, latest.Equal(nv.Expiry().Get()), "node %d", id)
	}
}

// TestRegistrationRecordsCreator: a node remembers the user who registered
// it — the user of a login, the user of a user's key, the maker of a tagged
// key — and nobody for a key a token made. It stays when the node is
// tagged later.
func TestRegistrationRecordsCreator(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{"tagOwners": {"tag:ci": ["creator-user@"]}}`))
	require.NoError(t, err)

	user := s.CreateUserForTest("creator-user")

	viaKey := func(t *testing.T, pak *types.PreAuthKeyNew) types.NodeView {
		t.Helper()

		nv, _, err := s.HandleNodeFromPreAuthKey(tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "creator-node"},
		}, key.NewMachine().Public())
		require.NoError(t, err)

		return nv
	}

	creator := func(nv types.NodeView) *uint {
		got, _ := s.GetNodeByID(nv.ID())

		return got.AsStruct().CreatedByUserID
	}

	userKey, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	byUserKey := viaKey(t, userKey)
	assert.Equal(t, new(user.ID), creator(byUserKey), "a user's key")

	_, _, err = s.SetNodeTags(byUserKey.ID(), []string{"tag:ci"})
	require.NoError(t, err)
	assert.Equal(t, new(user.ID), creator(byUserKey), "it stays when the node is tagged")

	taggedKey, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, []string{"tag:ci"})
	require.NoError(t, err)
	assert.Equal(t, new(user.ID), creator(viaKey(t, taggedKey)), "the maker of a tagged key")

	_, tokenKey, err := s.CreateAuthKeyIf(db.NewPreAuthKey{Tags: []string{"tag:ci"}, ByToken: true}, func(TagPolicy) error { return nil })
	require.NoError(t, err)
	assert.Nil(t, creator(viaKey(t, tokenKey)), "a key a token made")

	_, apiKey, err := s.CreateAuthKeyIf(db.NewPreAuthKey{Tags: []string{"tag:ci"}, CreatedBy: user.TypedID()}, func(TagPolicy) error { return nil })
	require.NoError(t, err)
	assert.Equal(t, new(user.ID), creator(viaKey(t, apiKey)), "the maker of a tagged key that records it apart")

	authID := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: key.NewMachine().Public(),
		NodeKey:    key.NewNode().Public(),
		Hostname:   "cli-node",
	})))

	byLogin, _, err := s.HandleNodeFromAuthPath(authID, types.UserID(user.ID), nil, util.RegisterMethodCLI)
	require.NoError(t, err)
	assert.Equal(t, new(user.ID), creator(byLogin), "a login")
}

var errRefused = errors.New("tag:ci does not own tag:prod")

// TestCreateAuthKeyIfHoldsThePolicy: a key's check reads the policy and the
// key is stored later. A policy write that would refuse the key waits for
// it, so no key is stored under a policy its check did not read. Without
// the lock the policy write finishes first.
func TestCreateAuthKeyIfHoldsThePolicy(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, _, err := s.UpdatePolicy([]byte(`{"tagOwners": {"tag:ci": [], "tag:prod": ["tag:ci"]}}`))
	require.NoError(t, err)

	k := db.NewPreAuthKey{Tags: []string{"tag:prod"}, Expiration: new(time.Now().Add(time.Hour)), ByToken: true}

	checked, release := make(chan struct{}), make(chan struct{})
	made := make(chan error, 1)

	go func() {
		_, _, err := s.CreateAuthKeyIf(k, func(pol TagPolicy) error {
			if !pol.TagOwnedByTags("tag:prod", []string{"tag:ci"}) {
				return errRefused
			}

			close(checked)
			<-release

			return nil
		})
		made <- err
	}()

	<-checked

	policyDone := make(chan error, 1)

	go func() {
		_, _, err := s.UpdatePolicy([]byte(`{"tagOwners": {"tag:ci": [], "tag:prod": []}}`))
		policyDone <- err
	}()

	select {
	case err := <-policyDone:
		t.Fatalf("the policy changed between a key's check and its write (%v)", err)
	case <-time.After(200 * time.Millisecond):
	}

	close(release)
	require.NoError(t, <-made)
	require.NoError(t, <-policyDone)

	_, _, err = s.CreateAuthKeyIf(k, func(pol TagPolicy) error {
		if !pol.TagOwnedByTags("tag:prod", []string{"tag:ci"}) {
			return errRefused
		}

		return nil
	})
	require.ErrorIs(t, err, errRefused, "the new policy holds for the next key")
}

// TestCredentialCreatesHoldThePolicy: the check of each credential that
// reads the policy runs under the lock every policy write takes, and the
// write follows before the lock is let go. TryLock shows it without timing;
// TestCreateAuthKeyIfHoldsThePolicy shows a policy write waiting.
func TestCredentialCreatesHoldThePolicy(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, _, err := s.UpdatePolicy([]byte(`{"tagOwners": {"tag:ci": []}}`))
	require.NoError(t, err)

	held := func(TagPolicy) error {
		if s.policyMu.TryLock() {
			s.policyMu.Unlock()

			return errors.New("the check ran without the policy lock") //nolint:err113
		}

		return nil
	}

	_, _, err = s.CreateAuthKeyIf(db.NewPreAuthKey{Tags: []string{"tag:ci"}}, held)
	require.NoError(t, err, "auth key")

	_, _, err = s.CreateOAuthClientIf(db.NewOAuthClient{Scopes: []string{"auth_keys"}, Tags: []string{"tag:ci"}}, held)
	require.NoError(t, err, "OAuth client")

	_, _, err = s.CreateOAuthClientIf(db.NewOAuthClient{Scopes: []string{"auth_keys"}}, func(TagPolicy) error { return errRefused })
	require.ErrorIs(t, err, errRefused, "a refused check writes nothing")

	clients, err := s.ListOAuthClients()
	require.NoError(t, err)
	require.Len(t, clients, 1)

	node := s.CreateRegisteredNodeForTest(s.CreateUserForTest("tagged"), "tagged")
	nv := s.PutNodeInStoreForTest(*node)

	_, _, err = s.SetNodeTagsIf(nv.ID(), []string{"tag:ci"}, func(pol TagPolicy) (string, error) { return "", held(pol) })
	require.NoError(t, err, "node tags")

	_, _, err = s.SetNodeTagsIf(nv.ID(), []string{"tag:ci"}, func(TagPolicy) (string, error) { return "", errRefused })
	require.ErrorIs(t, err, errRefused)
}

// TestPolicyChecksRunTogether: checks hold the policy lock shared, so tag
// writes and credential creates do not queue behind each other, and tag
// writes share a batch of the NodeStore's writer. Each check waits inside
// the lock until every other is inside too; an exclusive lock fails it.
func TestPolicyChecksRunTogether(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, _, err := s.UpdatePolicy([]byte(`{"tagOwners": {"tag:ci": []}}`))
	require.NoError(t, err)

	user := s.CreateUserForTest("together")

	const writes = 4

	var inside sync.WaitGroup
	inside.Add(writes + 1)

	all := make(chan struct{})

	go func() { inside.Wait(); close(all) }()

	together := func(TagPolicy) error {
		inside.Done()

		select {
		case <-all:
			return nil
		case <-time.After(10 * time.Second):
			return errors.New("a check ran alone") //nolint:err113
		}
	}

	errs := make(chan error, writes+1)

	var wg sync.WaitGroup

	for i := range writes {
		nv := s.PutNodeInStoreForTest(*s.CreateRegisteredNodeForTest(user, fmt.Sprintf("together-%d", i)))

		wg.Go(func() {
			_, _, err := s.SetNodeTagsIf(nv.ID(), []string{"tag:ci"}, func(pol TagPolicy) (string, error) { return "", together(pol) })
			errs <- err
		})
	}

	wg.Go(func() {
		_, _, err := s.CreateAuthKeyIf(db.NewPreAuthKey{Tags: []string{"tag:ci"}}, together)
		errs <- err
	})

	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}
}

// TestCheckFinishesBehindAQueuedPolicyWrite: a policy write that queues
// while a check holds the lock shared waits for that check's write, which
// still finishes: the writer of the NodeStore never waits for the lock.
func TestCheckFinishesBehindAQueuedPolicyWrite(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, _, err := s.UpdatePolicy([]byte(`{"tagOwners": {"tag:ci": []}}`))
	require.NoError(t, err)

	policyDone := make(chan error, 1)

	_, _, err = s.SetNodeTagsIf(nodeID, []string{"tag:ci"}, func(TagPolicy) (string, error) {
		go func() {
			_, _, err := s.UpdatePolicy([]byte(`{"tagOwners": {"tag:ci": [], "tag:web": []}}`))
			policyDone <- err
		}()

		// A queued writer makes TryRLock fail.
		for s.policyMu.TryRLock() {
			s.policyMu.RUnlock()
			runtime.Gosched()
		}

		return "", nil
	})
	require.NoError(t, err, "the tag write finishes with a policy write queued")
	require.NoError(t, <-policyDone)
}

// TestLoadedExpiryIsUTC proves an expiry the database returns in another zone is
// served in UTC. PostgreSQL returns the server's zone, where the latest accepted
// expiry is in the year 10000 and cannot be encoded.
func TestLoadedExpiryIsUTC(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)
	require.NoError(t, s.Close())

	expiry := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)

	database, err := db.NewHeadscaleDatabase(t.Context(), persistTestConfig(dbPath))
	require.NoError(t, err)
	require.NoError(t, database.DB.Model(&types.Node{}).Where("id = ?", nodeID).
		Update("expiry", expiry.In(time.FixedZone("", 60*60))).Error)
	require.NoError(t, database.Close())

	s = persistTestReopen(t, dbPath)

	nv, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	got := nv.Expiry().Get()
	assert.True(t, expiry.Equal(got))
	assert.Equal(t, time.UTC, got.Location())
}

// TestNewStateBoundsStoredClientReport covers legacy reports before they reach peers.
func TestNewStateBoundsStoredClientReport(t *testing.T) {
	endpoints := make([]netip.AddrPort, types.MaxEndpoints+1)
	for i := range endpoints {
		endpoints[i] = netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(i))
	}

	routes := make([]netip.Prefix, types.MaxRoutableIPs+1)
	for i := range routes {
		routes[i] = netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, byte(i >> 8), byte(i)}), 64)
	}

	for _, tt := range []struct {
		name          string
		hostname      string
		endpoints     []netip.AddrPort
		routes        []netip.Prefix
		wantHostname  string
		wantEndpoints []netip.AddrPort
		wantRoutes    []netip.Prefix
	}{
		{
			name:          "at limits",
			hostname:      strings.Repeat("h", types.MaxHostnameLength),
			endpoints:     endpoints[:types.MaxEndpoints],
			routes:        routes[:types.MaxRoutableIPs],
			wantHostname:  strings.Repeat("h", types.MaxHostnameLength),
			wantEndpoints: endpoints[:types.MaxEndpoints],
			wantRoutes:    routes[:types.MaxRoutableIPs],
		},
		{
			name:          "over limits",
			hostname:      strings.Repeat("h", types.MaxHostnameLength+1),
			endpoints:     endpoints,
			routes:        routes,
			wantHostname:  strings.Repeat("h", types.MaxHostnameLength),
			wantEndpoints: endpoints[:types.MaxEndpoints],
			wantRoutes:    routes[:types.MaxRoutableIPs],
		},
		{
			name:     "multibyte hostname and zoned endpoint",
			hostname: strings.Repeat("h", types.MaxHostnameLength-1) + "é",
			endpoints: []netip.AddrPort{
				netip.MustParseAddrPort("[fe80::1%eth0]:41641"), endpoints[0],
			},
			wantHostname:  strings.Repeat("h", types.MaxHostnameLength-1),
			wantEndpoints: endpoints[:1],
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dbPath := t.TempDir() + "/headscale.db"
			cfg := persistTestConfig(dbPath)
			database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
			require.NoError(t, err)

			user := database.CreateUserForTest("bound-user")
			node := database.CreateRegisteredNodeForTest(user, "bounded")
			err = database.DB.Model(node).Select("Hostname", "Endpoints", "Hostinfo").
				Updates(&types.Node{
					Hostname:  tt.hostname,
					Endpoints: tt.endpoints,
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: tt.hostname, RoutableIPs: tt.routes,
						NetInfo: &tailcfg.NetInfo{PreferredDERP: 1, DERPLatency: map[string]float64{"1-v4": 0.01}},
					},
				}).Error
			require.NoError(t, err)
			require.NoError(t, database.Close())

			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			nv, ok := s.GetNodeByID(node.ID)
			require.True(t, ok)
			require.True(t, nv.Hostinfo().Valid())
			assert.Equal(t, tailcfg.DERPRegionID(1), nv.Hostinfo().NetInfo().PreferredDERP())
			assert.Nil(t, nv.Hostinfo().AsStruct().NetInfo.DERPLatency)
			assert.Equal(t, tt.wantHostname, nv.Hostname())
			assert.Equal(t, tt.wantHostname, nv.Hostinfo().Hostname())
			assert.Equal(t, tt.wantEndpoints, nv.Endpoints().AsSlice())
			assert.Equal(t, tt.wantRoutes, nv.Hostinfo().RoutableIPs().AsSlice())

			c, err := s.UpdateNodeFromMapRequest(node.ID, tailcfg.MapRequest{
				NodeKey: nv.NodeKey(), DiscoKey: key.NewDisco().Public(),
			})
			require.NoError(t, err)
			require.Len(t, c.PeerPatches, 1)
			assert.Equal(t, tt.wantEndpoints, c.PeerPatches[0].Endpoints)

			row, err := s.DB().GetNodeByID(node.ID)
			require.NoError(t, err)
			assert.Equal(t, tt.wantHostname, row.Hostname, "the next persist rewrites the row")
			assert.True(t, slices.Equal(tt.wantEndpoints, row.Endpoints), "persisted endpoints match the bounded report")
			assert.Equal(t, tt.wantRoutes, row.Hostinfo.RoutableIPs)
		})
	}
}

func TestNewStateDiscardsOversizedHostinfo(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)
	err := s.DB().DB.Model(&types.Node{ID: nodeID}).Select("Hostinfo").
		Updates(&types.Node{Hostinfo: &tailcfg.Hostinfo{
			OSVersion: strings.Repeat("v", types.MaxHostinfoSize),
		}}).Error
	require.NoError(t, err)
	require.NoError(t, s.Close())

	nv, ok := persistTestReopen(t, dbPath).GetNodeByID(nodeID)
	require.True(t, ok)
	assert.False(t, nv.Hostinfo().Valid(),
		"oversized Hostinfo is dropped until the node reports again")
}

// TestNewStateChecksNodeAddresses pins which stored addresses refuse a start.
func TestNewStateChecksNodeAddresses(t *testing.T) {
	const (
		v4a, v4b = "100.64.0.1", "100.64.0.2"
		v6a, v6b = "fd7a:115c:a1e0::1", "fd7a:115c:a1e0::2"
	)

	for _, tt := range []struct {
		name string
		// ipv4 and ipv6 of nodes alpha and beta; nil stores NULL.
		addrs   [2][2]any
		wantErr []string
	}{
		{
			name:    "shared IPv4",
			addrs:   [2][2]any{{v4a, v6a}, {v4a, v6b}},
			wantErr: []string{v4a, `"alpha"`, `"beta"`},
		},
		{
			name:    "shared IPv6",
			addrs:   [2][2]any{{v4a, v6a}, {v4b, v6a}},
			wantErr: []string{v6a, `"alpha"`, `"beta"`},
		},
		{
			name:    "no address",
			addrs:   [2][2]any{{v4a, v6a}, {nil, nil}},
			wantErr: []string{"no tailnet address", `"beta"`},
		},
		{
			name:  "one family each",
			addrs: [2][2]any{{v4a, nil}, {nil, v6b}},
		},
		{
			name:    "outside the Tailscale ranges",
			addrs:   [2][2]any{{v4a, v6a}, {"10.0.0.2", "2001:db8::2"}},
			wantErr: []string{"outside the Tailscale ranges", `"beta"`, "10.0.0.2", "2001:db8::2"},
		},
		{
			name:    "one family outside",
			addrs:   [2][2]any{{v4a, v6a}, {"10.0.0.2", v6b}},
			wantErr: []string{"outside the Tailscale ranges", `"beta"`, "10.0.0.2"},
		},
		{
			name:    "in the ChromeOS block",
			addrs:   [2][2]any{{v4a, v6a}, {"100.115.92.2", v6b}},
			wantErr: []string{"outside the Tailscale ranges", `"beta"`, "100.115.92.2"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dbPath := t.TempDir() + "/headscale.db"
			cfg := persistTestConfig(dbPath)
			database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
			require.NoError(t, err)

			user := database.CreateUserForTest("address-user")

			for i, hostname := range []string{"alpha", "beta"} {
				node := database.CreateRegisteredNodeForTest(user, hostname)
				require.NoError(t, database.DB.Exec("UPDATE nodes SET ipv4 = ?, ipv6 = ? WHERE id = ?",
					tt.addrs[i][0], tt.addrs[i][1], node.ID).Error)
			}

			require.NoError(t, database.Close())

			s, err := NewState(t.Context(), cfg)
			if tt.wantErr == nil {
				require.NoError(t, err)
				require.NoError(t, s.Close())

				return
			}

			for _, want := range tt.wantErr {
				require.ErrorContains(t, err, want)
			}
		})
	}
}

// TestBootKeepsHostinfoTheMapPathStored pins that the startup check keeps
// what the map path accepted. A report without NetInfo keeps the stored one,
// so a stored Hostinfo can combine fields from two reports.
func TestBootKeepsHostinfoTheMapPathStored(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)

	nv, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	for _, hi := range []*tailcfg.Hostinfo{
		{
			Hostname: nv.Hostname(),
			NetInfo: &tailcfg.NetInfo{
				PreferredDERP: 1,
				LinkType:      strings.Repeat("l", 60<<10),
			},
		},
		{Hostname: nv.Hostname(), OSVersion: strings.Repeat("v", 60<<10)},
	} {
		req := tailcfg.MapRequest{
			NodeKey: nv.NodeKey(), DiscoKey: nv.DiscoKey(), Hostinfo: hi,
		}
		require.NoError(t, types.ValidateHostinfo(req.Hostinfo))

		_, err := s.UpdateNodeFromMapRequest(nodeID, req)
		require.NoError(t, err)
	}

	require.NoError(t, s.Close())

	reloaded, ok := persistTestReopen(t, dbPath).GetNodeByID(nodeID)
	require.True(t, ok)
	require.True(t, reloaded.Hostinfo().Valid(),
		"the startup check must keep a Hostinfo the map path stored")
	assert.Equal(t, tailcfg.DERPRegionID(1),
		reloaded.Hostinfo().NetInfo().PreferredDERP())

	osVersionLen := len(reloaded.Hostinfo().OSVersion())
	assert.Equal(t, 60<<10, osVersionLen)
}

// TestReauthKeepsOperationalMetadata covers a relogin before the next map request.
// Pending registrations carry only auth metadata; live connectivity must survive.
func TestReauthKeepsOperationalMetadata(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	route := netip.MustParsePrefix("10.0.0.0/24")

	node, ok := s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{
			Hostname: n.Hostname, RoutableIPs: []netip.Prefix{route},
			OS: "linux", OSVersion: "6.12.0",
			Services:     []tailcfg.Service{{Proto: tailcfg.PeerAPI4, Port: 41641}},
			SSH_HostKeys: []string{"ssh-ed25519 key"},
			NetInfo:      &tailcfg.NetInfo{PreferredDERP: 1},
		}
		n.DiscoKey = key.NewDisco().Public()
		n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641")}
		n.ApprovedRoutes = []netip.Prefix{route}
	})
	require.True(t, ok)

	_, epoch := s.Connect(nodeID)
	require.NotZero(t, epoch)
	require.Equal(t, []netip.Prefix{route}, s.GetNodePrimaryRoutes(nodeID),
		"precondition: the node serves its route")

	authID := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: node.MachineKey(),
		NodeKey:    key.NewNode().Public(),
		Hostname:   node.Hostname(),
		Hostinfo:   &tailcfg.Hostinfo{Hostname: node.Hostname()},
	})))

	relogged, _, err := s.HandleNodeFromAuthPath(
		authID, node.TypedUserID(), nil, util.RegisterMethodOIDC,
	)
	require.NoError(t, err)
	require.Equal(t, nodeID, relogged.ID(), "relogin must update the existing node")

	assert.Equal(t, []netip.Prefix{route}, relogged.AnnouncedRoutes().AsSlice())
	assert.Equal(t, []netip.Prefix{route}, s.GetNodePrimaryRoutes(nodeID))
	assert.True(t, node.Hostinfo().Equal(relogged.Hostinfo()))
	assert.Equal(t, node.DiscoKey(), relogged.DiscoKey())
	assert.Equal(t, node.Endpoints(), relogged.Endpoints())
}

func TestReauthRejectsOversizedMergedHostinfo(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	hi := &tailcfg.Hostinfo{Hostname: node.Hostname(), OSVersion: "v"}
	encoded, err := json.Marshal(hi)
	require.NoError(t, err)

	hi.OSVersion = strings.Repeat("v", types.MaxHostinfoSize-len(encoded)+1)
	require.NoError(t, types.ValidateHostinfo(hi))
	_, err = s.UpdateNodeFromMapRequest(nodeID, tailcfg.MapRequest{
		NodeKey: node.NodeKey(), DiscoKey: node.DiscoKey(), Hostinfo: hi,
	})
	require.NoError(t, err)

	before, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	rowBefore, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)

	hostname := strings.Repeat("h", types.MaxHostnameLength)
	require.NoError(t, types.ValidateHostinfo(&tailcfg.Hostinfo{Hostname: hostname}))

	authID := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: node.MachineKey(), NodeKey: key.NewNode().Public(),
		Hostname: hostname, Hostinfo: &tailcfg.Hostinfo{Hostname: hostname},
	})))
	_, _, err = s.HandleNodeFromAuthPath(authID, node.TypedUserID(), nil, util.RegisterMethodOIDC)
	require.ErrorIs(t, err, types.ErrHostinfoTooLarge)

	after, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Equal(t, before.AsStruct(), after.AsStruct(), "rejected merge leaves the live node unchanged")

	rowAfter, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	assert.Equal(t, rowBefore, rowAfter, "rejected merge leaves the stored node unchanged")
}

func TestReauthKeepsTaggedFutureExpiry(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:ci":["persist-user@"]}}`))
	require.NoError(t, err)

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	userID := node.TypedUserID()
	_, _, err = s.SetNodeTags(nodeID, []string{"tag:ci"})
	require.NoError(t, err)

	future := time.Now().Add(time.Hour).UTC()
	node, ok = s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.Expiry = &future
	})
	require.True(t, ok)
	require.True(t, node.IsTagged())

	authID := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: node.MachineKey(), NodeKey: key.NewNode().Public(),
		Hostname: node.Hostname(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: node.Hostname(), RequestTags: []string{"tag:ci"}},
	})))
	relogged, _, err := s.HandleNodeFromAuthPath(authID, userID, nil, util.RegisterMethodOIDC)
	require.NoError(t, err)
	require.Equal(t, nodeID, relogged.ID())
	require.True(t, relogged.IsTagged())
	require.True(t, relogged.Expiry().Valid())
	assert.True(t, future.Equal(relogged.Expiry().Get()))

	row, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	require.NotNil(t, row.Expiry)
	assert.True(t, future.Equal(*row.Expiry))
}

func TestReauthReplacesReportedTags(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:a":["persist-user@"],"tag:b":["persist-user@"]}}`))
	require.NoError(t, err)

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	userID := node.TypedUserID()

	for _, tags := range [][]string{{"tag:a"}, nil, {"tag:b"}} {
		want := slices.Clone(tags)
		authID := types.MustAuthID()
		require.NoError(t, s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: node.MachineKey(), NodeKey: key.NewNode().Public(),
			Hostname: node.Hostname(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: node.Hostname(), RequestTags: tags},
		})))
		relogged, _, err := s.HandleNodeFromAuthPath(authID, userID, nil, util.RegisterMethodOIDC)
		require.NoError(t, err)
		require.Equal(t, nodeID, relogged.ID())
		assert.Equal(t, want, relogged.Hostinfo().RequestTags().AsSlice())
		assert.Equal(t, len(want) > 0, relogged.IsTagged())

		if len(tags) > 0 {
			tags[0] = "tag:changed"
		}

		stored, ok := s.GetNodeByID(nodeID)
		require.True(t, ok)
		assert.Equal(t, want, stored.Hostinfo().RequestTags().AsSlice(),
			"cached tags must not alias stored Hostinfo")

		row, err := s.DB().GetNodeByID(nodeID)
		require.NoError(t, err)
		assert.Equal(t, want, row.Hostinfo.RequestTags)
	}
}

func TestUpdateUserRefreshesEmailDomainPolicy(t *testing.T) {
	tests := []struct {
		name     string
		email    string
		userName string
		allow    bool
	}{
		{name: "other domain", email: "alice@removed.example"},
		{name: "cleared email with unchanged profile", userName: "alice@allowed.example"},
		{name: "cleared email"},
		{name: "malformed email", email: "alice.allowed.example"},
		{name: "domain suffix", email: "alice@allowed.example.evil"},
		{name: "domain prefix", email: "alice@notallowed.example"},
		{name: "case folded domain", email: "alice@ALLOWED.EXAMPLE", allow: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")
			database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
			require.NoError(t, err)

			alice := database.CreateUserForTest("alice")

			alice.Email = "alice@allowed.example"
			if tt.userName != "" {
				alice.Name = tt.userName
			}

			require.NoError(t, database.DB.Save(alice).Error)

			source := database.CreateRegisteredNodeForTest(alice, "source")
			targetUser := database.CreateUserForTest("target")
			target := database.CreateRegisteredNodeForTest(targetUser, "target")
			require.NoError(t, database.Close())

			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			pol := []byte(`{"grants":[{"src":["user:*@allowed.example"],"dst":["target@"],"ip":["*"]}]}`)
			_, err = s.SetPolicy(pol)
			require.NoError(t, err)

			src, ok := s.GetNodeByID(source.ID)
			require.True(t, ok)
			dst, ok := s.GetNodeByID(target.ID)
			require.True(t, ok)

			_, initial := s.Filter()
			require.True(t, src.CanAccess(initial, dst), "the initial email domain grants access")
			require.Equal(t, 1, s.ListPeers(source.ID).Len())

			previousProfile := src.User().TailscaleUserProfile()
			_, c, err := s.UpdateUser(types.UserID(alice.ID), func(user *types.User) error {
				user.Email = tt.email

				return nil
			})
			require.NoError(t, err)
			assert.True(t, c.IncludePolicy, "connected clients must receive the new packet filter")

			src, ok = s.GetNodeByID(source.ID)
			require.True(t, ok)
			assert.Equal(t, tt.email, src.User().Email())

			if tt.userName != "" {
				assert.Equal(t, previousProfile, src.User().TailscaleUserProfile(), "the packet filter refresh must not depend on a profile change")
			}

			_, live := s.Filter()
			assert.Equal(t, tt.allow, src.CanAccess(live, dst), "the unchanged policy must use the current email domain")

			wantPeers := 0
			if tt.allow {
				wantPeers = 1
			}

			assert.Equal(t, wantPeers, s.ListPeers(source.ID).Len(), "peer visibility must follow the current email domain")

			users, err := s.ListAllUsers()
			require.NoError(t, err)

			fresh, err := policyv2.NewPolicyManager(pol, users, s.ListNodes())
			require.NoError(t, err)

			_, full := fresh.Filter()
			assert.Equal(t, tt.allow, src.CanAccess(full, dst), "a fresh compile is the policy control")

			_, err = s.SetPolicy(append(pol, '\n'))
			require.NoError(t, err)

			_, reloaded := s.Filter()
			assert.Equal(t, tt.allow, src.CanAccess(reloaded, dst), "an explicit reload must agree with the user update")

			_, c, err = s.UpdateUser(types.UserID(alice.ID), func(user *types.User) error {
				user.Email = "alice@allowed.example"

				return nil
			})
			require.NoError(t, err)
			assert.True(t, c.IncludePolicy)

			_, restored := s.Filter()
			assert.True(t, src.CanAccess(restored, dst), "returning to the domain must restore access without a policy write")
			assert.Equal(t, 1, s.ListPeers(source.ID).Len())
		})
	}
}

func TestUpdateUserClearsColumns(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	userID := types.UserID(node.UserID().Get())
	_, _, err := s.UpdateUser(userID, func(user *types.User) error {
		user.DisplayName = "Display"
		user.Email = "persist@example.com"
		user.ProfilePicURL = "https://example.com/picture"

		return nil
	})
	require.NoError(t, err)
	_, _, err = s.RenameUser(userID, "renamed")
	require.NoError(t, err)
	user, err := s.GetUserByID(userID)
	require.NoError(t, err)
	assert.Equal(t, "Display", user.DisplayName)
	assert.Equal(t, "persist@example.com", user.Email)
	assert.Equal(t, "https://example.com/picture", user.ProfilePicURL)
	_, _, err = s.UpdateUser(userID, func(user *types.User) error {
		user.DisplayName = ""
		user.Email = ""
		user.ProfilePicURL = ""

		return nil
	})
	require.NoError(t, err)
	user, err = s.GetUserByID(userID)
	require.NoError(t, err)
	assert.Empty(t, user.DisplayName)
	assert.Empty(t, user.Email)
	assert.Empty(t, user.ProfilePicURL)
	assert.Equal(t, "renamed", user.Name)
}

func TestUpdateUserRefreshesNodeCopies(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	original, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	userID := types.UserID(original.UserID().Get())
	user, err := s.GetUserByID(userID)
	require.NoError(t, err)

	_, ok = s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.AuthKey = &types.Credential{ID: 1, UserID: new(user.ID), User: user.Clone()}
	})
	require.True(t, ok)

	tagged := s.nodeStore.PutNode(types.Node{
		ID: nodeID + 1, Hostname: "tagged", Tags: []string{"tag:server"},
		MachineKey: key.NewMachine().Public(), NodeKey: key.NewNode().Public(),
		AuthKey: &types.Credential{ID: 2, UserID: new(user.ID), User: user.Clone()},
	})
	other, _, err := s.CreateUser(types.User{Name: "other"})
	require.NoError(t, err)

	otherNode := s.nodeStore.PutNode(types.Node{
		ID: nodeID + 2, Hostname: "other", UserID: new(other.ID), User: other.Clone(),
		MachineKey: key.NewMachine().Public(), NodeKey: key.NewNode().Public(),
		AuthKey: &types.Credential{ID: 3, UserID: new(other.ID), User: other.Clone()},
	})
	before, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	_, c, err := s.RenameUser(userID, "renamed-user")
	require.NoError(t, err)
	assert.True(t, c.IncludeSelf)
	assert.True(t, c.SendAllPeers)

	updated, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Equal(t, "renamed-user", updated.User().Name())
	assert.Equal(t, "renamed-user", updated.AuthKey().User().Name())
	assert.Equal(t, "persist-user", before.User().Name())
	assert.Equal(t, "persist-user", before.AuthKey().User().Name())

	updatedTagged, ok := s.GetNodeByID(tagged.ID())
	require.True(t, ok)
	assert.True(t, updatedTagged.IsTagged())
	assert.Equal(t, "renamed-user", updatedTagged.AuthKey().User().Name())
	assert.Equal(t, "persist-user", tagged.AuthKey().User().Name())

	unchanged, ok := s.GetNodeByID(otherNode.ID())
	require.True(t, ok)
	assert.Equal(t, "other", unchanged.User().Name())
	assert.Equal(t, "other", unchanged.AuthKey().User().Name())

	snapshot := s.nodeStore.data.Load()
	_, c, err = s.RenameUser(userID, "renamed-user")
	require.NoError(t, err)
	assert.True(t, c.IsEmpty())
	assert.Same(t, snapshot, s.nodeStore.data.Load(), "an unchanged user must not rebuild the snapshot")

	_, c, err = s.UpdateUser(userID, func(user *types.User) error {
		user.Provider = "updated-provider"
		return nil
	})
	require.NoError(t, err)
	assert.True(t, c.IsEmpty(), "a non-profile column does not need a full map update")

	updated, ok = s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Equal(t, "updated-provider", updated.User().Provider())
	assert.Equal(t, "updated-provider", updated.AuthKey().User().Provider())
}

type blockingSetUsersPolicyManager struct {
	policy.PolicyManager

	blocked atomic.Bool
	reached chan struct{}
	resume  <-chan struct{}
	last    []types.User
}

func (pm *blockingSetUsersPolicyManager) SetUsers(users []types.User) (bool, bool, error) {
	if !pm.blocked.Swap(true) {
		close(pm.reached)
		<-pm.resume
	}

	pm.last = users

	return pm.PolicyManager.SetUsers(users)
}

func TestUpdateUserPublishesInOrder(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	user := node.User().AsStruct()
	userID := types.UserID(user.ID)
	_, ok = s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.AuthKey = &types.Credential{ID: 1, UserID: new(user.ID), User: user.Clone()}
	})
	require.True(t, ok)

	resume := make(chan struct{})

	releaseFirst := sync.OnceFunc(func() { close(resume) })
	defer releaseFirst()

	pm := &blockingSetUsersPolicyManager{
		PolicyManager: s.polMan,
		reached:       make(chan struct{}),
		resume:        resume,
	}
	s.polMan = pm

	update := func(name string) error {
		_, _, err := s.UpdateUser(userID, func(u *types.User) error {
			u.Name = name
			u.Email = name + "@example.com"
			u.DisplayName = name + " display"
			u.ProfilePicURL = "https://example.com/" + name

			return nil
		})

		return err
	}

	firstDone := make(chan error, 1)
	go func() { firstDone <- update("first-user") }()

	// The first update pauses after its commit, inside the policy user update.
	<-pm.reached

	var secondErr error

	secondDone := make(chan struct{})

	go func() {
		secondErr = update("latest-user")

		close(secondDone)
	}()

	// Give the second update time to overtake the paused first one.
	select {
	case <-secondDone:
	case <-time.After(100 * time.Millisecond):
	}

	releaseFirst()
	require.NoError(t, <-firstDone)
	<-secondDone
	require.NoError(t, secondErr)

	stored, err := s.GetUserByID(userID)
	require.NoError(t, err)
	assert.Equal(t, "latest-user", stored.Name)

	require.Len(t, pm.last, 1)
	assert.Equal(t, stored.Name, pm.last[0].Name, "policy users must follow the database")

	updated, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Equal(t, stored.Name, updated.User().Name())
	assert.Equal(t, stored.Name, updated.AuthKey().User().Name())
	assert.Equal(t, stored.TailscaleUserProfile(), updated.User().TailscaleUserProfile())
	assert.Equal(t, stored.TailscaleUserProfile(), updated.AuthKey().User().TailscaleUserProfile())
}

func TestUserListPublishesInOrder(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	resume := make(chan struct{})

	releaseFirst := sync.OnceFunc(func() { close(resume) })
	defer releaseFirst()

	pm := &blockingSetUsersPolicyManager{
		PolicyManager: s.polMan,
		reached:       make(chan struct{}),
		resume:        resume,
	}
	s.polMan = pm

	createDone := make(chan error, 1)

	go func() {
		_, _, err := s.CreateUser(types.User{Name: "created-user"})
		createDone <- err
	}()

	// The creation pauses holding a user list read before the rename commits.
	<-pm.reached

	var renameErr error

	renameDone := make(chan struct{})

	go func() {
		_, _, renameErr = s.RenameUser(types.UserID(node.User().ID()), "renamed-user")

		close(renameDone)
	}()

	select {
	case <-renameDone:
	case <-time.After(100 * time.Millisecond):
	}

	releaseFirst()
	require.NoError(t, <-createDone)
	<-renameDone
	require.NoError(t, renameErr)

	names := make([]string, 0, len(pm.last))
	for _, user := range pm.last {
		names = append(names, user.Name)
	}

	assert.ElementsMatch(t, []string{"renamed-user", "created-user"}, names,
		"policy users must follow the database")
}

var errSetUsersTest = errors.New("set users failed")

type failingSetUsersPolicyManager struct {
	policy.PolicyManager
}

func (failingSetUsersPolicyManager) SetUsers([]types.User) (bool, bool, error) {
	return false, false, errSetUsersTest
}

func TestUpdateUserRefreshesNodeCopiesWhenPolicyUpdateFails(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	s.polMan = failingSetUsersPolicyManager{PolicyManager: s.polMan}

	_, _, err := s.RenameUser(types.UserID(node.User().ID()), "renamed-user")
	require.ErrorIs(t, err, errSetUsersTest)

	updated, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Equal(t, "renamed-user", updated.User().Name(),
		"the committed row and its cached copy must agree")
}

func TestUserNameCollisionDoesNotBlockCreationOrRestart(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)
	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("dup")
	node := database.CreateRegisteredNodeForTest(user, "duplicate-name-node")
	_, err = database.SetPolicy(`{
		"acls": [],
		"nodeAttrs": [{"target":["dup@"], "attr":["randomize-client-port"]}]
	}`)
	require.NoError(t, err)
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() {
		if s != nil {
			_ = s.Close()
		}
	})
	require.NotEmpty(t, s.polMan.NodeCapMap(node.ID))

	created, _, err := s.CreateUser(types.User{
		Name:               "dup",
		Provider:           "oidc",
		ProviderIdentifier: sql.NullString{String: "https://idp.example/second", Valid: true},
	})
	require.NoError(t, err, "a colliding user must not prevent user creation")
	require.NotNil(t, created)

	_, _, err = s.CreateUser(types.User{Name: "later"})
	require.NoError(t, err, "a previous collision must not prevent later user creation")
	assert.Empty(t, s.polMan.NodeCapMap(node.ID))
	require.NoError(t, s.Close())
	s = nil

	reopened := persistTestReopen(t, dbPath)
	users, err := reopened.ListAllUsers()
	require.NoError(t, err)
	require.Len(t, users, 3)
	require.Empty(t, reopened.polMan.NodeCapMap(node.ID))
}

// TestSetLastControlAddressWritesNodeStoreOutsidePersistMu holds persistMu
// and expects the NodeStore write to land anyway: every map request calls
// SetLastControlAddress, and waiting for a NodeStore batch under the lock
// would serialise all nodes' persists behind one batch interval each.
func TestSetLastControlAddressWritesNodeStoreOutsidePersistMu(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	addr := netip.MustParseAddr("203.0.113.10")

	s.persistMu.Lock()

	done := make(chan error, 1)
	go func() { done <- s.SetLastControlAddress(nodeID, addr) }()

	assert.Eventually(t, func() bool {
		nv, ok := s.GetNodeByID(nodeID)

		return ok && nv.LastControlAddress().GetOr(netip.Addr{}) == addr
	}, 5*time.Second, 10*time.Millisecond)

	s.persistMu.Unlock()
	require.NoError(t, <-done)
}

func TestUpdateLocalUserRefusesOIDC(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	local, _, err := s.CreateUser(types.User{Name: "local-user"})
	require.NoError(t, err)

	oidc, _, err := s.CreateUser(types.User{Name: "oidc-user", Provider: util.RegisterMethodOIDC, ProviderIdentifier: sql.NullString{String: "/sub", Valid: true}})
	require.NoError(t, err)

	got, _, err := s.UpdateLocalUser(types.UserID(local.ID), func(u *types.User) { u.Email = "local@example.com" })
	require.NoError(t, err)
	assert.Equal(t, "local@example.com", got.Email)

	_, _, err = s.UpdateLocalUser(types.UserID(oidc.ID), func(u *types.User) { u.DisplayName = "x" })
	require.ErrorIs(t, err, db.ErrCannotChangeOIDCUser)

	stored, err := s.GetUserByID(types.UserID(oidc.ID))
	require.NoError(t, err)
	assert.Empty(t, stored.DisplayName)
}

// TestPostgresUpdateUserRacingDelete: a delete that commits between the read and the
// write of an update leaves no row, and the update says so rather than
// answering a user that no longer exists.
func TestPostgresUpdateUserRacingDelete(t *testing.T) {
	s := newPostgresStateForTest(t)

	u, _, err := s.CreateUser(types.User{Name: "racer"})
	require.NoError(t, err)

	_, _, err = s.UpdateUser(types.UserID(u.ID), func(u *types.User) error {
		// Outside the update's transaction, on another connection.
		require.NoError(t, s.db.DB.Unscoped().Delete(&types.User{}, u.ID).Error)

		u.DisplayName = "late"

		return nil
	})
	require.ErrorIs(t, err, db.ErrUserNotFound)
}

// TestLocalUserTexts: a local user cannot get a name or an email that
// another user holds, and old rows that clash already stay editable.
func TestLocalUserTexts(t *testing.T) {
	for name, open := range map[string]func(*testing.T) *State{
		"sqlite": func(t *testing.T) *State {
			t.Helper()

			_, s, _ := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			return s
		},
		"postgres": newPostgresStateForTest,
	} {
		t.Run(name, func(t *testing.T) {
			s := open(t)

			oidc, _, err := s.CreateUser(types.User{
				Name: "carol", Email: "carol@corp.com", Provider: util.RegisterMethodOIDC,
				ProviderIdentifier: sql.NullString{String: "https://idp/carol", Valid: true},
			})
			require.NoError(t, err)

			taken := func(t *testing.T, err error, want error, holder *types.User) {
				t.Helper()

				var te *db.UserTakenError

				require.ErrorAs(t, err, &te)
				require.ErrorIs(t, err, want)
				require.Equal(t, holder.ID, te.Holder.ID)
			}

			for _, tt := range []struct {
				name string
				user types.User
				want error
			}{
				{"name equals a name", types.User{Name: "Carol"}, db.ErrUserNameTaken},
				{"name equals an email", types.User{Name: "carol@corp.com"}, db.ErrUserNameTaken},
				{"email equals an email", types.User{Name: "mallory", Email: "CAROL@corp.com"}, db.ErrUserEmailTaken},
				{"email equals a provider identifier", types.User{Name: "mallory", Email: "https://idp/carol"}, db.ErrUserEmailTaken},
				{"name wins when both clash", types.User{Name: "carol", Email: "carol@corp.com"}, db.ErrUserNameTaken},
			} {
				t.Run("create "+tt.name, func(t *testing.T) {
					_, _, err := s.CreateLocalUser(tt.user)
					taken(t, err, tt.want, oidc)
				})
			}

			dave, _, err := s.CreateLocalUser(types.User{Name: "dave", Email: "dave@corp.com"})
			require.NoError(t, err)

			t.Run("update to another user's email", func(t *testing.T) {
				_, _, err := s.UpdateLocalUser(types.UserID(dave.ID), func(u *types.User) { u.Email = "carol@corp.com" })
				taken(t, err, db.ErrUserEmailTaken, oidc)
			})

			t.Run("a user does not clash with itself", func(t *testing.T) {
				_, _, err := s.UpdateLocalUser(types.UserID(dave.ID), func(u *types.User) { u.Name, u.Email = "Dave", "DAVE@corp.com" })
				require.NoError(t, err)
			})

			// A row from before the rule, through the path that does not check.
			old, _, err := s.CreateUser(types.User{Name: "erin", Email: "carol@corp.com"})
			require.NoError(t, err)

			t.Run("an old clash leaves the other fields editable", func(t *testing.T) {
				_, _, err := s.UpdateLocalUser(types.UserID(old.ID), func(u *types.User) { u.DisplayName = "Erin" })
				require.NoError(t, err)
			})

			t.Run("an old clash can be repaired", func(t *testing.T) {
				_, _, err := s.UpdateLocalUser(types.UserID(old.ID), func(u *types.User) { u.Email = "erin@corp.com" })
				require.NoError(t, err)
			})
		})
	}
}

// TestPostgresCreateLocalUserConcurrently: no unique index holds the email,
// so the check and the insert must not interleave.
func TestPostgresCreateLocalUserConcurrently(t *testing.T) {
	s := newPostgresStateForTest(t)

	var (
		wg      sync.WaitGroup
		created atomic.Int32
	)

	for i := range 8 {
		wg.Go(func() {
			_, _, err := s.CreateLocalUser(types.User{Name: "racer" + strconv.Itoa(i), Email: "same@corp.com"})
			if err == nil {
				created.Add(1)

				return
			}

			assert.ErrorIs(t, err, db.ErrUserEmailTaken)
		})
	}

	wg.Wait()
	assert.Equal(t, int32(1), created.Load())
}

// TestLocalUserCannotMovePolicyRules runs the policy's own resolver: a local
// user with a text of another user either moves that user's rule to itself
// or makes it match nobody. The path that does not check shows both; the
// local-user writes refuse them.
func TestLocalUserCannotMovePolicyRules(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	alice, err := database.CreateUser(types.User{
		Name: "alice", Email: "alice@corp.com", Provider: util.RegisterMethodOIDC,
		ProviderIdentifier: sql.NullString{String: "https://idp/alice", Valid: true},
	})
	require.NoError(t, err)

	// An Entra UPN: the name is the address, the email is empty.
	bob, err := database.CreateUser(types.User{
		Name: "bob@corp.com", Provider: util.RegisterMethodOIDC,
		ProviderIdentifier: sql.NullString{String: "https://idp/bob", Valid: true},
	})
	require.NoError(t, err)

	aliceIP := database.CreateRegisteredNodeForTest(alice, "alice-laptop").IPv4.String()
	bobIP := database.CreateRegisteredNodeForTest(bob, "bob-laptop").IPv4.String()

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	_, _, err = s.UpdatePolicy([]byte(`{"acls": [
		{"action": "accept", "src": ["alice@corp.com"], "dst": ["*:22"]},
		{"action": "accept", "src": ["bob@corp.com"], "dst": ["*:80"]}
	]}`))
	require.NoError(t, err)

	sources := func() string {
		rules, _ := s.Filter()

		var all []string
		for _, r := range rules {
			all = append(all, r.SrcIPs...)
		}

		return strings.Join(all, " ")
	}

	before := sources()
	require.Contains(t, before, aliceIP)
	require.Contains(t, before, bobIP)

	_, _, err = s.CreateLocalUser(types.User{Name: "mallory", Email: "alice@corp.com"})
	require.ErrorIs(t, err, db.ErrUserEmailTaken)

	_, _, err = s.CreateLocalUser(types.User{Name: "mallory", Email: "bob@corp.com"})
	require.ErrorIs(t, err, db.ErrUserEmailTaken)

	mallory, _, err := s.CreateLocalUser(types.User{Name: "mallory"})
	require.NoError(t, err)

	_, _, err = s.UpdateLocalUser(types.UserID(mallory.ID), func(u *types.User) { u.Email = "bob@corp.com" })
	require.ErrorIs(t, err, db.ErrUserEmailTaken)

	require.Equal(t, before, sources(), "a refused write moves no rule")

	// The same users through the unchecked path, to prove the resolver
	// would have taken them.
	_, _, err = s.CreateUser(types.User{Name: "eve", Email: "alice@corp.com"})
	require.NoError(t, err)
	require.NotContains(t, sources(), aliceIP, "two users with alice's email: her rule matches nobody")

	_, _, err = s.UpdateUser(types.UserID(mallory.ID), func(u *types.User) error {
		u.Email = "bob@corp.com"

		return nil
	})
	require.NoError(t, err)
	require.NotContains(t, sources(), bobIP, "mallory's email wins over bob's name: his rule means her")
}

// TestNodeWritesRefuseAnOldRevision holds every guarded node write: with
// the revision read before another change, it is ErrNodeRevisionChanged and
// changes nothing; with the current one, it writes.
func TestNodeWritesRefuseAnOldRevision(t *testing.T) {
	writes := map[string]func(s *State, id types.NodeID, rev string) error{
		"patch": func(s *State, id types.NodeID, rev string) error {
			_, _, err := s.PatchNode(id, rev, NodePatch{Name: new("web-1"), NeverExpires: true})

			return err
		},
		"expire": func(s *State, id types.NodeID, rev string) error {
			_, _, err := s.ExpireNodeIf(id, rev)

			return err
		},
		"tags": func(s *State, id types.NodeID, rev string) error {
			_, _, err := s.SetNodeTagsIf(id, []string{"tag:ci"}, func(TagPolicy) (string, error) { return rev, nil })

			return err
		},
		"routes": func(s *State, id types.NodeID, rev string) error {
			_, _, err := s.SetApprovedRoutesIf(id, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, rev)

			return err
		},
		"delete": func(s *State, id types.NodeID, rev string) error {
			_, err := s.DeleteNodeIf(id, rev)

			return err
		},
	}

	for name, write := range writes {
		t.Run(name, func(t *testing.T) {
			_, s, id := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			_, err := s.SetPolicy([]byte(`{"tagOwners": {"tag:ci": ["persist-user@"]}}`))
			require.NoError(t, err)

			old, _ := s.GetNodeByID(id)

			_, _, err = s.RenameNode(id, "moved")
			require.NoError(t, err)

			now, _ := s.GetNodeByID(id)

			require.ErrorIs(t, write(s, id, old.Revision()), ErrNodeRevisionChanged)

			after, ok := s.GetNodeByID(id)
			require.True(t, ok, "a refused write keeps the node")
			assert.Equal(t, now.Revision(), after.Revision(), "a refused write changes nothing")

			require.NoError(t, write(s, id, now.Revision()))
		})
	}
}

// TestTagWriteAfterUserLoginIsRefused: a tag write read before the node
// logged in again as a user must not take the node from that user. The
// login is the owner change the login path makes, through the same writer.
func TestTagWriteAfterUserLoginIsRefused(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{"tagOwners": {"tag:ci": ["persist-user@"], "tag:db": ["persist-user@"]}}`))
	require.NoError(t, err)

	userOwned, _ := s.GetNodeByID(id)
	owner := userOwned.UserID().Get()

	tagged, _, err := s.SetNodeTags(id, []string{"tag:ci"})
	require.NoError(t, err)

	read := tagged.Revision()

	s.nodeStore.UpdateNode(id, func(n *types.Node) {
		n.Tags = nil
		n.UserID = new(owner)
	})

	_, _, err = s.SetNodeTagsIf(id, []string{"tag:db"}, func(TagPolicy) (string, error) { return read, nil })
	require.ErrorIs(t, err, ErrNodeRevisionChanged)

	n, _ := s.GetNodeByID(id)
	assert.False(t, n.IsTagged(), "the node stays with its user")
}

// TestTwoTagWritesFromOneRevision: two writers that read the same revision
// race; exactly one writes.
func TestTwoTagWritesFromOneRevision(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{"tagOwners": {"tag:ci": ["persist-user@"], "tag:db": ["persist-user@"]}}`))
	require.NoError(t, err)

	n, _ := s.GetNodeByID(id)
	rev := n.Revision()

	errs := make(chan error, 2)

	for _, tag := range []string{"tag:ci", "tag:db"} {
		go func() {
			_, _, err := s.SetNodeTagsIf(id, []string{tag}, func(TagPolicy) (string, error) { return rev, nil })
			errs <- err
		}()
	}

	first, second := <-errs, <-errs
	refused := 0

	for _, err := range []error{first, second} {
		if errors.Is(err, ErrNodeRevisionChanged) {
			refused++
		} else {
			require.NoError(t, err)
		}
	}

	assert.Equal(t, 1, refused)
}

// TestPatchNode holds the name and the expiry changing together: a name
// taken refuses the expiry too, "" resets to the hostname's name, and null
// keeps the stored time behind the switch.
func TestPatchNode(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	other := s.CreateRegisteredNodeForTest(s.CreateUserForTest("bob"), "other")
	s.PutNodeInStoreForTest(*other)

	before, _ := s.GetNodeByID(id)
	later := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Microsecond)

	_, _, err := s.PatchNode(id, "", NodePatch{Name: new(other.GivenName), Expiry: &later})
	require.ErrorIs(t, err, ErrNodeNameNotUnique)

	n, _ := s.GetNodeByID(id)
	assert.Equal(t, before.Revision(), n.Revision(), "neither changed")

	_, _, err = s.PatchNode(id, "", NodePatch{Name: new("Web-1"), Expiry: &later})
	require.ErrorIs(t, err, ErrGivenNameInvalid, "a capital letter is refused, not lowered")

	_, _, err = s.PatchNode(id, "", NodePatch{Expiry: &later, NeverExpires: true})
	require.ErrorIs(t, err, ErrNodePatchExpiryAndNever)

	n, _, err = s.PatchNode(id, "", NodePatch{Name: new("web-1"), Expiry: &later})
	require.NoError(t, err)
	assert.Equal(t, "web-1", n.GivenName())

	exp, ok := n.KeyExpiry()
	require.True(t, ok)
	assert.True(t, exp.Equal(later))

	// Cut to microseconds, as PostgreSQL keeps it: SQLite would keep the
	// nanoseconds that the answer does not show.
	nanos := time.Date(2099, 7, 1, 0, 0, 0, 123456999, time.UTC)
	n, _, err = s.PatchNode(id, "", NodePatch{Expiry: &nanos})
	require.NoError(t, err)

	stored, err := s.DB().GetNodeByID(id)
	require.NoError(t, err)
	assert.Equal(t, nanos.Truncate(time.Microsecond), stored.Expiry.UTC())
	assert.Equal(t, nanos.Truncate(time.Microsecond), n.Expiry().Get())

	_, _, err = s.PatchNode(id, "", NodePatch{Expiry: &later})
	require.NoError(t, err)

	n, _, err = s.PatchNode(id, "", NodePatch{Name: new(""), NeverExpires: true})
	require.NoError(t, err)
	assert.Equal(t, "persist-node", n.GivenName(), "reset to the hostname's name")

	_, ok = n.KeyExpiry()
	assert.False(t, ok)
	assert.True(t, n.Expiry().Get().Equal(later), "the stored time stays")

	// A reset that ends on the name the node has renames nothing, so the
	// node is not sent a new DNS config.
	s.selfRefreshMu.Lock()
	s.selfRefresh = nil
	s.selfRefreshMu.Unlock()

	_, _, err = s.PatchNode(id, "", NodePatch{Name: new("")})
	require.NoError(t, err)

	s.selfRefreshMu.Lock()
	assert.Empty(t, s.selfRefresh, "no rename, no refresh")
	s.selfRefreshMu.Unlock()
}

// TestRevisionSurvivesRestart: a revision read before a restart still
// guards the write after it, though the database keeps less of a time than
// memory does.
func TestRevisionSurvivesRestart(t *testing.T) {
	for name, open := range map[string]func(*testing.T) *State{
		"sqlite": func(t *testing.T) *State {
			t.Helper()

			_, s, _ := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			return s
		},
		"postgres": newPostgresStateForTest,
	} {
		t.Run(name, func(t *testing.T) {
			s := open(t)

			node := s.CreateRegisteredNodeForTest(s.CreateUserForTest("restart-user"), "restart-node")
			s.PutNodeInStoreForTest(*node)

			// A time with nanoseconds, as an expire at the server's clock.
			at := time.Now().Add(time.Hour).Truncate(time.Microsecond).Add(789 * time.Nanosecond)

			n, _, err := s.PatchNode(node.ID, "", NodePatch{Expiry: &at})
			require.NoError(t, err)

			rev := n.Revision()

			require.NoError(t, s.Close())

			s, err = NewState(t.Context(), s.cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			_, _, err = s.PatchNode(node.ID, rev, NodePatch{Name: new("after-restart")})
			require.NoError(t, err, "the revision read before the restart still matches")
		})
	}
}

// TestDeleteNodeIfAfterAnotherDelete: a guarded delete that finds the row
// gone, because an old delete removed it and has not reached the NodeStore
// yet, frees nothing: that delete frees the addresses, once, and a node
// registered between the two never shares an address.
func TestDeleteNodeIfAfterAnotherDelete(t *testing.T) {
	s, node := deleteRaceSetup(t)

	// The old delete's row delete commits; it has not reached the NodeStore.
	require.NoError(t, s.db.DeleteNode(node.AsStruct()))

	_, err := s.DeleteNodeIf(node.ID(), "")
	require.ErrorIs(t, err, ErrNodeNotInNodeStore)

	_, _, err = s.ipAlloc.Next()
	require.ErrorIs(t, err, db.ErrCouldNotAllocateIP, "the guarded delete freed nothing")

	// The old delete goes on.
	s.nodeStore.DeleteNode(node.ID())
	s.ipAlloc.FreeIPs(node.IPs())

	_, _, err = s.ipAlloc.Next()
	require.NoError(t, err)

	_, _, err = s.ipAlloc.Next()
	require.ErrorIs(t, err, db.ErrCouldNotAllocateIP, "freed once")
}

// TestDeleteNodeIfRacingDeleteNoDataRace runs a guarded delete and an old
// delete of one node at once, for the race detector: the node ends deleted
// and its address free. It cannot see a second free, which removes from a
// set; TestDeleteNodeIfAfterAnotherDelete holds that.
func TestDeleteNodeIfRacingDeleteNoDataRace(t *testing.T) {
	for range 50 {
		s, node := deleteRaceSetup(t)

		var wg sync.WaitGroup

		wg.Go(func() { _, _ = s.DeleteNodeIf(node.ID(), "") })
		wg.Go(func() { _, _ = s.DeleteNode(node) })
		wg.Wait()

		_, ok := s.GetNodeByID(node.ID())
		require.False(t, ok)

		_, _, err := s.ipAlloc.Next()
		require.NoError(t, err)

		require.NoError(t, s.Close())
	}
}

// TestDeleteNodeIfPanicGivesClaimBack: a row delete that panics, recovered
// as the HTTP server's recoverer does, leaves no claim behind: the node
// takes admin writes and a delete again.
func TestDeleteNodeIfPanicGivesClaimBack(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	require.NoError(t, s.db.DB.Callback().Delete().Before("gorm:delete").
		Register("panic_node_delete", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				panic("injected")
			}
		}))

	func() {
		defer func() { require.NotNil(t, recover()) }()

		_, _ = s.DeleteNodeIf(id, "")
	}()

	require.NoError(t, s.db.DB.Callback().Delete().Remove("panic_node_delete"))

	_, _, err := s.PatchNode(id, "", NodePatch{Name: new("after-panic")})
	require.NoError(t, err, "no claim left behind")

	_, _, err = s.SetApprovedRoutes(id, nil)
	require.NoError(t, err)

	_, err = s.DeleteNodeIf(id, "")
	require.NoError(t, err, "persistMu was released")
}

// TestDeleteNodeRowOfNoNode: the row delete refuses a node view that holds
// no node rather than dereference it.
func TestDeleteNodeRowOfNoNode(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	require.ErrorIs(t, s.deleteNodeRow(types.NodeView{}), ErrNodeNotInNodeStore)
}

// deleteRaceSetup is a State whose IPv4 range holds two addresses: one node
// has the first, the second is taken, so a free shows in the next
// allocation.
func deleteRaceSetup(t *testing.T) (*State, types.NodeView) {
	t.Helper()

	prefix := netip.MustParsePrefix("100.64.0.0/30")
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	cfg.Prefixes.V4 = &prefix
	cfg.Prefixes.V6 = nil
	cfg.Prefixes.Allocation = types.IPAllocationStrategyRandom

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("delete-user")
	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	node, _, err := s.HandleNodeFromPreAuthKey(tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "delete-node"},
	}, key.NewMachine().Public())
	require.NoError(t, err)

	_, _, err = s.ipAlloc.Next()
	require.NoError(t, err)

	return s, node
}

// TestDeleteNodeIfKeepsNodeWholeOnDBFailure: when the row delete fails, the
// node is as it would be had nobody tried. A write the node made while the
// row was being deleted stays, its name does not move, the delete returns
// no change, and the node takes guarded writes again.
func TestDeleteNodeIfKeepsNodeWholeOnDBFailure(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	before, _ := s.GetNodeByID(id)

	require.NoError(t, s.db.DB.Callback().Delete().Before("gorm:delete").
		Register("fail_node_delete", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				// A session ends while the row is being deleted.
				s.nodeStore.UpdateNode(id, func(n *types.Node) { n.Hostname = "reported-meanwhile" })

				_ = tx.AddError(errInjectedNodeDelete)
			}
		}))
	t.Cleanup(func() { _ = s.db.DB.Callback().Delete().Remove("fail_node_delete") })

	c, err := s.DeleteNodeIf(id, before.Revision())
	require.ErrorIs(t, err, errInjectedNodeDelete)
	assert.Empty(t, c)

	after, ok := s.GetNodeByID(id)
	require.True(t, ok)
	assert.Equal(t, "reported-meanwhile", after.Hostname(), "a write made in the window is not lost")
	assert.Equal(t, before.GivenName(), after.GivenName())
	assert.Equal(t, before.Revision(), after.Revision())

	_, _, err = s.PatchNode(id, after.Revision(), NodePatch{Name: new("still-here")})
	require.NoError(t, err, "the node takes guarded writes again")

	_, err = s.db.GetNodeByID(id)
	require.NoError(t, err, "the row stays")
}

// TestPatchNodeResetOntoItsNameTellsNobody: a reset whose base name another
// node holds is bumped back to the name the node already has; peers hear of
// a rename only when the stored name moves.
func TestPatchNodeResetOntoItsNameTellsNobody(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	first, ok := s.GetNodeByID(id)
	require.True(t, ok)

	base := first.Hostname()

	_, _, err := s.PatchNode(id, "", NodePatch{Name: new("custom")})
	require.NoError(t, err)

	second := s.CreateRegisteredNodeForTest(s.CreateUserForTest("second"), "other")
	s.PutNodeInStoreForTest(*second)

	_, _, err = s.PatchNode(second.ID, "", NodePatch{Name: &base})
	require.NoError(t, err)
	s.DrainSelfRefreshes()

	n, c, err := s.PatchNode(id, "", NodePatch{Name: new("")})
	require.NoError(t, err)
	require.NotEqual(t, base, n.GivenName(), "the reset is bumped off the taken name")
	require.False(t, c.IsEmpty(), "the first reset renames the node")
	require.NotEmpty(t, s.DrainSelfRefreshes())

	again, repeat, err := s.PatchNode(id, n.Revision(), NodePatch{Name: new("")})
	require.NoError(t, err)
	require.Equal(t, n.GivenName(), again.GivenName())
	require.Equal(t, n.Revision(), again.Revision())
	require.Empty(t, s.DrainSelfRefreshes())
	require.True(t, repeat.IsEmpty(), "a reset that keeps the stored name tells no peer")
}

// TestRegistrationRefusesAKeyEndedAfterItsCheck: a registration read and
// checked its key, then the key was revoked or expired; the write of the node
// refuses it, for a new node and for a login with a new node key. A refused
// new node gives its addresses back, and nodes that joined keep theirs: each
// case has its own server whose address range holds two.
func TestRegistrationRefusesAKeyEndedAfterItsCheck(t *testing.T) {
	setup := func(t *testing.T) (*State, *types.User) {
		t.Helper()

		prefix := netip.MustParsePrefix("100.64.0.0/30")
		cfg := persistTestConfig(t.TempDir() + "/headscale.db")
		cfg.Prefixes.V4 = &prefix
		cfg.Prefixes.V6 = nil
		cfg.Prefixes.Allocation = types.IPAllocationStrategyRandom

		s, err := NewState(t.Context(), cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })

		return s, s.CreateUserForTest("ended-user")
	}

	// checkedKey is a key as a registration holds it after its checks.
	checkedKey := func(t *testing.T, s *State, user *types.User, reusable bool) *types.PreAuthKey {
		t.Helper()

		made, err := s.CreatePreAuthKey(user.TypedID(), reusable, false, new(time.Now().Add(time.Hour)), nil)
		require.NoError(t, err)

		pak, err := s.GetPreAuthKey(made.Key)
		require.NoError(t, err)
		require.NoError(t, pak.Validate())

		return pak
	}

	join := func(t *testing.T, s *State, user *types.User) (types.NodeView, tailcfg.RegisterRequest, key.MachinePublic, *types.PreAuthKeyNew) {
		t.Helper()

		made, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		machineKey := key.NewMachine().Public()
		req := tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: made.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "ended-node"},
		}

		node, _, err := s.HandleNodeFromPreAuthKey(req, machineKey)
		require.NoError(t, err)

		return node, req, machineKey, made
	}

	ends := []struct {
		name string
		end  func(*State, uint64) error
		want string
	}{
		{"revoked", (*State).RevokePreAuthKey, "authkey revoked"},
		{"expired", (*State).ExpirePreAuthKey, "authkey expired"},
	}

	for _, end := range ends {
		for _, reusable := range []bool{false, true} {
			t.Run(fmt.Sprintf("a new node, %s, reusable %t", end.name, reusable), func(t *testing.T) {
				s, user := setup(t)
				pak := checkedKey(t, s, user, reusable)
				require.NoError(t, end.end(s, pak.ID))

				_, err := s.createAndSaveNewNode(newNodeParams{
					User:           *pak.User,
					MachineKey:     key.NewMachine().Public(),
					NodeKey:        key.NewNode().Public(),
					Hostname:       "ended-node",
					Hostinfo:       &tailcfg.Hostinfo{Hostname: "ended-node"},
					RegisterMethod: util.RegisterMethodAuthKey,
					PreAuthKey:     pak,
				})

				var pakErr types.PAKError
				require.ErrorAs(t, err, &pakErr)
				require.Equal(t, end.want, pakErr.Error())
				require.Zero(t, s.ListNodes().Len())

				// The refused node took no address, so two nodes join; then
				// both addresses are held.
				join(t, s, user)
				join(t, s, user)

				_, _, err = s.ipAlloc.Next()
				require.ErrorIs(t, err, db.ErrCouldNotAllocateIP, "nodes that joined keep their addresses")
			})

			t.Run(fmt.Sprintf("a login with a new node key, %s, reusable %t", end.name, reusable), func(t *testing.T) {
				s, user := setup(t)
				node, regReq, machineKey, first := join(t, s, user)

				pak := checkedKey(t, s, user, reusable)
				req := regReq
				req.NodeKey = key.NewNode().Public()

				view, ok := s.GetNodeByID(node.ID())
				require.True(t, ok)

				reauth, err := pakReregister(view, pak, req.NodeKey, time.Now())
				require.NoError(t, err)
				require.True(t, reauth, "precondition: the login writes the key")

				require.NoError(t, end.end(s, pak.ID))

				_, _, err = s.reregisterNodeWithPAK(view, pak, nil, req, machineKey, "ended-node", req.Hostinfo.Clone())

				var pakErr types.PAKError
				require.ErrorAs(t, err, &pakErr)
				require.Equal(t, end.want, pakErr.Error())

				after, ok := s.GetNodeByID(node.ID())
				require.True(t, ok)
				require.Equal(t, regReq.NodeKey, after.NodeKey(), "the node is as it was")
				require.Equal(t, first.ID, after.AuthKeyID().Get())
			})
		}
	}
}

// loginOnBothDatabases runs test on a State on SQLite and on one on
// PostgreSQL; the PostgreSQL half skips when no server starts.
func loginOnBothDatabases(t *testing.T, test func(t *testing.T, s *State)) {
	t.Helper()

	t.Run("sqlite", func(t *testing.T) {
		s, err := NewState(t.Context(), persistTestConfig(t.TempDir()+"/headscale.db"))
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })

		test(t, s)
	})
	t.Run("postgres", func(t *testing.T) { test(t, newPostgresStateForTest(t)) })
}

// TestRefusedReauthIsNeverVisible: a login with a new node key whose key the
// claim refuses shows that key to no reader, no peer and no other persist,
// before the refusal or after it, also when the row update itself fails.
func TestRefusedReauthIsNeverVisible(t *testing.T) {
	for _, rowFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("row update fails %t", rowFails), func(t *testing.T) {
			loginOnBothDatabases(t, func(t *testing.T, s *State) {
				t.Helper()

				user := s.CreateUserForTest("refused")

				join := func(host string) (types.NodeView, tailcfg.RegisterRequest, key.MachinePublic) {
					made, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
					require.NoError(t, err)

					mk := key.NewMachine().Public()
					req := tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: made.Key},
						NodeKey:  key.NewNode().Public(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: host},
					}

					n, _, err := s.HandleNodeFromPreAuthKey(req, mk)
					require.NoError(t, err)

					return n, req, mk
				}

				node, regReq, machineKey := join("target")
				peer, _, _ := join("peer")

				// The key passed its checks, then was revoked.
				made, err := s.CreatePreAuthKey(user.TypedID(), false, false, new(time.Now().Add(time.Hour)), nil)
				require.NoError(t, err)
				pak, err := s.GetPreAuthKey(made.Key)
				require.NoError(t, err)
				require.NoError(t, s.RevokePreAuthKey(pak.ID))

				if rowFails {
					if s.cfg.Database.Type == types.DatabasePostgres {
						require.NoError(t, s.db.DB.Exec(`CREATE FUNCTION refuse() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$ LANGUAGE plpgsql`).Error)
						require.NoError(t, s.db.DB.Exec(`CREATE TRIGGER refuse BEFORE UPDATE ON nodes FOR EACH ROW EXECUTE FUNCTION refuse()`).Error)
					} else {
						require.NoError(t, s.db.DB.Exec(`CREATE TRIGGER refuse BEFORE UPDATE ON nodes BEGIN SELECT RAISE(ABORT, 'refused'); END`).Error)
					}
				}

				req := regReq
				req.NodeKey = key.NewNode().Public()

				requireOldKey := func(why string) {
					t.Helper()

					got, ok := s.GetNodeByID(node.ID())
					require.True(t, ok)
					require.Equal(t, regReq.NodeKey, got.NodeKey(), "an admin read, "+why)

					for _, p := range s.ListPeers(peer.ID()).All() {
						if p.ID() == node.ID() {
							require.Equal(t, regReq.NodeKey, p.NodeKey(), "a peer, "+why)
						}
					}
				}

				var windowPersist error

				pool := s.db.DB.ConnPool
				barrier := &beforeNodeTransaction{ConnPool: pool, before: func() {
					requireOldKey("while the claim runs")

					// What a map update's persist writes in that window.
					fresh, _ := s.nodeStore.GetNode(node.ID())
					windowPersist = s.db.DB.Select(nodeUpdateColumns).Updates(fresh.AsStruct()).Error
				}}
				s.db.DB.ConnPool = barrier
				s.db.DB.Statement.ConnPool = barrier

				restore := func() {
					s.db.DB.ConnPool = pool
					s.db.DB.Statement.ConnPool = pool
				}
				defer restore()

				view, _ := s.GetNodeByID(node.ID())
				_, _, err = s.reregisterNodeWithPAK(view, pak, nil, req, machineKey, "target", req.Hostinfo.Clone())

				restore()

				require.True(t, barrier.fired.Load())
				require.Error(t, err)

				if rowFails {
					require.Error(t, windowPersist)
				} else {
					require.ErrorIs(t, err, types.PAKError("authkey revoked"))
					require.NoError(t, windowPersist)
				}

				requireOldKey("after the refusal")

				_, err = s.persistNode(view)
				require.Equal(t, rowFails, err != nil)

				row, err := s.db.GetNodeByID(node.ID())
				require.NoError(t, err)
				require.Equal(t, regReq.NodeKey, row.NodeKey, "the row")
			})
		})
	}
}

// TestLoginKeepsItsOwnerOverAProfileRefresh: a refresh of a user's profile
// and a map request of the old session that changes only NetInfo, between a
// login's read of the node and its publish, change neither the node's owner,
// nor its auth key, nor the host name and requested tags of its Hostinfo. The
// login's writes and the map request's NetInfo hold in the NodeStore, in the
// row after the next ordinary persist, for a peer and in what the login
// answers.
func TestLoginKeepsItsOwnerOverAProfileRefresh(t *testing.T) {
	for _, toTag := range []bool{true, false} {
		t.Run(fmt.Sprintf("to tag %t", toTag), func(t *testing.T) {
			loginOnBothDatabases(t, func(t *testing.T, s *State) {
				t.Helper()

				owner := s.CreateUserForTest("owner")
				_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:review":["owner@"]},
					"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`))
				require.NoError(t, err)

				userKey, err := s.CreatePreAuthKey(owner.TypedID(), true, false, nil, nil)
				require.NoError(t, err)
				tagKey, err := s.CreatePreAuthKey(owner.TypedID(), true, false, nil, []string{"tag:review"})
				require.NoError(t, err)

				from, to := userKey, tagKey
				if !toTag {
					from, to = tagKey, userKey
				}

				peer := registerForPAKRereg(t, s, userKey)
				c := registerForPAKRereg(t, s, from)
				require.Equal(t, !toTag, c.node.IsTagged())

				// The login asks for the tags it gets, or for none, so each
				// direction changes RequestTags.
				var wantTags []string
				if toTag {
					wantTags = []string{"tag:review"}
				} else {
					_, ok := s.nodeStore.UpdateNode(c.node.ID(), func(n *types.Node) {
						n.Hostinfo = n.Hostinfo.Clone()
						n.Hostinfo.RequestTags = []string{"tag:review"}
					})
					require.True(t, ok)
				}

				mapDone := make(chan error, 1)

				pool := s.db.DB.ConnPool
				barrier := &inCommitLogin{ConnPool: pool, before: func() {
					_, _, err := s.UpdateUser(types.UserID(owner.ID), func(u *types.User) error {
						u.DisplayName = "Refreshed"

						return nil
					})
					require.NoError(t, err)

					// The old session reports a new DERP region and nothing else;
					// it writes the NodeStore, then waits for persistMu.
					old, ok := s.GetNodeByID(c.node.ID())
					require.True(t, ok)

					hi := old.Hostinfo().AsStruct()
					hi.NetInfo = &tailcfg.NetInfo{PreferredDERP: 9}

					go func() {
						_, err := s.UpdateNodeFromMapRequest(c.node.ID(), tailcfg.MapRequest{NodeKey: old.NodeKey(), DiscoKey: old.DiscoKey(), Hostinfo: hi})
						mapDone <- err
					}()

					waitParked(t, "[sync.Mutex.Lock", "UpdateNodeFromMapRequest")
				}}
				s.db.DB.ConnPool, s.db.DB.Statement.ConnPool = barrier, barrier

				req := c.regReq
				req.Auth = &tailcfg.RegisterResponseAuth{AuthKey: to.Key}
				req.NodeKey = key.NewNode().Public()
				req.Hostinfo = &tailcfg.Hostinfo{Hostname: "login-host", RequestTags: wantTags}
				told, _, err := s.HandleNodeFromPreAuthKey(req, c.machineKey)

				s.db.DB.ConnPool, s.db.DB.Statement.ConnPool = pool, pool

				require.NoError(t, err)
				require.True(t, barrier.fired.Load(), "the refresh ran inside the login")
				require.NoError(t, <-mapDone)

				live, ok := s.GetNodeByID(c.node.ID())
				require.True(t, ok)

				_, err = s.persistNode(live)
				require.NoError(t, err)

				row, err := s.db.GetNodeByID(c.node.ID())
				require.NoError(t, err)

				var seen types.NodeView

				for _, p := range s.ListPeers(peer.node.ID()).All() {
					if p.ID() == c.node.ID() {
						seen = p
					}
				}

				require.True(t, seen.Valid(), "the peer sees the node")

				for what, tagged := range map[string]bool{
					"the NodeStore": live.IsTagged(), "the row": row.IsTagged(),
					"the peer": seen.IsTagged(), "the login's answer": told.IsTagged(),
				} {
					assert.Equal(t, toTag, tagged, "%s keeps the login's owner", what)
				}

				for what, n := range map[string]types.NodeView{"the NodeStore": live, "the login's answer": told} {
					assert.Equal(t, to.ID, n.AuthKeyID().Get(), "%s: the key ID", what)
					assert.Equal(t, to.ID, n.AuthKey().ID(), "%s: the key record", what)
				}

				for what, hi := range map[string]tailcfg.HostinfoView{
					"the NodeStore": live.Hostinfo(), "the row": row.View().Hostinfo(),
					"the peer": seen.Hostinfo(), "the login's answer": told.Hostinfo(),
				} {
					assert.Equal(t, "login-host", hi.Hostname(), "%s: the login's host name", what)
					assert.Equal(t, wantTags, hi.RequestTags().AsSlice(), "%s: the login's requested tags", what)
					assert.EqualValues(t, 9, hi.NetInfo().PreferredDERP(), "%s: the map request's NetInfo", what)
				}

				require.NotNil(t, row.AuthKeyID)
				assert.Equal(t, to.ID, *row.AuthKeyID, "the row: the key ID")

				if !toTag {
					assert.Equal(t, owner.ID, live.User().ID(), "the NodeStore: the owner")
				}
			})
		})
	}
}

// TestLoginSurvivesAPersistBeforeItsPublish: a persist of the node between
// the commit of a login and its publish to the NodeStore writes the login,
// not the node the NodeStore still holds; persistMu is not held across that
// publish.
func TestLoginSurvivesAPersistBeforeItsPublish(t *testing.T) {
	loginOnBothDatabases(t, func(t *testing.T, s *State) {
		t.Helper()

		user := s.CreateUserForTest("window")
		k, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k)
		pak, err := s.GetPreAuthKey(k.Key)
		require.NoError(t, err)

		req := c.regReq
		req.NodeKey = key.NewNode().Public()

		// Hold the writer so the login's publish waits behind it.
		entered, release := make(chan struct{}), make(chan struct{})

		releaseOnce := sync.OnceFunc(func() { close(release) })
		defer releaseOnce()

		go s.nodeStore.UpdateNode(c.node.ID(), func(*types.Node) {
			close(entered)
			<-release
		})

		<-entered

		done := make(chan error, 1)

		go func() {
			_, err := c.reregister(c.node, pak, req)
			done <- err
		}()

		waitParkedOnWriteQueue(t, "persistThenPublish")

		live, _ := s.GetNodeByID(c.node.ID())
		require.Equal(t, c.regReq.NodeKey, live.NodeKey(), "not published yet")

		// What a map update persists in that window.
		_, err = s.persistNode(live)
		require.NoError(t, err)

		row, err := s.db.GetNodeByID(c.node.ID())
		require.NoError(t, err)
		require.Equal(t, req.NodeKey, row.NodeKey, "the persist keeps the committed login")

		releaseOnce()
		require.NoError(t, <-done)

		live, _ = s.GetNodeByID(c.node.ID())
		require.Equal(t, req.NodeKey, live.NodeKey())
	})
}

// TestUsersByIDsTakesItsContext: GetUsersByIDs, whose request ended, does
// not wait for the database connection, as TestUserReadsTakeTheirContext.
func TestUsersByIDsTakesItsContext(t *testing.T) {
	s, err := NewState(t.Context(), persistTestConfig(t.TempDir()+"/headscale.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("alice")

	held := s.db.DB.Begin()
	require.NoError(t, held.Error)

	defer held.Rollback()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	for name, read := range map[string]func() error{
		"by IDs": func() error {
			_, err := s.GetUsersByIDs(ctx, []types.UserID{types.UserID(user.ID)})
			return err
		},
	} {
		done := make(chan error, 1)

		go func() { done <- read() }()

		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled, name)
		case <-time.After(5 * time.Second):
			t.Fatalf("%s waited for the connection", name)
		}
	}
}

// TestOrdinarySaveKeepsDeletedCreatorCleared: a save that read a tagged node
// before its creator was deleted does not write the deleted user back. The
// save is held after its read, as a slow one would be.
func TestOrdinarySaveKeepsDeletedCreatorCleared(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("creator")
	node := database.CreateRegisteredNodeForTest(user, "tagged")
	node.UserID = nil
	node.Tags = []string{"tag:ci"}
	node.CreatedByUserID = &user.ID
	require.NoError(t, database.DB.Model(node).Select("UserID", "Tags", "CreatedByUserID").Updates(node).Error)
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })

	view, ok := s.GetNodeByID(node.ID)
	require.True(t, ok)
	require.Equal(t, user.ID, view.CreatedByUserID().Get())

	// Runs inside the save, after it read the node.
	s.publishing[node.ID] = func(*types.Node) {
		_, err := s.DeleteUser(types.UserID(user.ID))
		require.NoError(t, err)

		afterDelete, err := s.db.GetNodeByID(node.ID)
		require.NoError(t, err)
		require.Nil(t, afterDelete.CreatedByUserID)
	}

	_, err = s.persistNode(view)
	require.NoError(t, err)

	stored, err := s.db.GetNodeByID(node.ID)
	require.NoError(t, err)
	require.True(t, stored.IsTagged())
	require.Nil(t, stored.CreatedByUserID, "an ordinary save wrote the deleted creator back")
}

// registerNewPAKNode registers a new machine under hostname with a fresh
// reusable pre-auth key.
func registerNewPAKNode(t *testing.T, s *State, user *types.User, hostname string) types.NodeView {
	t.Helper()

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	node, _, err := s.HandleNodeFromPreAuthKey(tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: hostname},
		Expiry:   time.Now().Add(24 * time.Hour),
	}, key.NewMachine().Public())
	require.NoError(t, err)

	return node
}

// registerNewAuthPathNode registers a new machine under hostname through
// the interactive/OIDC completion path.
func registerNewAuthPathNode(t *testing.T, s *State, user *types.User, hostname string) types.NodeView {
	t.Helper()

	authID := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: key.NewMachine().Public(),
		NodeKey:    key.NewNode().Public(),
		Hostname:   hostname,
		Hostinfo:   &tailcfg.Hostinfo{Hostname: hostname},
	})))

	node, _, err := s.HandleNodeFromAuthPath(authID, types.UserID(user.ID), nil, util.RegisterMethodOIDC)
	require.NoError(t, err)

	return node
}

// TestRegistrationPersistsResolvedGivenName ensures the label the NodeStore
// writer resolves on registration (collision bump, empty fallback) reaches
// the database. Boot loads rows as stored, so a seed left in the database
// would be served after a restart: a duplicate label, or "" which drops the
// node from every peer map.
func TestRegistrationPersistsResolvedGivenName(t *testing.T) {
	for _, tt := range []struct {
		name     string
		register func(*testing.T, *State, *types.User, string) types.NodeView
	}{
		{name: "pak", register: registerNewPAKNode},
		{name: "auth_path", register: registerNewAuthPathNode},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dbPath := t.TempDir() + "/headscale.db"
			cfg := persistTestConfig(dbPath)

			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			user := s.CreateUserForTest("given-name")

			// Successful UPDATE statements on the nodes table.
			var updates atomic.Int64

			require.NoError(t, s.db.DB.Callback().Update().After("gorm:update").
				Register("count_node_updates", func(tx *gorm.DB) {
					if tx.Statement.Table == "nodes" && tx.Error == nil {
						updates.Add(1)
					}
				}))

			// "" and a punctuation-only hostname both sanitise to "",
			// which the writer replaces with the fallback label.
			regs := []struct {
				hostname string
				want     string
			}{
				{hostname: "dup", want: "dup"},
				{hostname: "dup", want: "dup-1"},
				{hostname: "dup", want: "dup-2"},
				{hostname: "", want: "node"},
				{hostname: "!!!", want: "node-1"},
			}

			ids := make([]types.NodeID, len(regs))

			for i, r := range regs {
				before := updates.Load()
				view := tt.register(t, s, user, r.hostname)
				ids[i] = view.ID()

				require.Equal(t, r.want, view.GivenName(), "hostname %q", r.hostname)
				require.NoError(t, types.ValidateGivenName(view.GivenName(), cfg.DNSConfig.BaseDomain))

				inStore, ok := s.GetNodeByID(view.ID())
				require.True(t, ok)
				assert.Equal(t, r.want, inStore.GivenName(), "hostname %q: NodeStore", r.hostname)

				stored, err := s.db.GetNodeByID(view.ID())
				require.NoError(t, err)
				assert.Equal(t, r.want, stored.GivenName,
					"hostname %q: database must hold the label the NodeStore resolved", r.hostname)

				assert.Equal(t, int64(0), updates.Load()-before,
					"hostname %q: registration must not need a second write", r.hostname)
			}

			require.NoError(t, s.Close())

			reopened := persistTestReopen(t, dbPath)
			for i, r := range regs {
				got, ok := reopened.GetNodeByID(ids[i])
				require.True(t, ok)
				assert.Equal(t, r.want, got.GivenName(),
					"hostname %q: a restart must serve the resolved label", r.hostname)
			}
		})
	}
}

// TestConcurrentRegistrationPersistsUniqueGivenNames ensures parallel
// registrations (registerLocks are per machine key) each persist their own
// resolved label, so the database ends up as unique as the NodeStore.
func TestConcurrentRegistrationPersistsUniqueGivenNames(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"

	s, err := NewState(t.Context(), persistTestConfig(dbPath))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("concurrent-names")

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	const n = 12

	ids := make([]types.NodeID, n)
	errs := make([]error, n)
	start := make(chan struct{})

	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start

			node, _, err := s.HandleNodeFromPreAuthKey(tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "same"},
				Expiry:   time.Now().Add(24 * time.Hour),
			}, key.NewMachine().Public())

			errs[i] = err
			if err == nil {
				ids[i] = node.ID()
			}
		})
	}

	close(start)
	wg.Wait()

	byName := make(map[string]types.NodeID, n)

	for i, id := range ids {
		require.NoError(t, errs[i])

		inStore, ok := s.GetNodeByID(id)
		require.True(t, ok)

		stored, err := s.db.GetNodeByID(id)
		require.NoError(t, err)
		assert.Equal(t, inStore.GivenName(), stored.GivenName,
			"node %d: database must hold the NodeStore label", id)

		byName[inStore.GivenName()] = id
	}

	require.Len(t, byName, n, "every registration must get a unique label")

	for i := range n {
		want := "same"
		if i > 0 {
			want = fmt.Sprintf("same-%d", i)
		}

		assert.Contains(t, byName, want)
	}

	require.NoError(t, s.Close())

	reopened := persistTestReopen(t, dbPath)
	for name, id := range byName {
		got, ok := reopened.GetNodeByID(id)
		require.True(t, ok)
		assert.Equal(t, name, got.GivenName(), "a restart must serve the resolved label")
	}
}

// TestRegistrationNameTransactionFailure proves failed creation never publishes
// a name or consumes a key, and a retry can claim the same collision suffix.
func TestRegistrationNameTransactionFailure(t *testing.T) {
	for _, path := range []string{"pak_insert", "pak_consume", "auth_path"} {
		t.Run(path, func(t *testing.T) {
			dbPath := t.TempDir() + "/headscale.db"
			s, err := NewState(t.Context(), persistTestConfig(dbPath))
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			user := s.CreateUserForTest("name-transaction")
			registerNewPAKNode(t, s, user, "dup")

			pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
			require.NoError(t, err)

			machine := key.NewMachine().Public()
			nodeKey := key.NewNode().Public()
			authID := types.MustAuthID()

			entry := types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: machine, NodeKey: nodeKey, Hostname: "dup",
				Hostinfo: &tailcfg.Hostinfo{Hostname: "dup"},
			})
			if path == "auth_path" {
				require.NoError(t, s.SetAuthCacheEntry(authID, entry))
			}

			register := func() (types.NodeView, error) {
				if path == "auth_path" {
					node, _, err := s.HandleNodeFromAuthPath(authID, types.UserID(user.ID), nil, util.RegisterMethodOIDC)
					return node, err
				}

				node, _, err := s.HandleNodeFromPreAuthKey(tailcfg.RegisterRequest{
					Auth:    &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey: nodeKey, Hostinfo: &tailcfg.Hostinfo{Hostname: "dup"},
				}, machine)

				return node, err
			}

			const failName = "fail_name_transaction"

			gdb := s.db.DB

			fail := func(tx *gorm.DB) {
				if (path == "pak_consume" && tx.Statement.Table == "credentials") ||
					(path != "pak_consume" && tx.Statement.Table == "nodes") {
					_ = tx.AddError(errInjectedNodeUpdate)
				}
			}
			if path == "pak_consume" {
				require.NoError(t, gdb.Callback().Update().After("gorm:update").Register(failName, fail))
			} else {
				require.NoError(t, gdb.Callback().Create().After("gorm:create").Register(failName, fail))
			}

			node, err := register()
			require.ErrorIs(t, err, errInjectedNodeUpdate)
			require.False(t, node.Valid())
			require.Equal(t, 1, s.ListNodes().Len())
			rows, err := s.db.ListNodes()
			require.NoError(t, err)
			require.Len(t, rows, 1, "the inserted row must roll back")

			storedKey, err := s.GetPreAuthKeyByID(pak.ID)
			require.NoError(t, err)
			require.False(t, storedKey.Used, "key consumption must roll back with the node")

			if path == "auth_path" {
				select {
				case <-entry.WaitForAuth():
					t.Fatal("failed creation must not approve the waiting client")
				default:
				}
			}

			if path == "pak_consume" {
				require.NoError(t, gdb.Callback().Update().Remove(failName))
			} else {
				require.NoError(t, gdb.Callback().Create().Remove(failName))
			}

			node, err = register()
			require.NoError(t, err)
			require.Equal(t, "dup-1", node.GivenName(), "failure must not reserve the name")
			stored, err := s.db.GetNodeByID(node.ID())
			require.NoError(t, err)
			require.Equal(t, node.GivenName(), stored.GivenName)
			require.NoError(t, s.Close())
			reopened := persistTestReopen(t, dbPath)
			got, ok := reopened.GetNodeByID(node.ID())
			require.True(t, ok)
			require.Equal(t, "dup-1", got.GivenName())
		})
	}
}
