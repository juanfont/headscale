package state

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestTaggedReauthKeepsNilExpiry ensures that when an existing tagged node
// re-authenticates through the auth path and re-advertises a tag it is still
// permitted to hold, it stays tagged AND keeps key-expiry disabled (nil).
// Tagged nodes never expire, so applyAuthNodeUpdate must not assign an expiry
// to a node that remains tagged just because the auth used the
// convert-from-tag lookup path.
func TestTaggedReauthKeepsNilExpiry(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("reauth-user")
	node := database.CreateRegisteredNodeForTest(user, "reauth-node")
	machineKey := node.MachineKey
	nodeID := node.ID
	nodeKey := node.NodeKey
	discoKey := node.DiscoKey

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	// Make the node tagged with tag:foo and Expiry=nil. Leaving UserID nil
	// indexes it under userID 0 so the same-user machine-key lookup misses and
	// HandleNodeFromAuthPath takes the convert-from-tag branch. The User field
	// is retained for created-by tracking, which lets the tag re-advertisement
	// be permitted.
	seeded, ok := s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.Tags = []string{"tag:foo"}
		n.UserID = nil
		n.User = user
		n.Expiry = nil
	})
	require.True(t, ok)
	require.True(t, seeded.IsTagged(), "precondition: node must be tagged")
	require.True(t, seeded.Valid())

	policy := fmt.Sprintf(`{"tagOwners":{"tag:foo":["%s@"]}}`, user.Name)
	_, err = s.SetPolicy([]byte(policy))
	require.NoError(t, err)
	require.True(
		t,
		s.NodeCanHaveTag(seeded, "tag:foo"),
		"precondition: tagged node must be permitted to re-advertise tag:foo",
	)

	// Registration that re-advertises tag:foo and carries a non-nil client
	// expiry (the normal tailscale client case).
	clientExpiry := time.Now().Add(180 * 24 * time.Hour)
	regData := &types.RegistrationData{
		MachineKey: machineKey,
		NodeKey:    nodeKey,
		DiscoKey:   discoKey,
		Hostname:   "reauth-node",
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "reauth-node",
			RequestTags: []string{"tag:foo"},
		},
		Expiry: &clientExpiry,
	}

	authID := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(regData)))

	finalNode, _, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		nil,
		util.RegisterMethodOIDC,
	)
	require.NoError(t, err)
	require.True(t, finalNode.Valid())

	require.True(
		t,
		finalNode.IsTagged(),
		"node should remain tagged after re-advertising a permitted tag",
	)

	require.Nil(
		t,
		finalNode.AsStruct().Expiry,
		"tagged node must keep nil key expiry (tagged nodes never expire)",
	)
}

// TestTaggedReauthWithReusedUserPAK reproduces issue #3312: a containerized
// node registered with a user-owned one-shot pre-auth key, then converted to a
// tagged node (UserID cleared to NULL), is logged out when the container
// restarts and re-registers with the SAME, now-used TS_AUTHKEY.
//
// Root cause: findExistingNodeForPAK (state.go) looks the node up by the PAK's
// owning user (alice). After tagging, the node is indexed under UserID(0), so
// the same-user machine-key lookup misses, the re-registration fast-path is
// skipped, and the already-used one-shot PAK is re-validated and rejected with
// "authkey already used" — logging the node out.
//
// https://github.com/juanfont/headscale/issues/3312
func TestTaggedReauthWithReusedUserPAK(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("authkey-user")

	policy := fmt.Sprintf(`{"tagOwners":{"tag:foo":["%s@"]}}`, user.Name)
	_, err = s.SetPolicy([]byte(policy))
	require.NoError(t, err)

	// One-shot, user-owned PAK: `headscale auth keys create <user>`.
	pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()

	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "authkey-node"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}

	// First registration: node joins as alice, the one-shot PAK is consumed.
	first, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.True(t, first.Valid())
	nodeID := first.ID()

	// `headscale nodes tags set <node> tag:foo`: convert to a tagged node. This clears
	// both UserID and User (state.SetNodeTags), diverging the node's ownership
	// from the still-user-owned PAK.
	tagged, _, err := s.SetNodeTags(nodeID, []string{"tag:foo"})
	require.NoError(t, err)
	require.True(t, tagged.IsTagged(), "precondition: node must be tagged")

	// Container restart: the same node re-registers with the SAME, now-used
	// one-shot TS_AUTHKEY. The machine key proves identity, so this must
	// succeed. It currently fails with "authkey already used".
	second, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(
		t,
		err,
		"re-registration with a reused user PAK on a tagged node must not be rejected",
	)
	require.True(t, second.Valid())
	require.True(t, second.IsTagged(), "node must remain tagged after re-registration")
	require.Equal(
		t,
		nodeID,
		second.ID(),
		"must update the existing node, not create a new one",
	)
}

// reregisterExpiredUserNodeWithSpentKey registers a user-owned node with a
// one-shot key, forces it into the expired state, and re-registers with the
// same spent key. sameNodeKey distinguishes the two re-auth shapes:
//   - false: the node rotates its node key (normal tailscale client on re-auth)
//   - true:  the node reuses its node key
//
// In both cases an expired node is genuinely re-authenticating and must present
// a valid key; a spent one-shot key must be rejected.
func reregisterExpiredUserNodeWithSpentKey(
	t *testing.T,
	sameNodeKey bool,
) (types.NodeView, error) {
	t.Helper()

	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("expired-user")

	pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()

	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "expired-node"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}

	first, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.True(t, first.Valid())
	require.False(t, first.IsTagged(), "precondition: node must be user-owned")

	// Force the node into the expired state.
	past := time.Now().Add(-1 * time.Hour)
	_, ok := s.nodeStore.UpdateNode(first.ID(), func(n *types.Node) {
		n.Expiry = &past
	})
	require.True(t, ok)

	reReg := regReq
	if !sameNodeKey {
		reReg.NodeKey = key.NewNode().Public()
	}

	node, _, err := s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())

	return node, err
}

// TestExpiredUserNodeReusedOneShotKey_RotatedNodeKey: a node rotating its node
// key on re-auth is already a key rotation, so the key is re-validated.
func TestExpiredUserNodeReusedOneShotKey_RotatedNodeKey(t *testing.T) {
	_, err := reregisterExpiredUserNodeWithSpentKey(t, false)
	require.Error(
		t,
		err,
		"expired node re-authenticating with a rotated node key must present a valid key",
	)
	require.Contains(t, err.Error(), "authkey already used")
}

// TestExpiredUserNodeReusedOneShotKey_SameNodeKey: the security boundary must
// not depend on the client rotating its node key. An expired node re-using its
// node key is asked for a new one, so a spent one-shot key never re-authorises
// it.
func TestExpiredUserNodeReusedOneShotKey_SameNodeKey(t *testing.T) {
	_, err := reregisterExpiredUserNodeWithSpentKey(t, true)
	require.ErrorIs(t, err, ErrNodeKeyExpired)
}

// TestReusableUserPAKReauthOnTaggedNodeNoDuplicate guards against a reusable
// user pre-auth key creating a second node when it is re-presented for a node
// that has since been converted to tagged. The node must be updated in place.
func TestReusableUserPAKReauthOnTaggedNodeNoDuplicate(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("reusable-user")

	policy := fmt.Sprintf(`{"tagOwners":{"tag:foo":["%s@"]}}`, user.Name)
	_, err = s.SetPolicy([]byte(policy))
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "reusable-node"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}

	first, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)

	_, _, err = s.SetNodeTags(first.ID(), []string{"tag:foo"})
	require.NoError(t, err)

	second, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.True(t, second.IsTagged())
	require.Equal(t, first.ID(), second.ID(), "must update in place, not duplicate")
	require.Equal(t, 1, s.ListNodes().Len(), "machine must map to exactly one node")
}

// TestTaggedPAKReauthConvertsUserOwnedNode ensures logging in with a tagged
// pre-auth key on a machine that already has a user-owned node converts that
// node in place (same machine, new ownership) rather than creating a duplicate, whether
// or not the key records who created it.
func TestTaggedPAKReauthConvertsUserOwnedNode(t *testing.T) {
	for _, withCreator := range []bool{false, true} {
		t.Run(fmt.Sprintf("creator=%t", withCreator), func(t *testing.T) {
			testTaggedPAKReauthConvertsUserOwnedNode(t, withCreator)
		})
	}
}

func testTaggedPAKReauthConvertsUserOwnedNode(t *testing.T, withCreator bool) {
	t.Helper()

	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("owner")

	var creator *types.UserID
	if withCreator {
		creator = s.CreateUserForTest("admin").TypedID()
	}

	userPak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: userPak.Key},
		NodeKey:  nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "owned-node"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}

	owned, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.False(t, owned.IsTagged(), "precondition: node is user-owned")

	// A tagged key logs the same machine in again with a new node key, as
	// --force-reauth does; under its own node key the node would only wake.
	taggedPak, err := s.CreatePreAuthKey(creator, true, false, nil, []string{"tag:foo"})
	require.NoError(t, err)

	convReq := regReq
	convReq.Auth = &tailcfg.RegisterResponseAuth{AuthKey: taggedPak.Key}
	convReq.NodeKey = key.NewNode().Public()

	converted, _, err := s.HandleNodeFromPreAuthKey(convReq, machineKey.Public())
	require.NoError(t, err)
	require.Equal(t, owned.ID(), converted.ID(), "must convert in place, not duplicate")
	require.True(t, converted.IsTagged(), "node must become tagged")
	require.Equal(t, []string{"tag:foo"}, converted.Tags().AsSlice())
	require.Equal(t, 1, s.ListNodes().Len(), "machine must map to exactly one node")
}

// registerTwoUsersOnOneMachine registers two user-owned nodes that share a
// machine key (the "create new, do not transfer" multi-user device state) and
// returns the State and the shared machine key.
func registerTwoUsersOnOneMachine(
	t *testing.T,
) (*State, key.MachinePublic, types.NodeID) {
	t.Helper()

	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	u1 := s.CreateUserForTest("u1")
	u2 := s.CreateUserForTest("u2")
	mk := key.NewMachine()

	reg := func(pakUser *types.User) types.NodeView {
		pak, err := s.CreatePreAuthKey(pakUser.TypedID(), true, false, nil, nil)
		require.NoError(t, err)
		n, _, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "multi"},
				Expiry:   time.Now().Add(24 * time.Hour),
			},
			mk.Public(),
		)
		require.NoError(t, err)

		return n
	}

	n1 := reg(u1)
	n2 := reg(u2)
	require.NotEqual(
		t,
		n1.ID(),
		n2.ID(),
		"precondition: two distinct nodes share the machine key",
	)
	require.Equal(t, 2, s.ListNodes().Len())

	return s, mk.Public(), n1.ID()
}

// TestTaggedPAKReauthRejectsAmbiguousMultiUserNode: a tagged pre-auth key on a
// machine that has more than one user-owned node cannot know which to convert,
// so the registration is rejected rather than converting an arbitrary one and
// orphaning the rest.
func TestTaggedPAKReauthRejectsAmbiguousMultiUserNode(t *testing.T) {
	for _, withCreator := range []bool{false, true} {
		t.Run(fmt.Sprintf("creator=%t", withCreator), func(t *testing.T) {
			s, mk, n1 := registerTwoUsersOnOneMachine(t)

			// A key created by one of the two owners is still a tagged key.
			var creator *types.UserID

			if withCreator {
				nv, ok := s.GetNodeByID(n1)
				require.True(t, ok)

				creator = new(types.UserID(nv.UserID().Get()))
			}

			taggedPak, err := s.CreatePreAuthKey(
				creator,
				true,
				false,
				nil,
				[]string{"tag:foo"},
			)
			require.NoError(t, err)

			_, _, err = s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: taggedPak.Key},
					NodeKey:  key.NewNode().Public(),
					Hostinfo: &tailcfg.Hostinfo{Hostname: "multi"},
					Expiry:   time.Now().Add(24 * time.Hour),
				},
				mk,
			)
			require.ErrorIs(t, err, ErrAmbiguousNodeOwnership)
			require.Equal(
				t,
				2,
				s.ListNodes().Len(),
				"no node created or converted on rejection",
			)
		})
	}
}

// TestAuthPathOnTaggedMachine: a login on a machine with a tagged node and
// another user's node re-authenticates the tagged node only for the user it
// was tagged from; anyone else gets a device of their own, even under the
// tagged node's node key.
func TestAuthPathOnTaggedMachine(t *testing.T) {
	s, mk, n1 := registerTwoUsersOnOneMachine(t)

	_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":["u1@"]}}`))
	require.NoError(t, err)
	tagged, _, err := s.SetNodeTags(n1, []string{"tag:foo"})
	require.NoError(t, err)
	require.True(t, tagged.IsTagged())

	login := func(user *types.User, nodeKey key.NodePublic) (types.NodeView, error) {
		t.Helper()

		authID := types.MustAuthID()
		require.NoError(
			t,
			s.SetAuthCacheEntry(
				authID,
				types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: mk,
					NodeKey:    nodeKey,
					Hostname:   "multi",
					Hostinfo:   &tailcfg.Hostinfo{Hostname: "multi"},
				}),
			),
		)

		node, _, err := s.HandleNodeFromAuthPath(
			authID,
			types.UserID(user.ID),
			nil,
			util.RegisterMethodOIDC,
		)

		return node, err
	}

	u3 := s.CreateUserForTest("u3")
	other, err := login(u3, tagged.NodeKey())
	require.NoError(t, err)
	assert.NotEqual(t, n1, other.ID(), "another user gets a device of their own")
	assert.Equal(t, u3.ID, other.UserID().Get())

	current, ok := s.GetNodeByID(n1)
	require.True(t, ok)
	assert.True(t, current.IsTagged(), "the tagged node is untouched")

	u1, err := s.GetUserByName("u1")
	require.NoError(t, err)

	claimed, err := login(u1, key.NewNode().Public())
	require.NoError(t, err)
	assert.Equal(t, n1, claimed.ID(), "the user it was tagged from takes it back")
	assert.False(t, claimed.IsTagged())
	assert.Equal(t, 3, s.ListNodes().Len())
}

// TestUserKeyOnLoginJoinedTaggedNode: an admin-tagged node that joined by
// login records no former owner, so no user key speaks for it. Under its own
// node key a key only wakes it; under a new one each user gets a device of
// their own.
func TestUserKeyOnLoginJoinedTaggedNode(t *testing.T) {
	s := newRetagTestState(t)
	owner := s.CreateUserForTest("login-owner")
	machineKey := key.NewMachine().Public()
	nodeKey := key.NewNode().Public()

	authID := types.MustAuthID()
	require.NoError(
		t,
		s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: machineKey,
			NodeKey:    nodeKey,
			Hostname:   "login-node",
			Hostinfo:   &tailcfg.Hostinfo{Hostname: "login-node"},
		})),
	)
	joined, _, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(owner.ID),
		nil,
		util.RegisterMethodOIDC,
	)
	require.NoError(t, err)

	_, err = s.SetPolicy([]byte(`{"tagOwners":{"tag:prod":["login-owner@"]}}`))
	require.NoError(t, err)
	_, _, err = s.SetNodeTags(joined.ID(), []string{"tag:prod"})
	require.NoError(t, err)

	for _, user := range []*types.User{owner, s.CreateUserForTest("login-other")} {
		pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		register := func(nk key.NodePublic) types.NodeView {
			t.Helper()

			node, _, err := s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey:  nk,
					Hostinfo: &tailcfg.Hostinfo{Hostname: "login-node"},
				},
				machineKey,
			)
			require.NoError(t, err)

			return node
		}

		woken := register(nodeKey)
		assert.Equal(
			t,
			joined.ID(),
			woken.ID(),
			"%s: its own node key wakes it",
			user.Name,
		)
		assert.True(t, woken.IsTagged())

		own := register(key.NewNode().Public())
		assert.NotEqual(t, joined.ID(), own.ID(), "%s: a device of its own", user.Name)
		assert.Equal(t, user.ID, own.UserID().Get())
	}

	current, ok := s.GetNodeByID(joined.ID())
	require.True(t, ok)
	assert.True(t, current.IsTagged(), "the tagged node is untouched")
	assert.Equal(t, nodeKey, current.NodeKey())
	assert.Equal(t, 3, s.ListNodes().Len())
}

// seededTaggedNode holds the identity of a node seeded into the genuinely
// tag-owned state, so re-auth tests can drive HandleNodeFromAuthPath and then
// re-read the node to assert its post-conditions.
type seededTaggedNode struct {
	s       *State
	regData *types.RegistrationData
	id      types.NodeID
	cfg     *types.Config
}

// seedTagOwnedNode registers a node under a seed user, then rewrites it into the
// genuinely tag-owned state that `tailscale up --advertise-tags` produces:
// tagged, with neither UserID nor User set. This is the shape the issue #3374
// DB dump shows (`user_id: None`), and the shape that CreateRegisteredNodeForTest
// alone does not produce (it leaves a real user attached).
//
// createdByName controls the retained "created by" user: "" reproduces the pure
// tag-owned state (issue #3374); a non-empty name reproduces a node that kept a
// created-by User (UserID still nil) — used to prove authorisation keys off the
// authenticating user, not the created-by user. When set, that user is created
// in the DB so it resolves in policy.
func seedTagOwnedNode(
	t *testing.T,
	tags []string,
	createdByName string,
) seededTaggedNode {
	t.Helper()

	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	seedUser := database.CreateUserForTest("seed")
	node := database.CreateRegisteredNodeForTest(seedUser, "tagged-node")

	var createdBy *types.User
	if createdByName != "" {
		createdBy = database.CreateUserForTest(createdByName)
	}

	regData := &types.RegistrationData{
		MachineKey: node.MachineKey,
		NodeKey:    node.NodeKey,
		DiscoKey:   node.DiscoKey,
		Hostname:   "tagged-node",
	}

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	// Genuinely tag-owned: tags set, UserID nil. UserID nil indexes the node
	// under userID 0, so HandleNodeFromAuthPath takes the convert-from-tag
	// branch — the path the issue exercises. User mirrors createdBy. It joined
	// by login, so it carries no auth key.
	seeded, ok := s.nodeStore.UpdateNode(node.ID, func(n *types.Node) {
		n.Tags = tags
		n.UserID = nil
		n.User = createdBy
		n.Expiry = nil
		n.RegisterMethod = util.RegisterMethodOIDC
		n.AuthKeyID = nil
		n.AuthKey = nil
	})
	require.True(t, ok)
	require.True(t, seeded.IsTagged(), "precondition: node must be tagged")

	return seededTaggedNode{s: s, regData: regData, id: node.ID, cfg: cfg}
}

// reopen closes the current State and reloads it from the same database, so a
// test can assert that a mutation was actually persisted (not just applied to
// the in-memory NodeStore). Returns the reloaded node view.
func (n seededTaggedNode) reopen(t *testing.T) types.NodeView {
	t.Helper()

	require.NoError(t, n.s.Close())

	s2, err := NewState(t.Context(), n.cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s2.Close() })

	v, ok := s2.GetNodeByID(n.id)
	require.True(t, ok, "node must reload from DB after restart")

	return v
}

// reauth replays an interactive re-auth (OIDC/CLI) of the seeded tag-owned
// machine as authUser, advertising requestTags. clientExpiry is the expiry the
// tailscale client requests (nil for none); it must be ignored while the node
// stays tagged.
func (n seededTaggedNode) reauth(
	t *testing.T,
	authUser *types.User,
	requestTags []string,
	clientExpiry *time.Time,
) (types.NodeView, error) {
	t.Helper()

	// Sync the policy manager's user cache. Production keeps it current because
	// State.CreateUser refreshes it on every user creation; the CreateUserForTest
	// DB helper does not, so tests that create the authenticating user after
	// NewState must sync before tag authorisation can resolve them as a tag owner.
	require.NoError(t, n.s.UpdatePolicyManagerUsersForTest())

	rd := *n.regData
	rd.Hostinfo = &tailcfg.Hostinfo{
		Hostname:    n.regData.Hostname,
		RequestTags: requestTags,
	}
	rd.Expiry = clientExpiry

	authID := types.MustAuthID()
	require.NoError(t, n.s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&rd)))

	node, _, err := n.s.HandleNodeFromAuthPath(
		authID,
		types.UserID(authUser.ID),
		nil,
		util.RegisterMethodOIDC,
	)

	return node, err
}

// get re-reads the seeded node from the store.
func (n seededTaggedNode) get(t *testing.T) types.NodeView {
	t.Helper()

	v, ok := n.s.GetNodeByID(n.id)
	require.True(t, ok, "seeded node must still exist")

	return v
}

// TestTaggedReauthAddTagAsOwner reproduces issue #3374 with the issue's own
// scenario: a tag-owned node holding tag:tag1 re-authenticates with
// --advertise-tags=tag:tag1,tag:tag2, and the authenticating user (ci-admin,
// via group:ci) owns BOTH tags. Today headscale rejects the whole set as
// "invalid or not permitted", leaving the re-keyed node logged out.
//
// This is stronger than re-advertising the already-held set: it exercises BOTH
// authorization checks on the reauth path, which both ask "can this NODE have
// the tag" instead of "can the authenticating USER apply it":
//
//  1. the pre-check validateRequestTags (state.go, before NodeStore.UpdateNode);
//  2. the apply-time re-check inside processReauthTags (state.go), whose
//     rejection return is discarded (`_ =`) on the assumption that the
//     pre-check already passed.
//
// A fix that only addresses (1) makes the call return success while
// processReauthTags silently drops the newly-requested tag — so this test
// asserts on the resulting tag SET, not merely on the absence of an error.
//
// https://github.com/juanfont/headscale/issues/3374
func TestTaggedReauthAddTagAsOwner(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:tag1"}, "")

	admin := n.s.CreateUserForTest("ci-admin")

	// Mirror the issue's acl.json: group:ci = [ci-admin], and group:ci owns
	// both tags. Ownership through a group is part of the reported scenario.
	policy := fmt.Sprintf(
		`{"groups":{"group:ci":["%s@"]},"tagOwners":{"tag:tag1":["group:ci"],"tag:tag2":["group:ci"]}}`,
		admin.Name,
	)
	_, err := n.s.SetPolicy([]byte(policy))
	require.NoError(t, err)

	// Client requests an expiry; a node that stays tagged must ignore it.
	clientExpiry := time.Now().Add(180 * 24 * time.Hour)
	finalNode, err := n.reauth(t, admin, []string{"tag:tag1", "tag:tag2"}, &clientExpiry)
	require.NoError(
		t,
		err,
		"tag owner re-authenticating a tagged node with owned tags must be permitted (issue #3374)",
	)
	require.True(t, finalNode.Valid())
	require.True(t, finalNode.IsTagged(), "node must remain tagged")

	// The whole point of the re-auth: the node must actually carry both tags.
	// A fix that only silences the pre-check leaves tag:tag2 dropped here.
	require.ElementsMatch(
		t,
		[]string{"tag:tag1", "tag:tag2"},
		finalNode.Tags().AsSlice(),
		"node must hold the full re-advertised owned tag set, not a silently truncated one",
	)

	// Tag ownership invariants matching the issue's DB dump (user_id None,
	// expiry None): a tagged node stays user-less and never expires.
	require.False(
		t,
		finalNode.User().Valid(),
		"tagged node must carry no user (user_id None)",
	)
	require.Nil(
		t,
		finalNode.AsStruct().Expiry,
		"tagged node keeps nil key expiry; the client-requested expiry must be ignored",
	)
}

// TestTaggedReauthSameTagAsOwner covers the issue's minimal claim: "at minimum,
// a device should be able to re-authenticate with the same tag set it already
// holds, which is also rejected today." Node is tag-owned (no user), tagger owns
// the tag, re-auth re-advertises exactly the held tag.
func TestTaggedReauthSameTagAsOwner(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	tagger := n.s.CreateUserForTest("tagger")
	_, err := n.s.SetPolicy(
		fmt.Appendf(nil, `{"tagOwners":{"tag:foo":["%s@"]}}`, tagger.Name),
	)
	require.NoError(t, err)

	finalNode, err := n.reauth(t, tagger, []string{"tag:foo"}, nil)
	require.NoError(
		t,
		err,
		"tagged node re-advertising the same owned tag must be permitted (issue #3374)",
	)
	require.True(t, finalNode.IsTagged(), "node must remain tagged")
	require.ElementsMatch(t, []string{"tag:foo"}, finalNode.Tags().AsSlice())
	require.False(t, finalNode.User().Valid(), "tagged node must carry no user")
	require.Nil(t, finalNode.AsStruct().Expiry, "tagged node keeps nil key expiry")
}

// TestTaggedReauthRemoveTagAsOwner is a P0 silent-data-loss guard: a tag-owned
// node holding [tag:tag1, tag:tag2] re-auths advertising only [tag:tag1]. The
// dropped tag must actually be removed. A fix that only relaxes the pre-check
// leaves processReauthTags rejecting every tag, so the node silently retains
// both — a success return with the wrong tag set.
func TestTaggedReauthRemoveTagAsOwner(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:tag1", "tag:tag2"}, "")

	owner := n.s.CreateUserForTest("owner")
	policy := fmt.Sprintf(
		`{"tagOwners":{"tag:tag1":["%s@"],"tag:tag2":["%s@"]}}`,
		owner.Name,
		owner.Name,
	)
	_, err := n.s.SetPolicy([]byte(policy))
	require.NoError(t, err)

	finalNode, err := n.reauth(t, owner, []string{"tag:tag1"}, nil)
	require.NoError(t, err, "owner narrowing an owned tag set must be permitted")
	require.True(t, finalNode.IsTagged(), "node still tagged (tag:tag1 remains)")
	require.ElementsMatch(
		t,
		[]string{"tag:tag1"},
		finalNode.Tags().AsSlice(),
		"tag:tag2 must be removed, not silently retained",
	)
	require.Nil(t, finalNode.AsStruct().Expiry, "tagged node keeps nil key expiry")
	require.Equal(t, 1, n.s.ListNodes().Len(), "machine must map to exactly one node")
}

// TestTaggedReauthReplaceTagSetAsOwner is a P0 silent-data-loss guard: a
// tag-owned node holding [tag:tag1] re-auths advertising an entirely different
// owned tag [tag:tag2]. The node must end up on tag:tag2 only, not silently keep
// tag:tag1.
func TestTaggedReauthReplaceTagSetAsOwner(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:tag1"}, "")

	owner := n.s.CreateUserForTest("owner")
	policy := fmt.Sprintf(
		`{"tagOwners":{"tag:tag1":["%s@"],"tag:tag2":["%s@"]}}`,
		owner.Name,
		owner.Name,
	)
	_, err := n.s.SetPolicy([]byte(policy))
	require.NoError(t, err)

	finalNode, err := n.reauth(t, owner, []string{"tag:tag2"}, nil)
	require.NoError(
		t,
		err,
		"owner replacing one owned tag with another must be permitted",
	)
	require.True(t, finalNode.IsTagged())
	require.ElementsMatch(
		t,
		[]string{"tag:tag2"},
		finalNode.Tags().AsSlice(),
		"node must switch to tag:tag2 only, not silently keep tag:tag1",
	)
}

// TestTaggedReauthAuthUserOwnsNotCreatedBy is the purest statement of the bug:
// the node retains a created-by User who does NOT own the tag, while the
// authenticating user DOES. Authorisation must key off the authenticating user,
// so this must be permitted. (Before the fix, NodeCanHaveTag consults the
// created-by user and rejects.)
func TestTaggedReauthAuthUserOwnsNotCreatedBy(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "creator")

	admin := n.s.CreateUserForTest("admin")

	// Only admin owns tag:foo; the created-by "creator" does not.
	_, err := n.s.SetPolicy(
		fmt.Appendf(nil, `{"tagOwners":{"tag:foo":["%s@"]}}`, admin.Name),
	)
	require.NoError(t, err)

	finalNode, err := n.reauth(t, admin, []string{"tag:foo"}, nil)
	require.NoError(
		t,
		err,
		"authorisation must key off the authenticating user, not the created-by user",
	)
	require.True(t, finalNode.IsTagged())
	require.ElementsMatch(t, []string{"tag:foo"}, finalNode.Tags().AsSlice())
}

func TestTaggedReauthAutogroupOwners(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:service"}, "")
	_, err := n.s.SetPolicy([]byte(`{"tagOwners":{
		"tag:service": ["autogroup:member"],
		"tag:agent": ["autogroup:tagged"]
	}}`))
	require.NoError(t, err)

	member := n.s.CreateUserForTest("member")
	node, err := n.reauth(t, member, []string{"tag:service", "tag:agent"}, nil)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"tag:service", "tag:agent"}, node.Tags().AsSlice())
	require.False(t, node.UserID().Valid())
}

// TestTaggedReauthUntagReturnsToAuthUser covers tagged->user: re-auth with empty
// RequestTags untags the node and returns ownership to the authenticating user,
// with the client-requested expiry now applied (tagged nodes have no expiry;
// user-owned nodes do). The untagging user need not own the tag.
func TestTaggedReauthUntagReturnsToAuthUser(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	alice := n.s.CreateUserForTest("alice")
	// alice does not own tag:foo; untagging (empty RequestTags) is always allowed.
	_, err := n.s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":["someone-else@"]}}`))
	require.NoError(t, err)

	clientExpiry := time.Now().Add(90 * 24 * time.Hour)
	finalNode, err := n.reauth(t, alice, []string{}, &clientExpiry)
	require.NoError(t, err, "untagging via empty RequestTags must always be permitted")
	require.False(t, finalNode.IsTagged(), "node must become user-owned")
	require.Empty(t, finalNode.Tags().AsSlice())
	require.True(t, finalNode.User().Valid(), "ownership returns to a user")
	require.Equal(
		t,
		alice.ID,
		finalNode.User().ID(),
		"ownership returns to the authenticating user",
	)
	require.NotNil(
		t,
		finalNode.AsStruct().Expiry,
		"a now-user-owned node takes the client-requested expiry",
	)
}

// TestTaggedReauthUntagClearsEphemeralAuthKey guards the interactive-path mirror
// of the #3370 ephemeral bug: a node joined with a user's tagged *ephemeral*
// pre-auth key, then untagged via their interactive re-auth, must not keep the ephemeral key
// reference. Otherwise it stays IsEphemeral() and is garbage-collected on its
// next disconnect, silently deleting the user's just-claimed device — and the
// stale reference survives a control-plane restart via the reloaded AuthKeyID.
func TestTaggedReauthUntagClearsEphemeralAuthKey(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	alice := n.s.CreateUserForTest("alice")
	_, err := n.s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":["someone-else@"]}}`))
	require.NoError(t, err)

	// Attach a tagged, ephemeral auth key to the seeded node (the shape a
	// `tailscale up --authkey <ephemeral tagged key>` node has).
	ephKey, err := n.s.CreatePreAuthKey(
		alice.TypedID(),
		false,
		true, /*ephemeral*/
		nil,
		[]string{"tag:foo"},
	)
	require.NoError(t, err)
	pak, err := n.s.GetPreAuthKeyByID(ephKey.ID)
	require.NoError(t, err)

	seeded, ok := n.s.nodeStore.UpdateNode(n.id, func(nd *types.Node) {
		nd.RegisterMethod = util.RegisterMethodAuthKey
		nd.AuthKey = pak.AsCredential()
		nd.AuthKeyID = &pak.ID
		nd.Ephemeral = pak.Ephemeral
	})
	require.True(
		t,
		ok,
	)
	require.True(
		t,
		seeded.IsEphemeral(),
		"precondition: node is ephemeral (tagged ephemeral key)",
	)

	// Untag via interactive re-auth (empty RequestTags).
	finalNode, err := n.reauth(t, alice, []string{}, nil)
	require.NoError(t, err)
	require.False(
		t,
		finalNode.IsTagged(),
		"node must become user-owned",
	)
	require.False(
		t,
		finalNode.IsEphemeral(),
		"untagged node must not keep the ephemeral auth-key reference",
	)
	require.False(
		t,
		finalNode.AuthKeyID().Valid(),
		"auth key reference must be cleared when a node is untagged",
	)

	// Confirm the cleared reference is PERSISTED, not just applied in memory:
	// reload the State from the database and assert the node is still
	// non-ephemeral. This is what fails if AuthKeyID is not written on the
	// untag path — the node reloads as ephemeral and gets GC-deleted.
	reloaded := n.reopen(t)
	require.False(
		t,
		reloaded.IsEphemeral(),
		"untagged node must remain non-ephemeral after a control-plane restart",
	)
	require.False(
		t,
		reloaded.AuthKeyID().Valid(),
		"cleared auth key reference must persist across restart",
	)
}

// TestTaggedReauthRejectsUnownedTag pins the security boundary: the fix
// authorises the authenticating user, it must not skip authorisation. A tag the
// authenticating user does not own is still rejected, and the node is left
// byte-for-byte unchanged — same tags, same node key (NOT rotated), no user,
// nil expiry — matching the issue's post-rejection DB/nodes-list state.
func TestTaggedReauthRejectsUnownedTag(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	tagger := n.s.CreateUserForTest("tagger")
	other := n.s.CreateUserForTest("other")

	// tagger owns tag:foo; tag:bar is owned by a different user.
	policy := fmt.Sprintf(
		`{"tagOwners":{"tag:foo":["%s@"],"tag:bar":["%s@"]}}`,
		tagger.Name,
		other.Name,
	)
	_, err := n.s.SetPolicy([]byte(policy))
	require.NoError(t, err)

	before := n.get(t)
	beforeKey := before.NodeKey()

	_, err = n.reauth(t, tagger, []string{"tag:foo", "tag:bar"}, nil)
	require.Error(
		t,
		err,
		"a tag the authenticating user does not own must still be rejected",
	)
	require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted)

	// The rejected re-auth must not have mutated the node. Validation runs before
	// NodeStore.UpdateNode, so tags, ownership, expiry and the node key are all
	// preserved (issue's nodes-list-after-failed-reauth still shows the old key).
	after := n.get(t)
	require.ElementsMatch(
		t,
		[]string{"tag:foo"},
		after.Tags().AsSlice(),
		"tags unchanged",
	)
	require.True(t, after.IsTagged())
	require.False(t, after.User().Valid(), "still no user (user_id None)")
	require.Nil(t, after.AsStruct().Expiry, "expiry unchanged")
	require.Equal(
		t,
		beforeKey,
		after.NodeKey(),
		"node key must not be rotated on a rejected re-auth",
	)
	require.Equal(
		t,
		1,
		n.s.ListNodes().Len(),
	)
}

// TestTaggedReauthUndefinedTagRejected covers the distinct NodeCanHaveTag branch
// where a requested tag is not defined in the policy at all (vs. defined but
// owned by another user). The owned tag alone would pass; the undefined tag must
// force rejection of the whole set.
func TestTaggedReauthUndefinedTagRejected(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	owner := n.s.CreateUserForTest("owner")
	_, err := n.s.SetPolicy(
		fmt.Appendf(nil, `{"tagOwners":{"tag:foo":["%s@"]}}`, owner.Name),
	)
	require.NoError(t, err)

	_, err = n.reauth(t, owner, []string{"tag:foo", "tag:undefined"}, nil)
	require.Error(t, err, "a tag not defined in policy must be rejected")
	require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted)

	after := n.get(t)
	require.ElementsMatch(
		t,
		[]string{"tag:foo"},
		after.Tags().AsSlice(),
		"node unchanged on rejection",
	)
}

// TestTaggedReauthDuplicateTagsDeduped guards the slices.Compact in
// processReauthTags: an owner re-advertising the same tag twice must succeed and
// the node must hold a single copy.
func TestTaggedReauthDuplicateTagsDeduped(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	owner := n.s.CreateUserForTest("owner")
	_, err := n.s.SetPolicy(
		fmt.Appendf(nil, `{"tagOwners":{"tag:foo":["%s@"]}}`, owner.Name),
	)
	require.NoError(t, err)

	finalNode, err := n.reauth(t, owner, []string{"tag:foo", "tag:foo"}, nil)
	require.NoError(t, err)
	require.ElementsMatch(
		t,
		[]string{"tag:foo"},
		finalNode.Tags().AsSlice(),
		"duplicate requested tags must be deduped to a single tag",
	)
}

// TestTaggedReauthPreservesOnlineAndLastSeen pins the reauth side-effect
// invariants documented at applyAuthNodeUpdate: online status is owned by the
// poll lifecycle and must not be reset here, and LastSeen is refreshed.
func TestTaggedReauthPreservesOnlineAndLastSeen(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	owner := n.s.CreateUserForTest("owner")
	_, err := n.s.SetPolicy(
		fmt.Appendf(nil, `{"tagOwners":{"tag:foo":["%s@"]}}`, owner.Name),
	)
	require.NoError(t, err)

	// Mark the node online before reauth.
	_, ok := n.s.nodeStore.UpdateNode(n.id, func(nd *types.Node) {
		nd.IsOnline = new(true)
	})
	require.True(t, ok)

	finalNode, err := n.reauth(t, owner, []string{"tag:foo"}, nil)
	require.NoError(t, err)
	require.NotNil(t, finalNode.IsOnline().Get())
	require.True(
		t,
		finalNode.IsOnline().Get(),
		"re-auth must not reset online status (owned by the poll lifecycle)",
	)
	require.NotNil(t, finalNode.LastSeen().Get(), "LastSeen must be set on reauth")
}

// TestIssue3371_TaggedNodeInteractiveReloginAfterLogout reproduces the
// interactive/OIDC arm of https://github.com/juanfont/headscale/issues/3371
// ("With no key (interactive): the register URL is printed and the login never
// completes").
//
// A logout stamps a stale PAST expiry on a tagged node. When the node
// re-authenticates through the auth path (HandleNodeFromAuthPath ->
// applyAuthNodeUpdate), the tagged->tagged branch keeps the existing expiry
// ("Tagged → Tagged: keep existing expiry (nil) - no action needed",
// state.go). That comment assumes the existing expiry is nil; after a logout it
// is a past timestamp, so the node stays expired. The fix must clear a stale
// past expiry on a node that remains tagged (scoped to IsExpired(), so a
// deliberate future expiry is preserved).
func TestIssue3371_TaggedNodeInteractiveReloginAfterLogout(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("interactive-user")
	node := database.CreateRegisteredNodeForTest(user, "interactive-tagged")
	machineKey := node.MachineKey
	nodeID := node.ID
	discoKey := node.DiscoKey

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	// Make the node tagged with a stale PAST expiry (the state a `tailscale
	// logout` leaves behind). Leaving UserID nil but retaining User routes the
	// re-auth through the convert-from-tag branch and lets the tag
	// re-advertisement be permitted (mirrors TestTaggedReauthKeepsNilExpiry,
	// which seeds Expiry=nil; here the only change is a past expiry).
	past := time.Now().Add(-1 * time.Hour)
	seeded, ok := s.nodeStore.UpdateNode(nodeID, func(n *types.Node) {
		n.Tags = []string{"tag:foo"}
		n.UserID = nil
		n.User = user
		n.Expiry = &past
	})
	require.True(
		t,
		ok,
	)
	require.True(
		t,
		seeded.IsTagged(),
		"precondition: node is tagged",
	)
	require.True(
		t,
		seeded.IsExpired(),
		"precondition: logout left the tagged node expired",
	)

	policy := fmt.Sprintf(`{"tagOwners":{"tag:foo":["%s@"]}}`, user.Name)
	_, err = s.SetPolicy([]byte(policy))
	require.NoError(t, err)
	require.True(
		t,
		s.NodeCanHaveTag(seeded, "tag:foo"),
		"precondition: tagged node is permitted to re-advertise tag:foo",
	)

	// Interactive/OIDC relogin: the client re-advertises the same tag (rotating
	// its node key, as a real client does). The node must come back not-expired.
	regData := &types.RegistrationData{
		MachineKey: machineKey,
		NodeKey:    key.NewNode().Public(),
		DiscoKey:   discoKey,
		Hostname:   "interactive-tagged",
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "interactive-tagged",
			RequestTags: []string{"tag:foo"},
		},
	}
	authID := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(regData)))

	relogged, _, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		nil,
		util.RegisterMethodOIDC,
	)
	require.NoError(t, err)
	require.True(t, relogged.Valid())

	require.True(t, relogged.IsTagged(), "node stays tagged after interactive relogin")
	require.False(
		t,
		relogged.IsExpired(),
		"issue #3371: interactive relogin must clear the stale logout expiry",
	)
	require.Nil(
		t,
		relogged.AsStruct().Expiry,
		"issue #3371: tagged node must have key-expiry disabled after interactive relogin",
	)
}

// TestIssue3371_TaggedNodePastExpirySelfHealsOnReregister covers the 0.29.x
// upgrade path: a tagged node broken by an OLDER headscale carries a past
// expiry persisted in its DB row. After a restart (State reloads the row) it
// comes back expired, and its next auth-key re-registration must self-heal it
// by clearing the stale past expiry. This is the "part b" defensive clear.
func TestIssue3371_TaggedNodePastExpirySelfHealsOnReregister(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)

	_, err = s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":["tagger@"]}}`))
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(nil, true, false, nil, []string{"tag:foo"})
	require.NoError(t, err)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "broken-tagged"},
	}
	node, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)

	nodeID := node.ID()

	// A prior (buggy) version persisted a past expiry on this tagged node.
	past := time.Now().Add(-1 * time.Hour)
	err = s.DB().NodeSetExpiry(nodeID, &past)
	require.NoError(t, err)

	// Restart: reload State from the same database file.
	require.NoError(t, s.Close())

	s2, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s2.Close() })

	reloaded, ok := s2.GetNodeByID(nodeID)
	require.True(t, ok)
	require.False(
		t,
		reloaded.IsExpired(),
		"a tagged node's key expiry is off, so a stale past expiry does not lock it out",
	)

	// Re-register (rotating the node key). The stale past expiry must be cleared.
	reregReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "broken-tagged"},
	}
	healed, _, err := s2.HandleNodeFromPreAuthKey(reregReq, machineKey.Public())
	require.NoError(t, err)
	require.True(t, healed.IsTagged(), "node stays tagged")
	require.False(
		t,
		healed.IsExpired(),
		"issue #3371: re-registration must self-heal a tagged node broken by an older version",
	)
	require.True(
		t,
		healed.KeyExpiryDisabled(),
		"issue #3371: a tagged node keeps key expiry off",
	)
	require.Equal(t, nodeID, healed.ID(), "must be the same node")
}

func TestExpiredTaggedNodeRequiresValidPreAuthKey(t *testing.T) {
	for _, reusable := range []bool{false, true} {
		t.Run(fmt.Sprintf("reusable=%t", reusable), func(t *testing.T) {
			s := newRetagTestState(t)
			pak, err := s.CreatePreAuthKey(nil, reusable, false, nil, []string{"tag:foo"})
			require.NoError(t, err)
			c := registerForPAKRereg(t, s, pak)
			past := time.Now().Add(-time.Hour)
			_, _, err = s.ExpireNodeAt(c.node.ID(), past)
			require.NoError(t, err)
			nsBefore, rowBefore := c.fields(t)
			require.Equal(t, past.UnixNano(), nsBefore.Expiry)
			require.Equal(t, nsBefore, rowBefore)

			_, _, err = s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
			require.ErrorIs(
				t,
				err,
				ErrNodeKeyExpired,
				"the old node key is answered first",
			)

			req := c.regReq
			req.NodeKey = key.NewNode().Public()

			node, _, err := s.HandleNodeFromPreAuthKey(req, c.machineKey)
			if !reusable {
				require.ErrorIs(t, err, types.PAKError("authkey already used"))
				nsAfter, rowAfter := c.fields(t)
				require.Equal(
					t,
					nsBefore,
					nsAfter,
					"a spent key must leave the node expired",
				)
				require.Equal(
					t,
					rowBefore,
					rowAfter,
					"a spent key must leave the row expired",
				)

				return
			}

			require.NoError(t, err)
			require.Equal(t, c.node.ID(), node.ID())
			require.True(
				t,
				node.KeyExpiryDisabled(),
				"a valid tagged key turns key expiry off",
			)
			require.False(t, node.IsExpired(), "a valid key renews the node")
			current, ok := s.GetNodeByID(c.node.ID())
			require.True(t, ok)
			require.False(t, current.IsExpired())

			stored, err := s.db.GetNodeByID(c.node.ID())
			require.NoError(t, err)
			require.False(t, stored.IsExpired())
		})
	}
}

// TestTaggedPAKReauthRetagsExistingTaggedNode reproduces issue #3370: an
// already-tagged node re-authenticating with a *fresh, valid* tagged pre-auth
// key carrying *different* tags has that key validated and consumed, but its
// tags are silently discarded — the node keeps its old tags.
//
// Root cause: the in-place re-registration path in HandleNodeFromPreAuthKey
// only applies a key's tags when a tagged key converts a user-owned node
// (`pak.IsTagged() && !node.IsTagged()`). An already-tagged node fails
// `!node.IsTagged()`, so a differently-tagged key leaves the tags unchanged —
// while the single-use key is still marked used below (hsdb.UsePreAuthKey).
//
// Tagged-PAK tags are authorised by possession of the key (only syntactic
// `tag:` validation at creation; no tagOwners policy is required — the bug
// reproduces with an empty policy). Re-keying is Tailscale's documented method
// for changing an auth-key device's tags, so a fresh key's tags must be
// applied on re-registration.
//
// https://github.com/juanfont/headscale/issues/3370
func TestTaggedPAKReauthRetagsExistingTaggedNode(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	// Empty policy: tagged-PAK tags need no tagOwners entry (issue reproduces
	// with a completely empty policy).

	// KEY1: single-use tags-only key carrying tag:tag1.
	key1, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:tag1"})
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: key1.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "retag-node"},
	}

	// Initial registration: node comes up tagged tag:tag1.
	first, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.True(t, first.IsTagged(), "precondition: node registered tagged")
	require.Equal(t, []string{"tag:tag1"}, first.Tags().AsSlice())
	nodeID := first.ID()
	firstIPv4 := first.IPv4()
	firstIPv6 := first.IPv6()

	// KEY2: fresh single-use tags-only key carrying tag:tag2.
	key2, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:tag2"})
	require.NoError(t, err)

	// `tailscale up --force-reauth --auth-key KEY2`: same machine, rotated node
	// key, fresh valid key. This validates and consumes KEY2.
	reReg := regReq
	reReg.Auth = &tailcfg.RegisterResponseAuth{AuthKey: key2.Key}
	reReg.NodeKey = key.NewNode().Public()

	second, _, err := s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, err)
	require.Equal(t, nodeID, second.ID(), "must update in place, not duplicate")
	require.Equal(t, 1, s.ListNodes().Len(), "machine must map to exactly one node")
	require.True(t, second.IsTagged(), "node must remain tagged")

	// KEY2 was validated and consumed regardless of the outcome.
	consumed, err := s.GetPreAuthKeyByID(key2.ID)
	require.NoError(t, err)
	require.True(t, consumed.Used, "single-use key was consumed by the re-auth")

	// The consumed key's tags must be applied: re-keying retags the device
	// (Tailscale's documented behaviour). This is the assertion that fails
	// before the fix — the node keeps ["tag:tag1"].
	require.Equal(
		t,
		[]string{"tag:tag2"},
		second.Tags().AsSlice(),
		"re-authenticating with a differently-tagged key must retag the node, "+
			"not silently discard the tags of the consumed key",
	)

	// Identity continuity: the reporter stresses "same node, same IP". The
	// re-auth updates in place, so the machine key and both Tailscale IPs are
	// preserved while the node key rotates. A retag must not re-allocate IPs or
	// duplicate the node.
	require.Equal(
		t,
		machineKey.Public(),
		second.MachineKey(),
		"machine key is the stable identity across re-auth",
	)
	require.Equal(
		t,
		firstIPv4,
		second.IPv4(),
		"IPv4 preserved across retag",
	)
	require.Equal(
		t,
		firstIPv6,
		second.IPv6(),
		"IPv6 preserved across retag",
	)
	require.NotEqual(
		t,
		first.NodeKey(),
		second.NodeKey(),
		"--force-reauth rotates the node key",
	)

	// A retagged node stays a tagged node: user-less and key-expiry disabled.
	require.Nil(t, second.AsStruct().Expiry, "tagged node keeps nil key expiry")
}

// TestTaggedPAKReauthSameKeyPreservesTags is the counterpart constraint to
// #3370: re-authenticating with the *same* tagged key must NOT clobber the
// node's current tags, even after an admin retagged it via
// `headscale nodes tags set`. This is the unit-level guard for the integration
// test TestTagsAuthKeyWithTagAdminOverrideReauthPreserves (admin decisions are
// authoritative), and it is why the retag discriminator must key on the
// pre-auth key's *identity* (a different key) rather than on "validation ran"
// (a --force-reauth with the same key also runs validation). This test passes
// today and must keep passing after the #3370 fix.
func TestTaggedPAKReauthSameKeyPreservesTags(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	// tag:admin must be permitted for the admin SetNodeTags call, and the
	// key's tag:orig defined for the key to register.
	_, err = s.SetPolicy([]byte(`{"tagOwners":{"tag:admin":["admin@"],"tag:orig":[]}}`))
	require.NoError(t, err)

	// Reusable tagged key (the shape used by the admin-override integration
	// test) so the same key can be presented twice.
	pak, err := s.CreatePreAuthKey(nil, true, false, nil, []string{"tag:orig"})
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "sticky-node"},
	}

	first, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.Equal(t, []string{"tag:orig"}, first.Tags().AsSlice())
	nodeID := first.ID()

	// Admin retags the node out-of-band.
	tagged, _, err := s.SetNodeTags(nodeID, []string{"tag:admin"})
	require.NoError(t, err)
	require.Equal(t, []string{"tag:admin"}, tagged.Tags().AsSlice())

	// `--force-reauth` with the SAME key: rotate the node key so validation
	// runs, exactly like the client does.
	reReg := regReq
	reReg.NodeKey = key.NewNode().Public()

	second, _, err := s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, err)
	require.Equal(
		t,
		nodeID,
		second.ID(),
	)
	require.Equal(
		t,
		[]string{"tag:admin"},
		second.Tags().AsSlice(),
		"re-authenticating with the same key must preserve the admin-assigned tags",
	)
}

// TestPAKRestartPresentingAnotherKey: tsnet programs, containerboot and a
// --config auth key send the configured key on every start, under the node
// key the node already has, and after a key rotation it is not the key the
// node joined with. As on SaaS (servertest/testdata/steps/reauth-wake*.hujson)
// the restart only wakes the node: the key is not judged, not spent and
// changes nothing. A new node key still needs a valid key.
func TestPAKRestartPresentingAnotherKey(t *testing.T) {
	tjoda, cache := []string{"tag:tjoda"}, []string{"tag:cache"}
	expire := func(t *testing.T, s *State, _, other uint64) {
		t.Helper()
		require.NoError(t, s.ExpirePreAuthKey(other))
	}
	revoke := func(t *testing.T, s *State, _, other uint64) {
		t.Helper()
		require.NoError(t, s.RevokePreAuthKey(other))
	}
	expireBoth := func(t *testing.T, s *State, join, other uint64) {
		t.Helper()
		require.NoError(t, s.ExpirePreAuthKey(join))
		require.NoError(t, s.ExpirePreAuthKey(other))
	}

	tests := []struct {
		name      string
		joinTags  []string // nil joins with a user key
		otherTags []string // nil with otherUser is a user's untagged key
		otherUser bool
		spend     bool // a sibling joins with the key first
		spoil     func(t *testing.T, s *State, join, other uint64)
	}{
		{
			"same tags, spent",
			tjoda,
			tjoda,
			false,
			true,
			nil,
		},
		{
			"same tags, spent and expired",
			tjoda,
			tjoda,
			false,
			true,
			expire,
		},
		{
			"same tags, expired",
			tjoda,
			tjoda,
			false,
			false,
			expire,
		},
		{
			"same tags, revoked",
			tjoda,
			tjoda,
			false,
			false,
			revoke,
		},
		{
			"same tags, user's tagged key spent and expired, own key expired",
			tjoda,
			tjoda,
			true,
			true,
			expireBoth,
		},
		{
			"same tags, unused",
			tjoda,
			tjoda,
			false,
			false,
			nil,
		},
		{
			"other tags, unused",
			tjoda,
			cache,
			false,
			false,
			nil,
		},
		{
			"other tags, spent",
			tjoda,
			cache,
			false,
			true,
			nil,
		},
		{
			"user's key on tagged node, unused",
			tjoda,
			nil,
			true,
			false,
			nil,
		},
		{
			"tagged key on user node, unused",
			nil,
			tjoda,
			false,
			false,
			nil,
		},
		{
			"tagged key on user node, spent",
			nil,
			tjoda,
			false,
			true,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newRetagTestState(t)
			user := s.CreateUserForTest("owner").TypedID()

			var joinUser, otherUser *types.UserID
			if tt.joinTags == nil {
				joinUser = user
			}

			if tt.otherUser {
				otherUser = user
			}

			join, err := s.CreatePreAuthKey(joinUser, false, false, nil, tt.joinTags)
			require.NoError(t, err)

			c := registerForPAKRereg(t, s, join)

			other, err := s.CreatePreAuthKey(otherUser, false, false, nil, tt.otherTags)
			require.NoError(t, err)

			joinNew := func() error {
				_, _, err := s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: other.Key},
						NodeKey:  key.NewNode().Public(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: "new"},
					},
					key.NewMachine().Public(),
				)

				return err
			}

			if tt.spend {
				require.NoError(t, joinNew())
			}

			if tt.spoil != nil {
				tt.spoil(t, s, join.ID, other.ID)
			}

			restart := c.regReq
			restart.Hostinfo = &tailcfg.Hostinfo{Hostname: "h0"}
			restart.Auth = &tailcfg.RegisterResponseAuth{AuthKey: other.Key}
			nsBefore, rowBefore := c.fields(t)

			node, _, err := s.HandleNodeFromPreAuthKey(restart, c.machineKey)
			require.NoError(
				t,
				err,
				"a restart under the node's own node key must not judge the key it sends",
			)
			require.Equal(t, c.node.ID(), node.ID())

			nsAfter, rowAfter := c.fields(t)
			require.Equal(
				t,
				nsBefore,
				nsAfter,
				"the key a restart sends must not change the node",
			)
			require.Equal(
				t,
				rowBefore,
				rowAfter,
				"the key a restart sends must not change the row",
			)

			stored, err := s.GetPreAuthKeyByID(other.ID)
			require.NoError(t, err)
			require.Equal(
				t,
				tt.spend,
				stored.Used,
				"a restart must not spend the key it sends",
			)

			if !tt.spend && tt.spoil == nil {
				require.NoError(
					t,
					joinNew(),
					"the key a restart sent must still join a new device",
				)

				return
			}

			login := restart
			login.NodeKey = key.NewNode().Public()
			_, _, err = s.HandleNodeFromPreAuthKey(login, c.machineKey)
			require.ErrorAs(
				t,
				err,
				new(types.PAKError),
				"a new node key needs a valid key",
			)

			nsAfter, rowAfter = c.fields(t)
			require.Equal(
				t,
				nsBefore,
				nsAfter,
				"a refused login must not change the node",
			)
			require.Equal(
				t,
				rowBefore,
				rowAfter,
				"a refused login must not change the row",
			)
		})
	}
}

// retagReauthCase drives the #3370 retag scenario with configurable key shapes
// so the sibling cases below stay a few lines each. It registers a node with
// key1, then re-registers the same machine with key2, and returns the
// re-registered node. rotateNodeKey mirrors --force-reauth (the client rotates
// its node key); when false the client reuses its node key.
func retagReauthCase(
	t *testing.T,
	s *State,
	key1Tags, key2Tags []string,
	key1User, key2User *types.UserID,
	reusable, rotateNodeKey bool,
) (types.NodeView, types.NodeView) {
	t.Helper()

	key1, err := s.CreatePreAuthKey(key1User, reusable, false, nil, key1Tags)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: key1.Key},
		NodeKey:  nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "retag-node"},
	}

	first, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)

	key2, err := s.CreatePreAuthKey(key2User, reusable, false, nil, key2Tags)
	require.NoError(t, err)

	reReg := regReq

	reReg.Auth = &tailcfg.RegisterResponseAuth{AuthKey: key2.Key}
	if rotateNodeKey {
		reReg.NodeKey = key.NewNode().Public()
	}

	second, _, err := s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, err)
	require.Equal(t, first.ID(), second.ID(), "must update in place, not duplicate")

	return first, second
}

// TestTaggedPAKReauthReusableKeyRetags: a *reusable* differently-tagged key
// must retag too. The retag must key on key identity, not on the single-use
// `Used` flag, so it cannot be coupled to single-use semantics.
func TestTaggedPAKReauthReusableKeyRetags(t *testing.T) {
	s := newRetagTestState(t)
	_, second := retagReauthCase(t, s,
		[]string{"tag:tag1"}, []string{"tag:tag2"}, nil, nil, true /*reusable*/, true)
	require.Equal(t, []string{"tag:tag2"}, second.Tags().AsSlice())
}

// TestTaggedPAKReauthSameSingleUseKeySameNodeKeyPreservesTags guards the #2830
// container-restart permutation for a tags-only single-use key: presenting the
// SAME (already-used) single-use key with the SAME node key must take the
// skip-validation fast path, succeed, and keep the node's tags — not reject
// with "authkey already used" and not spuriously retag. This confirms the
// keyChanged/isRetag additions never fire for a same-key restart, the exact
// property #2830/#3312 depend on. (The existing #3312 test uses a user-owned
// one-shot key; this covers the tags-only single-use key.)
func TestTaggedPAKReauthSameSingleUseKeySameNodeKeyPreservesTags(t *testing.T) {
	s := newRetagTestState(t)

	pak, err := s.CreatePreAuthKey(
		nil,
		false, /*single-use*/
		false,
		nil,
		[]string{"tag:tag1"},
	)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "restart-node"},
	}

	first, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.Equal(t, []string{"tag:tag1"}, first.Tags().AsSlice())

	// Container restart: same key, same node key, same machine. The single-use
	// key is already consumed, so re-validation would reject it.
	second, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(
		t,
		err,
		"same-key restart of a tagged node must skip validation, not reject a spent single-use key",
	)
	require.Equal(
		t,
		first.ID(),
		second.ID(),
		"must update in place",
	)
	require.Equal(
		t,
		[]string{"tag:tag1"},
		second.Tags().AsSlice(),
		"same-key restart must preserve tags (no spurious retag)",
	)
	require.Equal(
		t,
		1,
		s.ListNodes().Len(),
		"no duplicate node",
	)
}

// TestTaggedPAKReauthUserScopedKeyRetags: a user-scoped tagged key
// (User != nil, the shape 0.29's preauthkeys create made from a user and tags)
// exercises the pak.User != nil branch of findExistingNodeForPAK, a different
// lookup path from tags-only keys. It must still retag.
func TestTaggedPAKReauthUserScopedKeyRetags(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("owner")
	uid := user.TypedID()
	_, second := retagReauthCase(
		t,
		s,
		[]string{"tag:tag1"},
		[]string{"tag:tag2"},
		uid,
		uid,
		false,
		true,
	)
	require.Equal(t, []string{"tag:tag2"}, second.Tags().AsSlice())
	require.True(t, second.IsTagged())
}

// TestTaggedPAKReauthReplacesNotMerges pins the Tailscale KB 1068 rule that
// re-keying *replaces* the tag set (it does not union). Re-keying a
// {tag1,tag2} node with a {tag1} key must drop tag2.
func TestTaggedPAKReauthReplacesNotMerges(t *testing.T) {
	s := newRetagTestState(t)
	_, second := retagReauthCase(
		t,
		s,
		[]string{"tag:tag1", "tag:tag2"},
		[]string{"tag:tag1"},
		nil,
		nil,
		false,
		true,
	)
	require.Equal(
		t,
		[]string{"tag:tag1"},
		second.Tags().AsSlice(),
		"re-keying replaces the tag set; tag:tag2 must be removed, not merged",
	)
}

// TestExpiredTaggedNodeReauthRetags: a tagged node that looks expired (a stale
// logout stamp — see #3371) re-authenticating with a fresh differently-tagged
// key must still retag. Combines the isExpired validation path with the retag.
func TestExpiredTaggedNodeReauthRetags(t *testing.T) {
	s := newRetagTestState(t)

	key1, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:tag1"})
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: key1.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "retag-node"},
	}
	first, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)

	// Force a stale past expiry onto the tagged node.
	past := time.Now().Add(-1 * time.Hour)
	_, ok := s.nodeStore.UpdateNode(first.ID(), func(n *types.Node) {
		n.Expiry = &past
		n.KeyExpiryDisabled = false
	})
	require.True(t, ok)

	key2, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:tag2"})
	require.NoError(t, err)

	reReg := regReq
	reReg.Auth = &tailcfg.RegisterResponseAuth{AuthKey: key2.Key}
	reReg.NodeKey = key.NewNode().Public()

	second, _, err := s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, err)
	require.Equal(
		t,
		[]string{"tag:tag2"},
		second.Tags().AsSlice(),
		"an expired (stale logout stamp) tagged node must retag on fresh-key re-auth",
	)
	require.True(
		t,
		second.KeyExpiryDisabled(),
		"a tagged key turns key expiry off, as on Tailscale SaaS",
	)
	require.False(t, second.IsExpired(), "a retagged node must not remain expired")
}

// TestTaggedPAKReauthRetagPreservesFutureAdminExpiry pins the composition
// decision between #3370 (retag) and #3371 (never wrongly expire a tagged
// node): a deliberate FUTURE expiry set by an admin via `headscale nodes expire`
// is a node property, not tied to the auth key, so re-keying an already-tagged
// node with a different key must retag it WITHOUT wiping that future expiry.
// Only a stale PAST expiry is cleared (see TestExpiredTaggedNodeReauthRetags).
// Symmetric with the same-key relogin path. The login with a tagged key turns
// key expiry off, as on Tailscale SaaS, so the kept time no longer counts
// until an admin turns it on again.
func TestTaggedPAKReauthRetagPreservesFutureAdminExpiry(t *testing.T) {
	s := newRetagTestState(t)

	key1, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:tag1"})
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: key1.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "retag-node"},
	}
	first, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)

	// Admin sets a deliberate future expiry on the tagged node
	// (`headscale nodes expire`), which turns key expiry on.
	future := time.Now().Add(30 * 24 * time.Hour)
	expiring, _, err := s.ExpireNodeAt(first.ID(), future)
	require.NoError(t, err)
	require.True(
		t,
		expiring.IsExpiredAt(future.Add(time.Hour)),
		"the admin expiry counts before the relogin",
	)

	// Re-key with a different tagged key.
	key2, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:tag2"})
	require.NoError(t, err)

	reReg := regReq
	reReg.Auth = &tailcfg.RegisterResponseAuth{AuthKey: key2.Key}
	reReg.NodeKey = key.NewNode().Public()

	second, _, err := s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, err)
	require.Equal(t, []string{"tag:tag2"}, second.Tags().AsSlice(), "node retags")
	require.NotNil(
		t,
		second.AsStruct().Expiry,
		"a deliberate future admin expiry must survive a different-key retag",
	)
	require.Equal(
		t,
		future.Unix(),
		second.AsStruct().Expiry.Unix(),
		"the admin expiry value must be unchanged",
	)
	require.True(
		t,
		second.KeyExpiryDisabled(),
		"a login with a tagged key turns key expiry off",
	)
	require.False(
		t,
		second.IsExpiredAt(future.Add(time.Hour)),
		"the kept expiry does not count while key expiry is off",
	)
}

// newRetagTestState builds a State with an empty policy (tagged-PAK tags need
// no tagOwners entry).
func newRetagTestState(t *testing.T) *State {
	t.Helper()

	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	return s
}

// TestPreAuthKeyReauthPersistsAuthKeyID pins a bug found while working on #3370:
// on re-registration with a *different* key, HandleNodeFromPreAuthKey updates
// node.AuthKeyID in the NodeStore (state.go, in the in-place closure) but
// AuthKeyID is excluded from nodeUpdateColumns (added for #2862 to avoid
// persisting a *deleted* key's stale reference on MapRequest). The exclusion is
// correct for MapRequest, but on the re-registration path the presented key is
// freshly loaded and valid, so the new auth_key_id must be persisted. Otherwise
// a control-plane restart reloads the OLD key. The ephemeral flag is the node's
// own and stays as the node was created, before and after the restart.
//
// Drives the real handler twice, then reopens the DB to prove the association
// survives the reload.
func TestPreAuthKeyReauthPersistsAuthKeyID(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)

	user := s.CreateUserForTest("rekey-user")

	// KEY A: ephemeral, single-use.
	keyA, err := s.CreatePreAuthKey(user.TypedID(), false, true /*ephemeral*/, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: keyA.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "rekey-node"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}

	first, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)

	nodeID := first.ID()
	require.True(t, first.IsEphemeral(), "precondition: registered with an ephemeral key")

	// KEY B: non-ephemeral, single-use, same user. `--force-reauth` rotates the
	// node key so this is a genuine re-registration that consumes KEY B.
	keyB, err := s.CreatePreAuthKey(
		user.TypedID(),
		false,
		false, /*non-ephemeral*/
		nil,
		nil,
	)
	require.NoError(t, err)

	reReg := regReq
	reReg.Auth = &tailcfg.RegisterResponseAuth{AuthKey: keyB.Key}
	reReg.NodeKey = key.NewNode().Public()

	second, _, err := s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, err)
	require.Equal(t, nodeID, second.ID(), "must update in place")

	// In-memory, the node now tracks KEY B (non-ephemeral).
	require.NotNil(t, second.AuthKeyID().Get())
	require.Equal(
		t,
		keyB.ID,
		second.AuthKeyID().Get(),
		"NodeStore must reference the key just used to re-authenticate",
	)
	require.True(
		t,
		second.IsEphemeral(),
		"re-auth with another key keeps the ephemeral flag the node was created with",
	)

	// Restart the control plane: reload state from the database only.
	require.NoError(t, s.Close())

	s2, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s2.Close() })

	reloaded, ok := s2.GetNodeByID(nodeID)
	require.True(t, ok, "node must reload from DB after restart")

	require.NotNil(t, reloaded.AuthKeyID().Get())
	require.Equal(
		t,
		keyB.ID,
		reloaded.AuthKeyID().Get(),
		"auth_key_id must persist across restart, not revert to the old key",
	)
	require.True(
		t,
		reloaded.IsEphemeral(),
		"the ephemeral flag must survive a control-plane restart",
	)
}

// TestTaggedNodeCanHaveKeyExpiry matches Tailscale: a tagged node has key
// expiry disabled by default, but it can still be set explicitly (e.g. via
// `headscale nodes expire`).
func TestTaggedNodeCanHaveKeyExpiry(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	_, err = s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":["tagger@"]}}`))
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(nil, true, false, nil, []string{"tag:foo"})
	require.NoError(t, err)

	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "tagged-node"},
	}
	node, _, err := s.HandleNodeFromPreAuthKey(regReq, key.NewMachine().Public())
	require.NoError(t, err)
	require.True(t, node.IsTagged())
	require.Nil(
		t,
		node.AsStruct().Expiry,
		"key expiry is disabled by default for tagged nodes",
	)

	expiry := time.Now().Add(24 * time.Hour)
	after, _, err := s.SetNodeExpiry(node.ID(), &expiry)
	require.NoError(t, err)
	require.True(t, after.IsTagged(), "node stays tagged")
	require.NotNil(t, after.AsStruct().Expiry, "expiry can be set on a tagged node")
	require.Equal(t, expiry.Unix(), after.AsStruct().Expiry.Unix())
}

// TestTaggingPreservesNodeExpiry matches Tailscale: changing a node's tags does
// not alter its key expiry (expiry only changes on re-authentication).
func TestTaggingPreservesNodeExpiry(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("owner")

	_, err = s.SetPolicy(fmt.Appendf(nil, `{"tagOwners":{"tag:foo":["%s@"]}}`, user.Name))
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	expiry := time.Now().Add(24 * time.Hour)
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "owned-node"},
		Expiry:   expiry,
	}
	node, _, err := s.HandleNodeFromPreAuthKey(regReq, key.NewMachine().Public())
	require.NoError(t, err)
	require.NotNil(t, node.AsStruct().Expiry, "precondition: user node has an expiry")

	tagged, _, err := s.SetNodeTags(node.ID(), []string{"tag:foo"})
	require.NoError(t, err)
	require.True(t, tagged.IsTagged())
	require.NotNil(t, tagged.AsStruct().Expiry, "tag change must not clear expiry")
	require.Equal(t, expiry.Unix(), tagged.AsStruct().Expiry.Unix())
}

// TestPAKReregister pins the rule SaaS follows (servertest/testdata/steps/
// reauth-wake*.hujson): under its own, unexpired node key a node only wakes,
// whatever key it sends; only a new node key is judged.
func TestPAKReregister(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	zero := time.Time{}
	oneNanoAgo := now.Add(-time.Nanosecond)

	nodeKey := key.NewNode().Public()
	otherNodeKey := key.NewNode().Public()
	ownerID, otherUserID := uint(1), uint(2)

	userNode := func(expiry *time.Time) *types.Node {
		return &types.Node{
			ID:      1,
			NodeKey: nodeKey,
			UserID:  &ownerID,
			User:    &types.User{ID: ownerID},
			Expiry:  expiry,
		}
	}
	taggedNode := func(expiry *time.Time) *types.Node {
		return &types.Node{
			ID:      1,
			NodeKey: nodeKey,
			Tags:    []string{"tag:a"},
			Expiry:  expiry,
		}
	}

	ownKey := &types.PreAuthKey{ID: 10, User: &types.User{ID: ownerID}}
	otherUserKey := &types.PreAuthKey{ID: 11, User: &types.User{ID: otherUserID}}
	otherTagsKey := &types.PreAuthKey{ID: 12, Tags: []string{"tag:b"}}
	spent := &types.PreAuthKey{ID: 13, Tags: []string{"tag:a"}, Used: true}
	expired := &types.PreAuthKey{ID: 14, Tags: []string{"tag:a"}, Expiration: &past}
	revoked := &types.PreAuthKey{ID: 15, Tags: []string{"tag:a"}, Revoked: &past}

	tests := []struct {
		name       string
		node       *types.Node
		pak        *types.PreAuthKey
		nodeKey    key.NodePublic
		wantReauth bool
		wantErr    error
	}{
		{
			"wake, own key",
			userNode(&future),
			ownKey,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, spent key",
			taggedNode(nil),
			spent,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, expired key",
			taggedNode(nil),
			expired,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, revoked key",
			taggedNode(nil),
			revoked,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, other tags",
			taggedNode(nil),
			otherTagsKey,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, tagged key on user node",
			userNode(nil),
			otherTagsKey,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, other user's key",
			userNode(nil),
			otherUserKey,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, zero expiry",
			userNode(&zero),
			spent,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, future admin expiry",
			taggedNode(&future),
			spent,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, expiry equals now",
			userNode(&now),
			spent,
			nodeKey,
			false,
			nil,
		},
		{
			"expired node",
			userNode(&past),
			ownKey,
			nodeKey,
			false,
			ErrNodeKeyExpired,
		},
		{
			"expired one nanosecond before now",
			taggedNode(&oneNanoAgo),
			otherTagsKey,
			nodeKey,
			false,
			ErrNodeKeyExpired,
		},
		{
			"login, own key",
			userNode(&future),
			ownKey,
			otherNodeKey,
			true,
			nil,
		},
		{
			"login, other tags",
			taggedNode(nil),
			otherTagsKey,
			otherNodeKey,
			true,
			nil,
		},
		{
			"login on expired node",
			taggedNode(&past),
			otherTagsKey,
			otherNodeKey,
			true,
			nil,
		},
		{
			"login, spent key",
			taggedNode(nil),
			spent,
			otherNodeKey,
			false,
			types.PAKError("authkey already used"),
		},
		{
			"login, expired key",
			taggedNode(nil),
			expired,
			otherNodeKey,
			false,
			types.PAKError("authkey expired"),
		},
		{
			"login, revoked key",
			taggedNode(nil),
			revoked,
			otherNodeKey,
			false,
			types.PAKError("authkey revoked"),
		},
		{
			"login, other user's key",
			userNode(nil),
			otherUserKey,
			otherNodeKey,
			false,
			types.PAKError("authkey cannot re-authenticate this node"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reauth, err := pakReregister(tt.node.View(), tt.pak, tt.nodeKey, now)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantReauth, reauth)
		})
	}
}

// pakReregCase is a node registered with a pre-auth key as hostname "h0", and
// regReq, a re-registration of it with the same node key as hostname "h1".
type pakReregCase struct {
	s          *State
	machineKey key.MachinePublic
	node       types.NodeView
	regReq     tailcfg.RegisterRequest
}

func registerForPAKRereg(t *testing.T, s *State, k *types.PreAuthKeyNew) pakReregCase {
	t.Helper()

	machineKey := key.NewMachine().Public()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: k.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "h0"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}

	node, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey)
	require.NoError(t, err)

	regReq.Hostinfo = &tailcfg.Hostinfo{Hostname: "h1"}

	return pakReregCase{s: s, machineKey: machineKey, node: node, regReq: regReq}
}

// lookup runs the lookup half of a re-registration with keyStr, as
// HandleNodeFromPreAuthKey does, and requires that it only wakes the node.
// The returned view and key row go stale once the caller writes concurrently.
func (c pakReregCase) lookup(
	t *testing.T,
	keyStr string,
) (types.NodeView, *types.PreAuthKey) {
	t.Helper()

	pak, err := c.s.GetPreAuthKey(keyStr)
	require.NoError(t, err)

	view, ok, err := c.s.findExistingNodeForPAK(
		c.machineKey,
		pak,
		c.regReq.NodeKey,
		c.regReq.OldNodeKey,
	)
	require.NoError(t, err)
	require.True(t, ok)

	reauth, err := pakReregister(view, pak, c.regReq.NodeKey, time.Now())
	require.NoError(t, err)
	require.False(t, reauth, "precondition: the lookup wakes the node")

	return view, pak
}

// reregister runs the mutation half with the lookup's view and key row.
func (c pakReregCase) reregister(
	view types.NodeView,
	pak *types.PreAuthKey,
	regReq tailcfg.RegisterRequest,
) (types.NodeView, error) {
	hi := regReq.Hostinfo.Clone()
	node, _, err := c.s.reregisterNodeWithPAK(
		view,
		pak,
		nil,
		regReq,
		c.machineKey,
		hi.Hostname,
		hi,
	)

	return node, err
}

// pakNodeFields are the node fields a re-registration writes. Expiry is in
// Unix nanoseconds (0 for none) so NodeStore and database values compare.
type pakNodeFields struct {
	NodeKey   key.NodePublic
	Hostname  string
	AuthKeyID *uint64
	Expiry    int64
	Tags      []string
	UserID    *uint
}

func pakFieldsOf(n *types.Node) pakNodeFields {
	f := pakNodeFields{
		NodeKey:   n.NodeKey,
		Hostname:  n.Hostname,
		AuthKeyID: n.AuthKeyID,
		Tags:      n.Tags,
		UserID:    n.UserID,
	}
	if n.Expiry != nil {
		f.Expiry = n.Expiry.UnixNano()
	}

	return f
}

// fields returns the node's fields in the NodeStore and in the database.
func (c pakReregCase) fields(t *testing.T) (pakNodeFields, pakNodeFields) {
	t.Helper()

	ns, ok := c.s.GetNodeByID(c.node.ID())
	require.True(t, ok)

	dbNode, err := c.s.db.GetNodeByID(c.node.ID())
	require.NoError(t, err)

	return pakFieldsOf(ns.AsStruct()), pakFieldsOf(dbNode)
}

// waitParkedOnWriteQueue waits until a goroutine running fn is blocked handing
// a write to the NodeStore writer, which proves that everything fn does before
// that write has already run.
func waitParkedOnWriteQueue(t *testing.T, fn string) {
	t.Helper()

	buf := make([]byte, 1<<22)

	require.Eventually(t, func() bool {
		stacks := string(buf[:runtime.Stack(buf, true)])
		for g := range strings.SplitSeq(stacks, "\n\n") {
			if strings.Contains(g, "[select") &&
				(strings.Contains(g, "(*NodeStore).updateNodes(") ||
					strings.Contains(g, "(*NodeStore).writeIf(")) &&
				strings.Contains(g, "."+fn+"(") {
				return true
			}
		}

		return false
	}, 5*time.Second, time.Millisecond)
}

// waitParked waits until a goroutine running fn is blocked in state, as the
// stack dump names it.
func waitParked(t *testing.T, state, fn string) {
	t.Helper()

	buf := make([]byte, 1<<22)

	require.Eventually(t, func() bool {
		stacks := string(buf[:runtime.Stack(buf, true)])
		for g := range strings.SplitSeq(stacks, "\n\n") {
			if strings.Contains(g, state) && strings.Contains(g, "."+fn+"(") {
				return true
			}
		}

		return false
	}, 5*time.Second, time.Millisecond)
}

// TestPAKReregisterRevalidatesAtMutation: a re-registration whose lookup
// skipped key validation must decide again on the node the NodeStore writer
// holds, because a concurrent write can land between lookup and mutation.
func TestPAKReregisterRevalidatesAtMutation(t *testing.T) {
	t.Run("admin_expire_spent_key", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		k, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k)
		view, pak := c.lookup(t, k.Key)
		require.True(t, pak.Used, "precondition: the single-use key is spent")

		tA := time.Now()
		_, _, err = s.SetNodeExpiry(c.node.ID(), &tA)
		require.NoError(t, err)

		nsBefore, dbBefore := c.fields(t)

		_, err = c.reregister(view, pak, c.regReq)
		require.ErrorIs(t, err, ErrNodeKeyExpired)

		nsAfter, dbAfter := c.fields(t)
		require.Equal(t, nsBefore, nsAfter, "NodeStore node must be untouched")
		require.Equal(t, dbBefore, dbAfter, "database node must be untouched")
		require.Equal(t, tA.UnixNano(), nsAfter.Expiry)
		require.Equal(t, tA.UnixNano(), dbAfter.Expiry)
		require.Equal(t, "h0", nsAfter.Hostname)

		stored, err := s.GetPreAuthKey(k.Key)
		require.NoError(t, err)
		require.True(t, stored.Used, "the key is not consumed again")
	})

	t.Run("admin_expire_reusable_key", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		k, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k)
		view, pak := c.lookup(t, k.Key)

		tA := time.Now()
		_, _, err = s.SetNodeExpiry(c.node.ID(), &tA)
		require.NoError(t, err)

		nsBefore, dbBefore := c.fields(t)

		_, err = c.reregister(view, pak, c.regReq)
		require.ErrorIs(
			t,
			err,
			ErrNodeKeyExpired,
			"even a valid key needs a new node key",
		)

		nsAfter, dbAfter := c.fields(t)
		require.Equal(t, nsBefore, nsAfter)
		require.Equal(t, dbBefore, dbAfter)
	})

	t.Run("nodekey_changed_spent_key", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		k, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k)
		view, pak := c.lookup(t, k.Key)

		// A MapRequest reconcile moves the node to a new node key.
		reconciled := key.NewNode().Public()
		_, ok := s.nodeStore.UpdateNode(c.node.ID(), func(n *types.Node) {
			n.NodeKey = reconciled
		})
		require.True(t, ok)

		nsBefore, dbBefore := c.fields(t)

		_, err = c.reregister(view, pak, c.regReq)
		require.ErrorIs(t, err, types.PAKError("authkey already used"))

		nsAfter, dbAfter := c.fields(t)
		require.Equal(t, nsBefore, nsAfter, "NodeStore node must be untouched")
		require.Equal(t, dbBefore, dbAfter, "database node must be untouched")
		require.Equal(t, reconciled, nsAfter.NodeKey)
	})

	t.Run("retag_same_tagged_key", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		_, err := s.SetPolicy(fmt.Appendf(
			nil,
			`{"tagOwners":{"tag:a":["%s@"],"tag:b":["%s@"]}}`,
			user.Name,
			user.Name,
		))
		require.NoError(t, err)

		k, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:a"})
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k)
		view, pak := c.lookup(t, k.Key)

		_, _, err = s.SetNodeTags(c.node.ID(), []string{"tag:b"})
		require.NoError(t, err)

		_, err = c.reregister(view, pak, c.regReq)
		require.NoError(t, err)

		ns, dbNode := c.fields(t)
		require.Equal(t, []string{"tag:b"}, ns.Tags, "the admin's tags are kept")
		require.Equal(t, []string{"tag:b"}, dbNode.Tags)
	})

	t.Run("owner_to_tagged_user_key", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		_, err := s.SetPolicy(
			fmt.Appendf(nil, `{"tagOwners":{"tag:a":["%s@"]}}`, user.Name),
		)
		require.NoError(t, err)

		k, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k)
		view, pak := c.lookup(t, k.Key)
		require.False(
			t,
			view.IsTagged(),
			"precondition: the lookup saw a user-owned node",
		)

		_, _, err = s.SetNodeTags(c.node.ID(), []string{"tag:a"})
		require.NoError(t, err)

		got, err := c.reregister(view, pak, c.regReq)
		require.NoError(t, err, "a user key on a tagged node skips validation")
		require.True(t, got.IsTagged())

		ns, dbNode := c.fields(t)
		require.Nil(t, ns.UserID)
		require.Nil(t, dbNode.UserID)
		require.Equal(t, []string{"tag:a"}, dbNode.Tags)
	})

	t.Run("deleted", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		k, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k)
		view, pak := c.lookup(t, k.Key)

		_, err = s.DeleteNode(view)
		require.NoError(t, err)

		_, err = c.reregister(view, pak, c.regReq)
		require.ErrorIs(t, err, ErrNodeNotInNodeStore)

		_, err = s.db.GetNodeByID(c.node.ID())
		require.ErrorIs(t, err, gorm.ErrRecordNotFound, "no database row may be written")
	})

	// A stopped NodeStore drops the write, so the writer never decides and
	// UpdateNode still reports the node from the last snapshot.
	t.Run("store_stopped", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		k0, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k0)

		k, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		regReq := c.regReq
		regReq.Auth = &tailcfg.RegisterResponseAuth{AuthKey: k.Key}

		view, pak := c.lookup(t, k.Key)
		require.False(t, pak.Used, "precondition: the lookup read a fresh single-use key")

		_, dbBefore := c.fields(t)

		s.nodeStore.Stop()

		_, err = c.reregister(view, pak, regReq)
		require.ErrorIs(t, err, ErrNodeNotInNodeStore)

		_, dbAfter := c.fields(t)
		require.Equal(t, dbBefore, dbAfter, "database node must be untouched")

		stored, err := s.GetPreAuthKey(k.Key)
		require.NoError(t, err)
		require.False(t, stored.Used, "the key must not be consumed")
	})

	// The node is expired after the lookup, then the key expires, then the
	// write runs a login under a new node key. The decision must be taken at
	// the write's own clock: any validity or clock read taken before it
	// lets the expired key revive the node.
	t.Run("admin_expire_then_key_expires", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		k0, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k0)

		// Wide enough that setup on a slow disk still stalls the writer
		// well before the key expires.
		expiration := time.Now().Add(2 * time.Second)
		k, err := s.CreatePreAuthKey(user.TypedID(), true, false, &expiration, nil)
		require.NoError(t, err)

		regReq := c.regReq
		regReq.Auth = &tailcfg.RegisterResponseAuth{AuthKey: k.Key}
		regReq.NodeKey = key.NewNode().Public()

		view, pak := c.lookup(t, k.Key)
		require.NoError(t, pak.ValidAt(time.Now()))

		tA := time.Now()
		_, _, err = s.SetNodeExpiry(c.node.ID(), &tA)
		require.NoError(t, err)

		// Stall the write so the re-registration decides later.
		s.persistMu.Lock()

		releaseOnce := sync.OnceFunc(s.persistMu.Unlock)
		defer releaseOnce()

		require.Greater(
			t,
			time.Until(expiration),
			time.Second,
			"setup must stall the write well before the key expires",
		)

		type result struct {
			node types.NodeView
			err  error
		}

		done := make(chan result, 1)

		go func() {
			n, err := c.reregister(view, pak, regReq)
			done <- result{n, err}
		}()

		waitParked(t, "[sync.Mutex.Lock", "persistThenPublish")
		require.True(
			t,
			time.Now().Before(expiration),
			"the re-registration must reach its write before the key expires",
		)

		// Only now let the key expire, then let the write run.
		require.Eventually(t, func() bool {
			return pak.ValidAt(time.Now()) != nil
		}, time.Until(expiration)+time.Second, time.Millisecond)
		releaseOnce()

		res := <-done
		require.ErrorIs(t, res.err, types.PAKError("authkey expired"))

		ns, dbNode := c.fields(t)
		for _, f := range []pakNodeFields{ns, dbNode} {
			require.Equal(t, tA.UnixNano(), f.Expiry)
			require.Equal(t, c.regReq.NodeKey, f.NodeKey)
			require.Equal(t, &k0.ID, f.AuthKeyID)
			require.Equal(t, "h0", f.Hostname)
		}
	})
}

// TestPAKReregisterRollbackKeepsPriorWrite: when the database rejects a
// re-registration, the node stays as the NodeStore holds it, not as the
// lookup's older view, so an admin expiry landed in between survives.
func TestPAKReregisterRollbackKeepsPriorWrite(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("pakuser")

	k0, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, k0)

	k, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	regReq := c.regReq
	regReq.Auth = &tailcfg.RegisterResponseAuth{AuthKey: k.Key}
	regReq.NodeKey = key.NewNode().Public()

	view, pak := c.lookup(t, k.Key)
	require.False(t, pak.Used, "precondition: the lookup read a fresh single-use key")

	tA := time.Now().Add(time.Hour)
	_, _, err = s.SetNodeExpiry(c.node.ID(), &tA)
	require.NoError(t, err)

	// Another registration consumes the key after the lookup read its row, so
	// the transaction's compare-and-set fails.
	err = s.db.Write(func(tx *gorm.DB) error {
		return db.UsePreAuthKey(tx, &types.PreAuthKey{ID: pak.ID})
	})
	require.NoError(t, err)

	_, err = c.reregister(view, pak, regReq)
	require.ErrorIs(t, err, types.PAKError("authkey already used"))

	ns, _ := c.fields(t)
	require.Equal(t, tA.UnixNano(), ns.Expiry, "rollback must keep the admin expiry")
	require.Equal(t, &k0.ID, ns.AuthKeyID)
	require.Equal(t, "h0", ns.Hostname)
	require.Equal(t, c.regReq.NodeKey, ns.NodeKey)
}

// TestPAKClaimOfTaggedNodeClearsEphemeral: a user's key taking an
// admin-tagged node back makes it a permanent device, as an untagging login
// does. A claim the database rejects leaves the flag as it was.
func TestPAKClaimOfTaggedNodeClearsEphemeral(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("claim-user")

	k0, err := s.CreatePreAuthKey(user.TypedID(), true, true, nil, nil)
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, k0)
	_, err = s.SetPolicy([]byte(`{"tagOwners":{"tag:prod":["claim-user@"]}}`))
	require.NoError(t, err)
	_, _, err = s.SetNodeTags(c.node.ID(), []string{"tag:prod"})
	require.NoError(t, err)

	k, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	regReq := c.regReq
	regReq.Auth = &tailcfg.RegisterResponseAuth{AuthKey: k.Key}
	regReq.NodeKey = key.NewNode().Public()

	view, pak := c.lookup(t, k.Key)

	// Another registration consumes the key after the lookup read its row, so
	// the transaction's compare-and-set fails.
	err = s.db.Write(func(tx *gorm.DB) error {
		return db.UsePreAuthKey(tx, &types.PreAuthKey{ID: pak.ID})
	})
	require.NoError(t, err)

	_, err = c.reregister(view, pak, regReq)
	require.ErrorIs(t, err, types.PAKError("authkey already used"))

	node, ok := s.GetNodeByID(c.node.ID())
	require.True(t, ok)
	require.True(t, node.IsTagged(), "rollback keeps the node tagged")
	require.True(t, node.IsEphemeral(), "rollback keeps the flag")

	k2, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	regReq.Auth = &tailcfg.RegisterResponseAuth{AuthKey: k2.Key}
	_, _, err = s.HandleNodeFromPreAuthKey(regReq, c.machineKey)
	require.NoError(t, err)

	node, ok = s.GetNodeByID(c.node.ID())
	require.True(t, ok)
	require.False(t, node.IsTagged())
	require.False(t, node.IsEphemeral())

	row, err := s.db.GetNodeByID(c.node.ID())
	require.NoError(t, err)
	require.False(t, row.Ephemeral)
}

// TestPAKReregisterConcurrentAdminExpire races a same-key restart with a spent
// key against an admin expiry. Either serial order leaves the node expired.
func TestPAKReregisterConcurrentAdminExpire(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("pakuser")

	k, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, k)
	future := time.Now().Add(time.Hour)

	for i := range 100 {
		_, _, err := s.SetNodeExpiry(c.node.ID(), &future)
		require.NoError(t, err)

		var (
			wg        sync.WaitGroup
			expireErr error
		)

		start := make(chan struct{})

		wg.Go(func() {
			<-start

			_, _, _ = s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
		})
		wg.Go(func() {
			<-start

			now := time.Now()
			_, _, expireErr = s.SetNodeExpiry(c.node.ID(), &now)
		})
		close(start)
		wg.Wait()

		require.NoError(t, expireErr)

		n, ok := s.GetNodeByID(c.node.ID())
		require.True(
			t,
			ok,
		)
		require.True(
			t,
			n.IsExpired(),
			"iteration %d: the spent key revived an expired node",
			i,
		)

		stored, err := s.db.GetNodeByID(c.node.ID())
		require.NoError(t, err)
		require.True(
			t,
			stored.IsExpired(),
			"iteration %d: the row lost the admin expiry",
			i,
		)
		require.True(
			t,
			n.Expiry().Get().Equal(*stored.Expiry),
		)
	}
}

func TestPreAuthKeyRegistrationOwnsHostinfo(t *testing.T) {
	for _, name := range []string{"new", "reregister", "preserve NetInfo"} {
		t.Run(name, func(t *testing.T) {
			s := newRetagTestState(t)
			user := s.CreateUserForTest("hostinfo-user")
			pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			machineKey := key.NewMachine().Public()

			regReq := tailcfg.RegisterRequest{
				Auth:    &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey: key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{
					Hostname: "original",
					Services: []tailcfg.Service{{Proto: "tcp", Port: 80}},
					NetInfo:  &tailcfg.NetInfo{PreferredDERP: 1},
				},
			}
			if name != "new" {
				_, _, err = s.HandleNodeFromPreAuthKey(regReq, machineKey)
				require.NoError(t, err)
			}

			if name == "preserve NetInfo" {
				regReq.Hostinfo.NetInfo = nil
			}

			original := regReq.Hostinfo.Clone()
			node, _, err := s.HandleNodeFromPreAuthKey(regReq, machineKey)
			require.NoError(t, err)
			require.Equal(
				t,
				original,
				regReq.Hostinfo,
				"registration must not modify its request",
			)

			regReq.Hostinfo.Hostname = "changed"

			regReq.Hostinfo.Services[0].Port = 443
			if regReq.Hostinfo.NetInfo != nil {
				regReq.Hostinfo.NetInfo.PreferredDERP = 2
			}

			stored, ok := s.GetNodeByID(node.ID())
			require.True(t, ok)
			require.Equal(
				t,
				"original",
				stored.Hostinfo().Hostname(),
			)
			require.Equal(
				t,
				uint16(80),
				stored.Hostinfo().Services().At(0).Port,
			)
			require.Equal(
				t,
				tailcfg.DERPRegionID(1),
				stored.Hostinfo().NetInfo().PreferredDERP(),
			)
		})
	}
}

// beforeNodeTransaction runs once before opening the database transaction so
// another writer can publish its NodeStore update without sharing a SQL lock.
type beforeNodeTransaction struct {
	gorm.ConnPool

	fired  atomic.Bool
	before func()
}

func (p *beforeNodeTransaction) BeginTx(
	ctx context.Context,
	opts *sql.TxOptions,
) (gorm.ConnPool, error) {
	if p.fired.CompareAndSwap(false, true) {
		p.before()
	}

	beginner, ok := p.ConnPool.(gorm.TxBeginner)
	if !ok {
		return nil, gorm.ErrInvalidTransaction
	}

	return beginner.BeginTx(ctx, opts)
}

// inCommitLogin runs before once, at the first transaction a login's
// commitLogin begins: after the login read the node, before its row commits.
type inCommitLogin struct {
	gorm.ConnPool

	fired  atomic.Bool
	before func()
}

func (p *inCommitLogin) BeginTx(
	ctx context.Context,
	opts *sql.TxOptions,
) (gorm.ConnPool, error) {
	buf := make([]byte, 1<<16)
	if strings.Contains(string(buf[:runtime.Stack(buf, false)]), ".commitLogin(") &&
		p.fired.CompareAndSwap(false, true) {
		p.before()
	}

	beginner, ok := p.ConnPool.(gorm.TxBeginner)
	if !ok {
		return nil, gorm.ErrInvalidTransaction
	}

	return beginner.BeginTx(ctx, opts)
}

func TestReauthPersistenceKeepsConcurrentExpiry(t *testing.T) {
	for _, interactive := range []bool{false, true} {
		t.Run(fmt.Sprintf("interactive=%t", interactive), func(t *testing.T) {
			dbPath, s, _ := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			user := s.CreateUserForTest("reauth-persist-user")
			k, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
			require.NoError(t, err)
			c := registerForPAKRereg(t, s, k)
			expiry := time.Now().Add(-time.Minute)
			expireDone := make(chan struct{})

			var expireErr error

			pool := s.db.DB.ConnPool
			barrier := &beforeNodeTransaction{ConnPool: pool, before: func() {
				go func() {
					defer close(expireDone)

					_, _, expireErr = s.SetNodeExpiry(c.node.ID(), &expiry)
				}()
				// Expiry either finishes, or waits for the registration's persist lock.
				// In both cases its NodeStore update must precede the registration's SQL.
				buf := make([]byte, 1<<20)

				require.Eventually(t, func() bool {
					select {
					case <-expireDone:
						return true
					default:
					}

					stacks := string(buf[:runtime.Stack(buf, true)])
					for g := range strings.SplitSeq(stacks, "\n\n") {
						if strings.Contains(g, ".SetNodeExpiry(") &&
							strings.Contains(g, ".persistNodeWith(") {
							return true
						}
					}

					return false
				}, 5*time.Second, time.Millisecond)
			}}
			s.db.DB.ConnPool = barrier
			s.db.DB.Statement.ConnPool = barrier

			restore := func() {
				s.db.DB.ConnPool = pool
				s.db.DB.Statement.ConnPool = pool
			}
			defer restore()

			if interactive {
				authID := types.MustAuthID()
				require.NoError(t, s.SetAuthCacheEntry(
					authID,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: c.machineKey,
						NodeKey:    c.regReq.NodeKey,
						Hostname:   "h1",
						Hostinfo:   c.regReq.Hostinfo,
						Expiry:     &c.regReq.Expiry,
					}),
				))
				_, _, err = s.HandleNodeFromAuthPath(
					authID,
					types.UserID(user.ID),
					nil,
					util.RegisterMethodOIDC,
				)
			} else {
				_, _, err = s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
			}

			require.NoError(t, err)
			<-expireDone
			require.NoError(t, expireErr)
			restore()

			ns, row := c.fields(t)
			require.Equal(t, expiry.UnixNano(), ns.Expiry)
			assert.Equal(
				t,
				ns.Expiry,
				row.Expiry,
				"the row must retain the concurrent admin expiry",
			)
			require.NoError(t, s.Close())
			reopened := persistTestReopen(t, dbPath)
			reloaded, ok := reopened.GetNodeByID(c.node.ID())
			require.True(t, ok)
			assert.True(t, reloaded.IsExpired(), "a restart must keep the node expired")
		})
	}
}

func TestPersistNodeIncludesCurrentExpiry(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	stale, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	expiry := time.Now().Add(-time.Minute)
	_, ok = s.nodeStore.UpdateNode(nodeID, func(n *types.Node) { n.Expiry = &expiry })
	require.True(t, ok)

	_, err := s.persistNode(stale)
	require.NoError(t, err)
	stored, err := s.db.GetNodeByID(nodeID)
	require.NoError(t, err)
	require.NotNil(t, stored.Expiry)
	require.True(t, expiry.Equal(*stored.Expiry))
}

// TestPAKReregisterRollbackKeepsConcurrentWrites: writes that land while a
// login's claim runs survive its refusal, and nothing of the login is seen.
func TestPAKReregisterRollbackKeepsConcurrentWrites(t *testing.T) {
	for _, update := range []string{"none", "admin", "map"} {
		t.Run(update, func(t *testing.T) {
			dbPath, s, _ := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			user := s.CreateUserForTest("rollback-user")
			_, err := s.SetPolicy([]byte(`{"tagOwners":{
    "tag:prod":["rollback-user@"],"tag:quarantine":["rollback-user@"]}}`))
			require.NoError(t, err)
			originalKey, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
			require.NoError(t, err)
			a := registerForPAKRereg(t, s, originalKey)
			b := registerForPAKRereg(t, s, originalKey)
			sharedKey, err := s.CreatePreAuthKey(
				nil,
				false,
				false,
				nil,
				[]string{"tag:prod"},
			)
			require.NoError(t, err)
			pakA, err := s.GetPreAuthKeyByID(sharedKey.ID)
			require.NoError(t, err)
			pakB, err := s.GetPreAuthKeyByID(sharedKey.ID)
			require.NoError(t, err)
			require.False(t, pakA.Used)
			require.False(t, pakB.Used)

			// A login: only a new node key spends a key.
			reqA := a.regReq
			reqA.Auth = &tailcfg.RegisterResponseAuth{AuthKey: sharedKey.Key}
			reqA.NodeKey = key.NewNode().Public()
			_, err = a.reregister(a.node, pakA, reqA)
			require.NoError(t, err)

			reqB := b.regReq
			reqB.Auth = &tailcfg.RegisterResponseAuth{AuthKey: sharedKey.Key}
			reqB.NodeKey = key.NewNode().Public()
			want := pakFieldsOf(b.node.AsStruct())
			expiry := time.Now().Add(-time.Minute)
			endpoint := netip.MustParseAddrPort("192.0.2.1:1234")

			var pending []<-chan error

			pool := s.db.DB.ConnPool
			barrier := &beforeNodeTransaction{ConnPool: pool, before: func() {
				current, ok := s.GetNodeByID(b.node.ID())
				require.True(t, ok)
				require.Equal(
					t,
					want,
					pakFieldsOf(current.AsStruct()),
					"the login is not published before its claim",
				)

				switch update {
				case "admin":
					tagsDone := make(chan error, 1)
					pending = append(pending, tagsDone)

					go func() {
						_, _, err := s.SetNodeTags(
							b.node.ID(),
							[]string{"tag:quarantine"},
						)
						tagsDone <- err
					}()

					require.Eventually(t, func() bool {
						n, ok := s.GetNodeByID(b.node.ID())

						return ok &&
							slices.Equal(n.Tags().AsSlice(), []string{"tag:quarantine"})
					}, 5*time.Second, time.Millisecond)

					expiryDone := make(chan error, 1)
					pending = append(pending, expiryDone)

					go func() {
						_, _, err := s.ExpireNodeAt(b.node.ID(), expiry)
						expiryDone <- err
					}()

					require.Eventually(t, func() bool {
						n, ok := s.GetNodeByID(b.node.ID())
						return ok && n.IsExpired()
					}, 5*time.Second, time.Millisecond)

					want.Tags = []string{"tag:quarantine"}
					want.UserID = nil
					want.Expiry = expiry.UnixNano()
				case "map":
					mapDone := make(chan error, 1)
					pending = append(pending, mapDone)

					go func() {
						_, err := s.UpdateNodeFromMapRequest(
							b.node.ID(),
							tailcfg.MapRequest{
								NodeKey:   b.regReq.NodeKey,
								Endpoints: []netip.AddrPort{endpoint},
								Hostinfo: &tailcfg.Hostinfo{
									Hostname: "current-host",
									NetInfo:  &tailcfg.NetInfo{PreferredDERP: 7},
								},
							},
						)
						mapDone <- err
					}()

					require.Eventually(t, func() bool {
						n, ok := s.GetNodeByID(b.node.ID())
						return ok && n.Hostname() == "current-host"
					}, 5*time.Second, time.Millisecond)

					want.Hostname = "current-host"
				}
			}}
			s.db.DB.ConnPool = barrier
			s.db.DB.Statement.ConnPool = barrier

			restore := func() {
				s.db.DB.ConnPool = pool
				s.db.DB.Statement.ConnPool = pool
			}
			defer restore()

			_, err = b.reregister(b.node, pakB, reqB)
			require.ErrorIs(t, err, types.PAKError("authkey already used"))

			for _, done := range pending {
				require.NoError(t, <-done)
			}

			restore()

			ns, row := b.fields(t)
			assert.Equal(t, want, ns, "newer writes survive")
			assert.Equal(t, want, row, "the row holds them")

			if update == "map" {
				current, ok := s.GetNodeByID(b.node.ID())
				require.True(t, ok)
				require.True(t, current.Hostinfo().NetInfo().Valid())
				assert.Equal(
					t,
					tailcfg.DERPRegionID(7),
					current.Hostinfo().NetInfo().PreferredDERP(),
				)
				assert.Equal(
					t,
					[]netip.AddrPort{endpoint},
					current.Endpoints().AsSlice(),
				)

				stored, err := s.db.GetNodeByID(b.node.ID())
				require.NoError(t, err)
				assert.Equal(
					t,
					"current-host",
					stored.Hostinfo.Hostname,
				)
				assert.Equal(
					t,
					tailcfg.DERPRegionID(7),
					stored.Hostinfo.NetInfo.PreferredDERP,
				)
				assert.Equal(
					t,
					[]netip.AddrPort{endpoint},
					stored.Endpoints.List(),
				)
			}

			require.NoError(t, s.Close())
			reopened := persistTestReopen(t, dbPath)
			reloaded, ok := reopened.GetNodeByID(b.node.ID())
			require.True(t, ok)
			assert.Equal(
				t,
				want,
				pakFieldsOf(reloaded.AsStruct()),
				"a restart loads them",
			)
		})
	}
}

func TestSingleUseKeyPublishesOnlyOneRegistration(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("single-use-user")
	original, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	const contenders = 4

	nodes := make([]pakReregCase, 0, contenders)
	for range contenders {
		nodes = append(nodes, registerForPAKRereg(t, s, original))
	}

	shared, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:prod"})
	require.NoError(t, err)

	s.persistMu.Lock()
	unblock := sync.OnceFunc(s.persistMu.Unlock)

	var wg sync.WaitGroup

	defer func() { unblock(); wg.Wait() }()

	results := make(chan error, contenders)
	start := make(chan struct{})

	for _, c := range nodes {
		// Logins: only a new node key spends the key.
		req := c.regReq
		req.Auth = &tailcfg.RegisterResponseAuth{AuthKey: shared.Key}
		req.NodeKey = key.NewNode().Public()

		wg.Go(func() {
			<-start

			_, _, err := s.HandleNodeFromPreAuthKey(req, c.machineKey)
			results <- err
		})
	}

	close(start)

	maxTagged := 0
	sample := func() {
		tagged := 0

		for _, n := range s.ListNodes().All() {
			if slices.Contains(n.Tags().AsSlice(), "tag:prod") {
				tagged++
			}
		}

		maxTagged = max(maxTagged, tagged)
	}
	// Hold persistence until every contender has either published its write
	// or queued behind the key's first use, making transient grants observable.
	buf := make([]byte, 1<<20)

	require.Eventually(t, func() bool {
		sample()

		waiting := 0

		stacks := string(buf[:runtime.Stack(buf, true)])
		for g := range strings.SplitSeq(stacks, "\n\n") {
			if strings.Contains(g, ".HandleNodeFromPreAuthKey(") &&
				strings.Contains(g, "sync.(*Mutex).Lock(") {
				waiting++
			}
		}

		return waiting == contenders
	}, 5*time.Second, time.Millisecond)
	sample()

	mapResults := make(chan error, contenders)
	endpoint := netip.MustParseAddrPort("192.0.2.1:1234")

	for _, c := range nodes {
		wg.Go(func() {
			// The winner polls under its new node key.
			cur, ok := s.GetNodeByID(c.node.ID())
			if !assert.True(t, ok, "node %d gone", c.node.ID()) {
				mapResults <- nil

				return
			}

			_, err := s.UpdateNodeFromMapRequest(c.node.ID(), tailcfg.MapRequest{
				NodeKey:   cur.NodeKey(),
				Endpoints: []netip.AddrPort{endpoint},
			})
			mapResults <- err
		})
	}

	require.Eventually(t, func() bool {
		sample()

		for _, c := range nodes {
			n, ok := s.GetNodeByID(c.node.ID())
			if !ok || n.Endpoints().Len() != 1 {
				return false
			}
		}

		return true
	}, 5*time.Second, time.Millisecond)
	unblock()

	done := make(chan struct{})

	go func() { wg.Wait(); close(done) }()

	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()

	for running := true; running; {
		select {
		case <-ticker.C:
			sample()
		case <-done:
			sample()

			running = false
		}
	}

	accepted := 0
	taggedRows := 0

	for _, c := range nodes {
		err := <-results
		if err == nil {
			accepted++
		} else {
			require.ErrorIs(t, err, types.PAKError("authkey already used"))
		}

		require.NoError(t, <-mapResults)

		stored, err := s.db.GetNodeByID(c.node.ID())
		require.NoError(t, err)

		if stored.IsTagged() {
			taggedRows++
		}
	}

	assert.Equal(t, 1, accepted)
	assert.LessOrEqual(t, maxTagged, 1, "only the accepted registration may publish tags")
	assert.Equal(t, 1, taggedRows)
	assert.Equal(t, contenders, s.ListNodes().Len())
	storedKey, err := s.GetPreAuthKeyByID(shared.ID)
	require.NoError(t, err)
	assert.True(t, storedKey.Used)
}

func TestPAKWakeupKeepsEphemeralKey(t *testing.T) {
	s := newRetagTestState(t)
	original, err := s.CreatePreAuthKey(nil, false, true, nil, []string{"tag:prod"})
	require.NoError(t, err)
	c := registerForPAKRereg(t, s, original)
	_, err = s.UpdateNodeFromMapRequest(c.node.ID(), tailcfg.MapRequest{
		NodeKey: c.regReq.NodeKey,
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "h0",
			NetInfo:  &tailcfg.NetInfo{PreferredDERP: 8},
		},
	})
	require.NoError(t, err)

	user := s.CreateUserForTest("wake-guest")
	spent, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)
	registerForPAKRereg(t, s, spent)
	before, ok := s.GetNodeByID(c.node.ID())
	require.True(t, ok)

	req := c.regReq
	req.Auth = &tailcfg.RegisterResponseAuth{AuthKey: spent.Key}
	req.Hostinfo = &tailcfg.Hostinfo{Hostname: "h1", OS: "linux"}
	_, _, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.NoError(t, err)

	current, ok := s.GetNodeByID(c.node.ID())
	require.True(t, ok)
	assert.Equal(t, original.ID, current.AuthKeyID().Get())
	assert.True(t, current.IsEphemeral())
	assert.Equal(t, before.Tags().AsSlice(), current.Tags().AsSlice())
	assert.Equal(t, "h1", current.Hostname())
	assert.Equal(t, "linux", current.Hostinfo().OS())
	assert.Equal(t, tailcfg.DERPRegionID(8), current.Hostinfo().NetInfo().PreferredDERP())
	assert.True(t, current.LastSeen().Get().After(before.LastSeen().Get()))

	stored, err := s.db.GetNodeByID(c.node.ID())
	require.NoError(t, err)
	require.NotNil(t, stored.AuthKeyID)
	assert.Equal(t, original.ID, *stored.AuthKeyID)
	assert.True(t, stored.IsEphemeral())
	assert.Equal(t, "h1", stored.Hostname)
	assert.Equal(t, "linux", stored.Hostinfo.OS)
	assert.Equal(t, tailcfg.DERPRegionID(8), stored.Hostinfo.NetInfo.PreferredDERP)
}

func TestPAKWakeupKeepsScheduledExpiry(t *testing.T) {
	for _, defaultExpiry := range []time.Duration{0, 24 * time.Hour} {
		for _, requestExpiry := range []bool{false, true} {
			t.Run(
				fmt.Sprintf("default=%s/request=%t", defaultExpiry, requestExpiry),
				func(t *testing.T) {
					s := newRetagTestState(t)
					s.cfg.Node.Expiry = defaultExpiry
					user := s.CreateUserForTest("wake-user")
					pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
					require.NoError(t, err)
					c := registerForPAKRereg(t, s, pak)
					scheduled := time.Now().Add(2 * time.Hour)
					_, _, err = s.SetNodeExpiry(c.node.ID(), &scheduled)
					require.NoError(t, err)

					req := c.regReq

					req.Expiry = time.Time{}
					if requestExpiry {
						req.Expiry = time.Now().AddDate(100, 0, 0)
					}

					_, _, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
					require.NoError(t, err)
					ns, row := c.fields(t)
					assert.Equal(t, scheduled.UnixNano(), ns.Expiry)
					assert.Equal(t, scheduled.UnixNano(), row.Expiry)
				},
			)
		}
	}
}

func TestPAKWakeupKeepsOIDCRegistration(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("wake-oidc-user")
	pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)
	registerForPAKRereg(t, s, pak)

	machineKey := key.NewMachine().Public()
	nodeKey := key.NewNode().Public()
	authID := types.MustAuthID()
	require.NoError(
		t,
		s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: machineKey,
			NodeKey:    nodeKey,
			Hostname:   "oidc-node",
			Hostinfo:   &tailcfg.Hostinfo{Hostname: "oidc-node"},
		})),
	)
	node, _, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		nil,
		util.RegisterMethodOIDC,
	)
	require.NoError(t, err)
	require.Equal(t, util.RegisterMethodOIDC, node.RegisterMethod())
	require.False(t, node.AuthKeyID().Valid())

	_, _, err = s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  nodeKey,
			Hostinfo: &tailcfg.Hostinfo{Hostname: "oidc-node"},
		},
		machineKey,
	)
	require.NoError(t, err)

	current, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.Equal(t, util.RegisterMethodOIDC, current.RegisterMethod())
	assert.False(t, current.AuthKeyID().Valid())

	stored, err := s.db.GetNodeByID(node.ID())
	require.NoError(t, err)
	assert.Equal(t, util.RegisterMethodOIDC, stored.RegisterMethod)
	assert.Nil(t, stored.AuthKeyID)
}

// TestPAKSameNodeKeyLoginKeepsExpiry: a valid key renews a live node's expiry
// only with a new node key.
func TestPAKSameNodeKeyLoginKeepsExpiry(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("same-key-user")
	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, pak)
	scheduled := time.Now().Add(2 * time.Hour)
	_, _, err = s.SetNodeExpiry(c.node.ID(), &scheduled)
	require.NoError(t, err)

	req := c.regReq
	req.Expiry = time.Now().AddDate(1, 0, 0)

	_, _, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.NoError(t, err)

	ns, row := c.fields(t)
	assert.Equal(t, scheduled.UnixNano(), ns.Expiry, "same node key")
	assert.Equal(t, scheduled.UnixNano(), row.Expiry, "same node key")

	req.NodeKey = key.NewNode().Public()
	_, _, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.NoError(t, err)

	ns, row = c.fields(t)
	assert.Equal(t, req.Expiry.UnixNano(), ns.Expiry, "new node key")
	assert.Equal(t, req.Expiry.UnixNano(), row.Expiry, "new node key")
}

// TestPAKWakeAcceptsRequestedTags: a wake-up writes no tags, so tags it
// requests beyond the key's are not refused; a key that re-authenticates the
// node still is.
func TestPAKWakeAcceptsRequestedTags(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("wake-tags-user")
	spent, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	_, err = s.SetPolicy([]byte(`{"tagOwners": {"tag:prod": ["wake-tags-user@"]}}`))
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, spent)
	_, _, err = s.SetNodeTags(c.node.ID(), []string{"tag:prod"})
	require.NoError(t, err)

	req := c.regReq
	req.Hostinfo = &tailcfg.Hostinfo{Hostname: "h1", RequestTags: []string{"tag:prod"}}

	_, _, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.NoError(t, err)

	ns, row := c.fields(t)
	assert.Equal(t, []string{"tag:prod"}, ns.Tags)
	assert.Equal(t, []string{"tag:prod"}, row.Tags)
	assert.Equal(t, "h1", ns.Hostname)

	req.NodeKey = key.NewNode().Public()
	req.Hostinfo = &tailcfg.Hostinfo{Hostname: "h1", RequestTags: []string{"tag:other"}}
	_, _, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted)
}

// TestPAKLoginAppliesOwnedRequestTags: a key login gets the tags it requests
// when a user's key's user owns each directly, or a tagged key's tags own it
// one hop away; the requested tags replace the key's. Anything else is
// refused.
func TestPAKLoginAppliesOwnedRequestTags(t *testing.T) {
	s := newRetagTestState(t)
	user, _, err := s.CreateUser(types.User{Name: "tag-req-user"})
	require.NoError(t, err)

	_, err = s.SetPolicy([]byte(`{"tagOwners": {
		"tag:service": ["autogroup:member"],
		"tag:agent": ["autogroup:tagged"],
		"tag:base": ["tag-req-user@"],
		"tag:mid":  ["tag:base"],
		"tag:top":  ["tag:mid"]
	}}`))
	require.NoError(t, err)

	userKey, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)
	baseKey, err := s.CreatePreAuthKey(nil, true, false, nil, []string{"tag:base"})
	require.NoError(t, err)

	join := func(k *types.PreAuthKeyNew, tags ...string) (types.NodeView, error) {
		node, _, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: k.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "h", RequestTags: tags},
			},
			key.NewMachine().Public(),
		)

		return node, err
	}

	node, err := join(userKey, "tag:service")
	require.NoError(t, err)
	assert.Equal(t, []string{"tag:service"}, node.Tags().AsSlice())
	assert.False(t, node.UserID().Valid())

	_, err = join(baseKey, "tag:service")
	require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted)

	node, err = join(baseKey, "tag:agent")
	require.NoError(t, err)
	assert.Equal(t, []string{"tag:agent"}, node.Tags().AsSlice())

	_, err = join(userKey, "tag:service", "tag:agent")
	require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted)

	node, err = join(userKey, "tag:base")
	require.NoError(t, err)
	assert.Equal(t, []string{"tag:base"}, node.Tags().AsSlice())
	assert.False(t, node.UserID().Valid())
	assert.False(t, node.Expiry().Valid())

	node, err = join(baseKey, "tag:mid")
	require.NoError(t, err)
	assert.Equal(t, []string{"tag:mid"}, node.Tags().AsSlice())

	_, err = join(userKey, "tag:mid")
	require.ErrorIs(
		t,
		err,
		ErrRequestedTagsInvalidOrNotPermitted,
		"a user owns only its tags",
	)
	_, err = join(baseKey, "tag:top")
	require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted, "two hops")

	c := registerForPAKRereg(t, s, userKey)
	req := c.regReq
	req.NodeKey = key.NewNode().Public()
	req.Hostinfo = &tailcfg.Hostinfo{Hostname: "h1", RequestTags: []string{"tag:base"}}
	_, _, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.NoError(t, err)

	ns, row := c.fields(t)
	assert.Equal(t, []string{"tag:base"}, ns.Tags, "converted in place")
	assert.Equal(t, []string{"tag:base"}, row.Tags)
	assert.Nil(t, ns.UserID)
}

// TestUserKeyOnTaggedMachine: under its own node key a tagged node only wakes,
// whatever user key it sends. With a new node key, a key that speaks for it
// (the user an admin tagged it from) takes it back; another user's key gets a
// device of its own beside it. An expired node is asked for a new node key
// first.
func TestUserKeyOnTaggedMachine(t *testing.T) {
	for _, adminTagged := range []bool{false, true} {
		for _, mode := range []string{"expired", "rotated", "wake"} {
			t.Run(fmt.Sprintf("admin=%t/%s", adminTagged, mode), func(t *testing.T) {
				s := newRetagTestState(t)
				user := s.CreateUserForTest("former-owner")

				var owner *types.UserID

				tags := []string{"tag:prod"}

				if adminTagged {
					owner = user.TypedID()
					tags = nil
				}

				original, err := s.CreatePreAuthKey(owner, true, true, nil, tags)
				require.NoError(t, err)

				c := registerForPAKRereg(t, s, original)
				if adminTagged {
					_, err = s.SetPolicy(
						[]byte(`{"tagOwners":{"tag:prod":["former-owner@"]}}`),
					)
					require.NoError(t, err)
					_, _, err = s.SetNodeTags(c.node.ID(), []string{"tag:prod"})
					require.NoError(t, err)
				} else {
					user = s.CreateUserForTest("guest")
				}

				presented, err := s.CreatePreAuthKey(
					user.TypedID(),
					false,
					false,
					nil,
					nil,
				)
				require.NoError(t, err)

				req := c.regReq
				req.Auth = &tailcfg.RegisterResponseAuth{AuthKey: presented.Key}

				switch mode {
				case "expired":
					past := time.Now().Add(-time.Hour)
					_, _, err = s.ExpireNodeAt(c.node.ID(), past)
					require.NoError(t, err)
				case "rotated":
					req.NodeKey = key.NewNode().Public()
				}

				beforeCache, beforeDB := c.fields(t)

				got, _, err := s.HandleNodeFromPreAuthKey(req, c.machineKey)

				afterCache, afterDB := c.fields(t)
				assert.Equal(t, afterCache, afterDB, "NodeStore and database agree")

				storedKey, keyErr := s.GetPreAuthKeyByID(presented.ID)
				require.NoError(t, keyErr)

				switch {
				case mode == "expired":
					require.ErrorIs(t, err, ErrNodeKeyExpired)
					assert.Equal(t, beforeCache, afterCache)
					assert.Equal(t, beforeDB, afterDB)
					assert.False(t, storedKey.Used)
					assert.Equal(t, 1, s.ListNodes().Len())
				case mode == "wake":
					require.NoError(t, err)
					assert.Equal(t, original.ID, *afterCache.AuthKeyID)
					assert.Equal(t, beforeCache.Tags, afterCache.Tags)
					assert.Equal(t, beforeCache.Expiry, afterCache.Expiry)
					assert.False(t, storedKey.Used)
					assert.Equal(t, 1, s.ListNodes().Len())
				case !adminTagged:
					require.NoError(t, err)
					assert.NotEqual(t, c.node.ID(), got.ID(), "a device of its own")
					assert.False(t, got.IsTagged())
					assert.Equal(t, user.ID, got.UserID().Get())
					assert.Equal(
						t,
						beforeCache.NodeKey,
						afterCache.NodeKey,
						"the tagged node is untouched",
					)
					assert.Equal(t, beforeCache.Tags, afterCache.Tags)
					assert.Equal(t, beforeCache.AuthKeyID, afterCache.AuthKeyID)
					assert.True(t, storedKey.Used)
					assert.Equal(t, 2, s.ListNodes().Len())
				default:
					require.NoError(t, err)
					assert.Equal(t, c.node.ID(), got.ID(), "converted in place")
					assert.Empty(t, afterCache.Tags)
					require.NotNil(t, afterCache.UserID)
					assert.Equal(t, user.ID, *afterCache.UserID)
					assert.Equal(t, req.NodeKey, afterCache.NodeKey)
					assert.Equal(t, 1, s.ListNodes().Len())
				}
			})
		}
	}
}

// TestPAKWakeRechecksAuthorityAtMutation: another user's key that wakes a
// live tagged node is asked for a new node key when an expiry lands before
// the writer runs.
func TestPAKWakeRechecksAuthorityAtMutation(t *testing.T) {
	s := newRetagTestState(t)
	original, err := s.CreatePreAuthKey(nil, true, false, nil, []string{"tag:prod"})
	require.NoError(t, err)
	c := registerForPAKRereg(t, s, original)

	guest := s.CreateUserForTest("guest")
	guestKey, err := s.CreatePreAuthKey(guest.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	view, pak := c.lookup(t, guestKey.Key)

	past := time.Now().Add(-time.Hour)
	_, _, err = s.ExpireNodeAt(c.node.ID(), past)
	require.NoError(t, err)

	beforeCache, beforeDB := c.fields(t)
	_, err = c.reregister(view, pak, c.regReq)
	require.ErrorIs(t, err, ErrNodeKeyExpired)

	afterCache, afterDB := c.fields(t)
	assert.Equal(t, beforeCache, afterCache)
	assert.Equal(t, beforeDB, afterDB)
}

// TestExpiredNodeSameKeyLoginAsksForNewKey: an expired node that logs in
// under its old node key is asked for a new one and changes nothing, even
// with a valid key; the login with the new key then renews it.
func TestExpiredNodeSameKeyLoginAsksForNewKey(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("tagged=%t", tagged), func(t *testing.T) {
			s := newRetagTestState(t)

			var (
				owner *types.UserID
				tags  []string
			)

			if tagged {
				tags = []string{"tag:prod"}
			} else {
				owner = s.CreateUserForTest("expired-user").TypedID()
			}

			pak, err := s.CreatePreAuthKey(owner, true, false, nil, tags)
			require.NoError(t, err)

			c := registerForPAKRereg(t, s, pak)
			past := time.Now().Add(-time.Hour)
			_, _, err = s.ExpireNodeAt(c.node.ID(), past)
			require.NoError(t, err)

			beforeCache, beforeDB := c.fields(t)

			_, _, err = s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
			require.ErrorIs(t, err, ErrNodeKeyExpired)

			afterCache, afterDB := c.fields(t)
			assert.Equal(t, beforeCache, afterCache)
			assert.Equal(t, beforeDB, afterDB)

			req := c.regReq
			req.NodeKey = key.NewNode().Public()
			node, _, err := s.HandleNodeFromPreAuthKey(req, c.machineKey)
			require.NoError(t, err)
			assert.Equal(t, c.node.ID(), node.ID())
			assert.False(t, node.IsExpired())
		})
	}
}

// TestUntaggingReauthStoresNilTags pins that a login which takes a tagged
// node back stores nil tags, like every other untagging path: a session
// rendered before the change holds nil, and a fresh one must not see a
// different empty list.
func TestUntaggingReauthStoresNilTags(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("untag-user")
	node := database.CreateRegisteredNodeForTest(user, "untag-node")
	machineKey := node.MachineKey
	nodeKey := node.NodeKey
	discoKey := node.DiscoKey

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	seeded, ok := s.nodeStore.UpdateNode(node.ID, func(n *types.Node) {
		n.Tags = []string{"tag:foo"}
		n.UserID = nil
		n.User = user
	})
	require.True(t, ok)
	require.True(t, seeded.IsTagged(), "precondition: node must be tagged")

	policy := fmt.Sprintf(`{"tagOwners":{"tag:foo":["%s@"]}}`, user.Name)
	_, err = s.SetPolicy([]byte(policy))
	require.NoError(t, err)

	// A login with no requested tags takes the node back as the user's own.
	regData := &types.RegistrationData{
		MachineKey: machineKey,
		NodeKey:    nodeKey,
		DiscoKey:   discoKey,
		Hostname:   "untag-node",
		Hostinfo:   &tailcfg.Hostinfo{Hostname: "untag-node"},
	}

	authID := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(regData)))

	finalNode, _, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		nil,
		util.RegisterMethodOIDC,
	)
	require.NoError(t, err)
	require.True(t, finalNode.Valid())

	require.False(t, finalNode.IsTagged(), "the login must take the node back")
	require.Nil(
		t,
		finalNode.AsStruct().Tags,
		"an untagging reauth must store nil tags, as every other untagging path does",
	)

	stored, ok := s.GetNodeByID(node.ID)
	require.True(t, ok)
	require.Nil(t, stored.AsStruct().Tags, "the stored node must carry nil tags")
}

// TestTaggedNodeClaimByKeyMaker covers both ways a user takes a tagged node
// back, a login and a key of the user's own: the maker of a key that tags
// owned from the start may, as /api/headscale/v0 records the maker apart
// from an owner; the maker of another user's key may not, once that user's
// node is tagged, and the owner still may.
func TestTaggedNodeClaimByKeyMaker(t *testing.T) {
	type joined struct {
		s       *State
		machine key.MachinePublic
		node    types.NodeView
		users   map[string]*types.User
	}

	// tagsKey: a key that tags own, made by maker's API key.
	tagsKey := func(t *testing.T) joined {
		t.Helper()

		s := newRetagTestState(t)
		users := map[string]*types.User{
			"maker": s.CreateUserForTest("maker"),
			"other": s.CreateUserForTest("other"),
		}
		_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:prod":["maker@"]}}`))
		require.NoError(t, err)

		_, made, err := s.CreateAuthKeyIf(
			db.NewPreAuthKey{
				Tags:      []string{"tag:prod"},
				CreatedBy: users["maker"].TypedID(),
			},
			func(TagPolicy) error { return nil },
		)
		require.NoError(t, err)

		machine := key.NewMachine().Public()
		node, _, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: made.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "tagged-node"},
			},
			machine,
		)
		require.NoError(t, err)
		require.True(t, node.IsTagged())

		return joined{s: s, machine: machine, node: node, users: users}
	}

	// ownerKey: owner's key, made by issuer's API key; the node is tagged
	// after it joins.
	ownerKey := func(t *testing.T) joined {
		t.Helper()

		s := newRetagTestState(t)
		users := map[string]*types.User{
			"owner":  s.CreateUserForTest("owner"),
			"issuer": s.CreateUserForTest("issuer"),
		}
		_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:prod":["owner@"]}}`))
		require.NoError(t, err)

		_, made, err := s.CreateAuthKeyIf(
			db.NewPreAuthKey{
				User:      users["owner"].TypedID(),
				CreatedBy: users["issuer"].TypedID(),
			},
			func(TagPolicy) error { return nil },
		)
		require.NoError(t, err)

		machine := key.NewMachine().Public()
		node, _, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: made.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "owned-node"},
			},
			machine,
		)
		require.NoError(t, err)

		node, _, err = s.SetNodeTags(node.ID(), []string{"tag:prod"})
		require.NoError(t, err)
		require.True(t, node.IsTagged())

		return joined{s: s, machine: machine, node: node, users: users}
	}

	// The two callers of ClaimableBy, under a new node key.
	paths := map[string]func(t *testing.T, j joined, user *types.User) types.NodeView{
		"login": func(t *testing.T, j joined, user *types.User) types.NodeView {
			t.Helper()

			authID := types.MustAuthID()
			require.NoError(
				t,
				j.s.SetAuthCacheEntry(
					authID,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: j.machine,
						NodeKey:    key.NewNode().Public(),
						Hostname:   "relogin",
						Hostinfo:   &tailcfg.Hostinfo{Hostname: "relogin"},
					}),
				),
			)

			node, _, err := j.s.HandleNodeFromAuthPath(
				authID,
				types.UserID(user.ID),
				nil,
				util.RegisterMethodOIDC,
			)
			require.NoError(t, err)

			return node
		},
		"user's key": func(t *testing.T, j joined, user *types.User) types.NodeView {
			t.Helper()

			pak, err := j.s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			node, _, err := j.s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey:  key.NewNode().Public(),
					Hostinfo: &tailcfg.Hostinfo{Hostname: "relogin"},
				},
				j.machine,
			)
			require.NoError(t, err)

			return node
		},
	}

	tests := []struct {
		name   string
		join   func(*testing.T) joined
		user   string
		claims bool
	}{
		{"the maker of a key for tags", tagsKey, "maker", true},
		{"another user, key for tags", tagsKey, "other", false},
		{"the issuer of the owner's key", ownerKey, "issuer", false},
		{"the owner of the key", ownerKey, "owner", true},
	}

	for _, tt := range tests {
		for path, login := range paths {
			t.Run(tt.name+"/"+path, func(t *testing.T) {
				j := tt.join(t)
				user := j.users[tt.user]

				got := login(t, j, user)
				assert.Equal(t, user.ID, got.UserID().Get(), "the device is the user's")

				if tt.claims {
					assert.Equal(
						t,
						j.node.ID(),
						got.ID(),
						"the user takes the tagged node back",
					)
					assert.Equal(
						t,
						1,
						j.s.ListNodes().Len(),
					)

					return
				}

				assert.NotEqual(
					t,
					j.node.ID(),
					got.ID(),
					"the user gets a device of their own",
				)

				current, ok := j.s.GetNodeByID(j.node.ID())
				require.True(t, ok)
				assert.True(t, current.IsTagged(), "the tagged node is untouched")
				assert.Equal(t, 2, j.s.ListNodes().Len())
			})
		}
	}
}

// TestAuthPathRenewsPresentedTaggedNode: with two tagged nodes on one
// machine, a login renews the one whose node key its client presents, every
// time, not whichever the machine index happens to hold.
func TestAuthPathRenewsPresentedTaggedNode(t *testing.T) {
	s, mk, n1 := registerTwoUsersOnOneMachine(t)

	_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":["u1@"],"tag:bar":["u2@"]}}`))
	require.NoError(t, err)

	var n2 types.NodeID

	for _, nv := range s.ListNodes().All() {
		if nv.ID() != n1 {
			n2 = nv.ID()
		}
	}

	u1, err := s.GetUserByName("u1")
	require.NoError(t, err)
	u2, err := s.GetUserByName("u2")
	require.NoError(t, err)

	nodes := []struct {
		id   types.NodeID
		user *types.User
		tag  string
	}{{n1, u1, "tag:foo"}, {n2, u2, "tag:bar"}}

	for _, n := range nodes {
		_, _, err := s.SetNodeTags(n.id, []string{n.tag})
		require.NoError(t, err)
	}

	for i := range 16 {
		n := nodes[i%2]

		before, ok := s.GetNodeByID(n.id)
		require.True(t, ok)

		authID := types.MustAuthID()
		require.NoError(
			t,
			s.SetAuthCacheEntry(
				authID,
				types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: mk,
					NodeKey:    key.NewNode().Public(),
					OldNodeKey: before.NodeKey(),
					Hostname:   "multi",
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:    "multi",
						RequestTags: []string{n.tag},
					},
				}),
			),
		)

		renewed, _, err := s.HandleNodeFromAuthPath(
			authID,
			types.UserID(n.user.ID),
			nil,
			util.RegisterMethodOIDC,
		)
		require.NoError(t, err)
		require.Equal(
			t,
			n.id,
			renewed.ID(),
			"login %d renews the node its client presents",
			i,
		)
		require.True(t, renewed.IsTagged())
	}

	assert.Equal(t, 2, s.ListNodes().Len())
}

// TestTaggedPAKWakesPresentedTaggedNode: a tagged key on a machine with two
// tagged nodes re-registers the one whose node key the client presents.
func TestTaggedPAKWakesPresentedTaggedNode(t *testing.T) {
	s, mk, _ := registerTwoUsersOnOneMachine(t)

	_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":[]}}`))
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(nil, true, false, nil, []string{"tag:foo"})
	require.NoError(t, err)

	nodes := s.ListNodes().AsSlice()
	for _, nv := range nodes {
		_, _, err := s.SetNodeTags(nv.ID(), []string{"tag:foo"})
		require.NoError(t, err)
	}

	for i := range 16 {
		want, ok := s.GetNodeByID(nodes[i%2].ID())
		require.True(t, ok)

		got, _, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  want.NodeKey(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "multi"},
				Expiry:   time.Now().Add(24 * time.Hour),
			},
			mk,
		)
		require.NoError(t, err)
		require.Equal(
			t,
			want.ID(),
			got.ID(),
			"registration %d wakes the node its client presents",
			i,
		)
	}

	assert.Equal(t, 2, s.ListNodes().Len())
}

// TestPAKRestartWakesTaggedNodeBesideKeyUsersNode: a machine holds a user's
// node and a node an admin tagged after it joined with that user's key. The
// tagged node's client restarts with that key, spent if single-use, under its
// own node key: a node restarting under its unchanged node key only wakes,
// whatever key it presents (#3312), not a re-auth of the user's node the key
// names.
func TestPAKRestartWakesTaggedNodeBesideKeyUsersNode(t *testing.T) {
	for _, tt := range []struct {
		name      string
		reusable  bool
		keepOther bool
	}{
		{name: "single-use"},
		{name: "reusable", reusable: true},
		{name: "single-use with two tagged nodes", keepOther: true},
		{name: "reusable with two tagged nodes", reusable: true, keepOther: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newRetagTestState(t)

			_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":[]}}`))
			require.NoError(t, err)

			user := s.CreateUserForTest("owner").TypedID()
			mk := key.NewMachine().Public()

			join := func(user *types.UserID, reusable bool, tags []string) (types.NodeView, *types.PreAuthKeyNew) {
				pak, err := s.CreatePreAuthKey(user, reusable, false, nil, tags)
				require.NoError(t, err)

				n, _, err := s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
						NodeKey:  key.NewNode().Public(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: "multi"},
						Expiry:   time.Now().Add(24 * time.Hour),
					},
					mk,
				)
				require.NoError(t, err)

				return n, pak
			}

			// A second tagged node keeps the user's next key from claiming n6, so
			// the user gets a node of their own beside it.
			other, _ := join(nil, false, []string{"tag:foo"})

			n6, pak := join(user, tt.reusable, nil)
			_, _, err = s.SetNodeTags(n6.ID(), []string{"tag:foo"})
			require.NoError(t, err)

			n5, _ := join(user, false, nil)
			require.NotEqual(
				t,
				n6.ID(),
				n5.ID(),
				"precondition: two nodes share the machine",
			)

			if !tt.keepOther {
				_, err = s.DeleteNode(other)
				require.NoError(t, err)
			}

			before := s.ListNodes().Len()

			n6, ok := s.GetNodeByID(n6.ID())
			require.True(t, ok)
			require.True(t, n6.IsTagged(), "precondition: n6 is tagged")

			got, _, err := s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey:  n6.NodeKey(),
					Hostinfo: &tailcfg.Hostinfo{Hostname: "multi"},
					Expiry:   time.Now().Add(24 * time.Hour),
				},
				mk,
			)
			require.NoError(
				t,
				err,
				"a restart under the node's own node key only wakes it",
			)
			require.Equal(t, n6.ID(), got.ID())
			require.True(t, got.IsTagged())

			n5After, ok := s.GetNodeByID(n5.ID())
			require.True(t, ok)
			require.Equal(
				t,
				n5.NodeKey(),
				n5After.NodeKey(),
				"the user's node is untouched",
			)

			if tt.keepOther {
				after, ok := s.GetNodeByID(other.ID())
				require.True(t, ok)
				require.Equal(t, other.NodeKey(), after.NodeKey())
				require.True(t, after.IsTagged())
			}

			assert.Equal(t, before, s.ListNodes().Len())
		})
	}
}

// TestPAKRestartUnderSharedNodeKeyWakesResolvedNode: two nodes on one machine
// share a node key, as a re-registration under another user leaves them. A
// restart under that node key never wakes the node the key does not resolve
// to, whichever key it sends, even when that node could be the key's. The
// answer is the node the map path resolves the key to: the newest, or, for
// the older owner's key beside the key user's newer node, a new node of the
// owner, as for any other user's key under a user's node key.
func TestPAKRestartUnderSharedNodeKeyWakesResolvedNode(t *testing.T) {
	for _, tc := range []struct {
		name        string
		taggedFirst bool
		expireOlder bool
		restartWith string // "user", "owner" or "tagged"
		wantNew     bool
	}{
		{"tagged-older", true, false, "user", false},
		{"tagged-older-expired", true, true, "user", false},
		{"tagged-newer", false, false, "user", false},
		{"tagged-older/owner-key", true, false, "owner", true},
		{"tagged-older-expired/owner-key", true, true, "owner", true},
		{"tagged-newer/owner-key", false, false, "owner", false},
		{"tagged-older/tagged-key", true, false, "tagged", false},
		{"tagged-older-expired/tagged-key", true, true, "tagged", false},
		{"tagged-newer/tagged-key", false, false, "tagged", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newRetagTestState(t)

			_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":[]}}`))
			require.NoError(t, err)

			owner := s.CreateUserForTest("owner").TypedID()
			keyUser := s.CreateUserForTest("keyuser").TypedID()
			mk := key.NewMachine().Public()
			nk := key.NewNode().Public()

			ownerPak, err := s.CreatePreAuthKey(owner, true, false, nil, nil)
			require.NoError(t, err)
			userPak, err := s.CreatePreAuthKey(keyUser, false, false, nil, nil)
			require.NoError(t, err)
			taggedPak, err := s.CreatePreAuthKey(
				nil,
				true,
				false,
				nil,
				[]string{"tag:foo"},
			)
			require.NoError(t, err)

			reg := func(authKey, hostname string) (types.NodeView, error) {
				n, _, err := s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: authKey},
						NodeKey:  nk,
						Hostinfo: &tailcfg.Hostinfo{Hostname: hostname},
						Expiry:   time.Now().Add(24 * time.Hour),
					},
					mk,
				)

				return n, err
			}

			first, second := ownerPak.Key, userPak.Key
			if !tc.taggedFirst {
				first, second = second, first
			}

			older, err := reg(first, "older")
			require.NoError(t, err)
			newer, err := reg(second, "newer")
			require.NoError(t, err)
			require.Less(t, older.ID(), newer.ID(), "precondition: two nodes")

			tagged := older
			if !tc.taggedFirst {
				tagged = newer
			}

			_, _, err = s.SetNodeTags(tagged.ID(), []string{"tag:foo"})
			require.NoError(t, err)

			if tc.expireOlder {
				_, _, err = s.ExpireNodeAt(older.ID(), time.Now().Add(-time.Hour))
				require.NoError(t, err)
			}

			resolved, ok := s.GetNodeByNodeKey(nk)
			require.True(t, ok)
			require.Equal(t, newer.ID(), resolved.ID(), "the key resolves to the newest")

			olderBefore, ok := s.GetNodeByID(older.ID())
			require.True(t, ok)

			newerBefore, ok := s.GetNodeByID(newer.ID())
			require.True(t, ok)

			restartKey := map[string]string{
				"user":   userPak.Key,
				"owner":  ownerPak.Key,
				"tagged": taggedPak.Key,
			}[tc.restartWith]

			got, err := reg(restartKey, "restart")
			require.NoError(t, err)
			require.Equal(t, "restart", got.Hostname())

			// The answer is the node the map path resolves the key to.
			afterResolved, ok := s.GetNodeByNodeKey(nk)
			require.True(t, ok)
			require.Equal(
				t,
				afterResolved.ID(),
				got.ID(),
				"answered node is the resolved node",
			)

			if tc.wantNew {
				require.Greater(t, got.ID(), newer.ID(), "a new node")
				assert.Equal(t, *owner, types.UserID(got.UserID().Get()))
				assert.Equal(t, 3, s.ListNodes().Len())
			} else {
				require.Equal(t, resolved.ID(), got.ID(), "wakes the resolved node")
				require.Equal(t, resolved.IsTagged(), got.IsTagged())
				require.Equal(t, resolved.UserID(), got.UserID())
				assert.Equal(t, 2, s.ListNodes().Len())
			}

			// No node but the answered one is touched.
			for _, before := range []types.NodeView{olderBefore, newerBefore} {
				if before.ID() == got.ID() {
					continue
				}

				after, ok := s.GetNodeByID(before.ID())
				require.True(t, ok)
				assert.Equal(t, before.Hostname(), after.Hostname())
				assert.Equal(t, before.LastSeen(), after.LastSeen())
				assert.Equal(t, before.Expiry(), after.Expiry())
				assert.Equal(t, before.IsTagged(), after.IsTagged())
				assert.Equal(t, before.NodeKey(), after.NodeKey())
			}
		})
	}
}
