package state

import (
	"testing"
	"time"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestLiveNodeKeyKeepsItsNode: while its node key lives, a device stays the
// node it is, whatever auth key it sends, as on Tailscale: the key only wakes
// it, and an expired node must log in anew.
func TestLiveNodeKeyKeepsItsNode(t *testing.T) {
	for _, tc := range []struct {
		name    string
		key     func(alice, bob *types.User) hsdb.NewPreAuthKey
		expired bool
	}{
		{
			name: "other user",
			key: func(_, bob *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{User: bob.TypedID()}
			},
		},
		{
			name: "other user's tagged key",
			key: func(_, bob *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{User: bob.TypedID(), Tags: []string{"tag:srv"}}
			},
		},
		{
			name: "oauth client",
			key: func(_, bob *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{
					CreatedBy: bob.TypedID(),
					ByToken:   true,
					Tags:      []string{"tag:srv"},
				}
			},
		},
		{
			name: "own key, expired node",
			key: func(alice, _ *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{User: alice.TypedID()}
			},
			expired: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eachDatabase(t, func(t *testing.T, s *State) {
				t.Helper()

				alice := s.CreateUserForTest("alice")
				bob := s.CreateUserForTest("bob")
				require.NoError(t, s.UpdatePolicyManagerUsersForTest())

				_, err := s.SetPolicy(
					[]byte(`{"tagOwners": {"tag:srv": ["alice@", "bob@"]}}`),
				)
				require.NoError(t, err)

				register := func(k hsdb.NewPreAuthKey, nk key.NodePublic, mk key.MachinePublic) (types.NodeView, error) {
					_, secret, err := s.CreateAuthKeyIf(
						k,
						func(TagPolicy) error { return nil },
					)
					require.NoError(t, err)

					nv, _, err := s.HandleNodeFromPreAuthKey(
						tailcfg.RegisterRequest{
							Auth:     &tailcfg.RegisterResponseAuth{AuthKey: secret.Key},
							NodeKey:  nk,
							Hostinfo: &tailcfg.Hostinfo{Hostname: "laptop"},
						},
						mk,
					)

					return nv, err
				}

				nk, mk := key.NewNode().Public(), key.NewMachine().Public()
				own, err := register(hsdb.NewPreAuthKey{User: alice.TypedID()}, nk, mk)
				require.NoError(t, err)

				if tc.expired {
					_, _, err := s.SetNodeExpiry(
						own.ID(),
						new(time.Now().Add(-time.Minute)),
					)
					require.NoError(t, err)
				}

				got, err := register(tc.key(alice, bob), nk, mk)
				if tc.expired {
					require.ErrorIs(t, err, ErrNodeKeyExpired)
				} else {
					require.NoError(t, err)
					assert.Equal(t, own.ID(), got.ID(), "the key wakes the node")
				}

				assert.Equal(t, 1, s.ListNodes().Len(), "no second node")

				now, ok := s.GetNodeByID(own.ID())
				require.True(t, ok)
				assert.False(t, now.IsTagged())
				assert.Equal(t, alice.ID, now.UserID().Get())
			})
		})
	}
}

// TestSharedNodeKeyResolvesToOneNode: of nodes that an older version let take
// one node key, the one seen last holds it, at every start. Peers see it
// alone, and a later sighting of the other changes nothing while the server
// runs.
func TestSharedNodeKeyResolvesToOneNode(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)

	alice := s.CreateUserForTest("alice")
	bob := s.CreateUserForTest("bob")
	carol := s.CreateUserForTest("carol")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	_, err = s.SetPolicy(
		[]byte(`{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`),
	)
	require.NoError(t, err)

	register := func(u *types.User) types.NodeView {
		pak, err := s.CreatePreAuthKey(u.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		nv, err := registerWithKey(s, pak.Key)
		require.NoError(t, err)

		return nv
	}

	observer := register(carol)
	older := register(alice)
	newer := register(bob)

	// The double an older version made: the older node seen last.
	seen := time.Now().UTC()
	err = s.db.DB.Exec(
		"UPDATE nodes SET node_key = ?, machine_key = ?, last_seen = ? WHERE id = ?",
		older.NodeKey().String(),
		older.MachineKey().String(),
		seen.Add(-time.Hour),
		newer.ID(),
	).Error
	require.NoError(t, err)

	err = s.db.DB.Exec(
		"UPDATE nodes SET last_seen = ? WHERE id = ?",
		seen,
		older.ID(),
	).Error
	require.NoError(t, err)
	require.NoError(t, s.Close())

	for range 5 {
		s, err = NewState(t.Context(), cfg)
		require.NoError(t, err)

		holder, ok := s.GetNodeByNodeKey(older.NodeKey())
		require.True(t, ok)
		assert.Equal(t, older.ID(), holder.ID(), "the node seen last holds the key")

		var peers []types.NodeID
		for _, p := range s.ListPeers(observer.ID()).All() {
			peers = append(peers, p.ID())
		}

		assert.Contains(t, peers, older.ID())
		assert.NotContains(t, peers, newer.ID(), "peers see one node per key")

		require.NoError(t, s.Close())
	}

	s, err = NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	// A sighting of the other one later does not move the key.
	s.nodeStore.UpdateNode(newer.ID(), func(n *types.Node) {
		n.LastSeen = new(time.Now().Add(time.Hour))
	})

	holder, ok := s.GetNodeByNodeKey(older.NodeKey())
	require.True(t, ok)
	assert.Equal(t, older.ID(), holder.ID())
}

// TestNodeKeyOfAnotherMachineIsRefused: node keys are public to every peer, so
// a register under a node key another machine holds is refused, and the
// holder keeps it.
func TestNodeKeyOfAnotherMachineIsRefused(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		victim := s.CreateUserForTest("victim")
		mallory := s.CreateUserForTest("mallory")

		register := func(u *types.User, nk key.NodePublic) (types.NodeView, error) {
			pak, err := s.CreatePreAuthKey(u.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			nv, _, err := s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey:  nk,
					Hostinfo: &tailcfg.Hostinfo{Hostname: "laptop"},
				},
				key.NewMachine().Public(),
			)

			return nv, err
		}

		held, err := register(victim, key.NewNode().Public())
		require.NoError(t, err)

		_, err = register(mallory, held.NodeKey())
		require.ErrorIs(t, err, ErrNodeKeyInUse)

		holder, ok := s.GetNodeByNodeKey(held.NodeKey())
		require.True(t, ok)
		assert.Equal(t, held.ID(), holder.ID())
		assert.Equal(t, 1, s.ListNodes().Len())
	})
}

// TestSharedNodeKeyOfTwoMachinesStaysWithTheFirst: a node key that a second
// machine took in an older version stays with the machine that held it first,
// however recently the other was seen; neither is shadowed. Nodes without a
// node key shadow nothing.
func TestSharedNodeKeyOfTwoMachinesStaysWithTheFirst(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)

	user := s.CreateUserForTest("alice")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	_, err = s.SetPolicy(
		[]byte(`{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`),
	)
	require.NoError(t, err)

	register := func() types.NodeView {
		pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		nv, err := registerWithKey(s, pak.Key)
		require.NoError(t, err)

		return nv
	}

	observer, first, copied := register(), register(), register()
	blankA, blankB := register(), register()

	err = s.db.DB.Exec(
		"UPDATE nodes SET node_key = ?, last_seen = ? WHERE id = ?",
		first.NodeKey().String(),
		time.Now().UTC(),
		copied.ID(),
	).Error
	require.NoError(t, err)

	err = s.db.DB.Exec(
		"UPDATE nodes SET node_key = ?, machine_key = ? WHERE id IN ?",
		key.NodePublic{}.String(),
		blankA.MachineKey().String(),
		[]types.NodeID{blankA.ID(), blankB.ID()},
	).Error
	require.NoError(t, err)
	require.NoError(t, s.Close())

	s, err = NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	holder, ok := s.GetNodeByNodeKey(first.NodeKey())
	require.True(t, ok)
	assert.Equal(t, first.ID(), holder.ID(), "the first machine keeps the key")

	var peers []types.NodeID
	for _, p := range s.ListPeers(observer.ID()).All() {
		peers = append(peers, p.ID())
	}

	assert.Subset(
		t,
		peers,
		[]types.NodeID{first.ID(), copied.ID(), blankA.ID(), blankB.ID()},
	)
}

// TestLoginOnASharedNodeKeyHoldsIt: another user's browser login on a machine
// whose node holds the node key the client sends gives that user a node of its
// own on the key. The login holds the key from then on, also over a restart
// before the new node ever polled; peers see the new node alone.
func TestLoginOnASharedNodeKeyHoldsIt(t *testing.T) {
	for _, method := range []string{util.RegisterMethodCLI, util.RegisterMethodOIDC} {
		t.Run(method, func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")

			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)

			alice := s.CreateUserForTest("alice")
			bob := s.CreateUserForTest("bob")
			carol := s.CreateUserForTest("carol")
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			_, err = s.SetPolicy(
				[]byte(`{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`),
			)
			require.NoError(t, err)

			pak, err := s.CreatePreAuthKey(carol.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			observer, err := registerWithKey(s, pak.Key)
			require.NoError(t, err)

			nk, mk := key.NewNode().Public(), key.NewMachine().Public()
			login := func(user *types.User) types.NodeView {
				id := types.MustAuthID()
				require.NoError(t, s.SetAuthCacheEntry(
					id,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: mk,
						NodeKey:    nk,
						Hostname:   "laptop",
						Hostinfo:   &tailcfg.Hostinfo{Hostname: "laptop"},
					}),
				))

				nv, _, err := s.HandleNodeFromAuthPath(
					id,
					types.UserID(user.ID),
					nil,
					method,
				)
				require.NoError(t, err)

				return nv
			}

			alices := login(alice)
			bobs := login(bob)

			holds := func(when string) {
				holder, ok := s.GetNodeByNodeKey(nk)
				require.True(t, ok)
				assert.Equal(
					t,
					bobs.ID(),
					holder.ID(),
					"%s: the login holds the key",
					when,
				)

				var peers []types.NodeID
				for _, p := range s.ListPeers(observer.ID()).All() {
					peers = append(peers, p.ID())
				}

				if alices.ID() != bobs.ID() {
					assert.NotContains(t, peers, alices.ID(), when)
				}

				assert.Contains(t, peers, bobs.ID(), when)
			}

			holds("running")
			require.NoError(t, s.Close())

			s, err = NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			holds("after a restart")
		})
	}
}
