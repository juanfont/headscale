package state

import (
	"testing"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestTaggedKeyTakesOnlyItsMakersNode: a forced login (a new node key) with a
// tagged key on a device that holds a user's node takes that node over only
// when the key's maker is that user. A key another user or an OAuth client
// made adds a node and leaves the user's node as it was, as Tailscale does. A
// key with no maker converts it, as 0.29 did.
func TestTaggedKeyTakesOnlyItsMakersNode(t *testing.T) {
	for _, tc := range []struct {
		name  string
		key   func(alice, bob *types.User) hsdb.NewPreAuthKey
		takes bool
		// restart sends the node key alice's node holds: that node restarting,
		// which the key only wakes.
		restart bool
		// deleteMaker deletes bob after a node joined with the key.
		deleteMaker bool
	}{
		{
			name: "owner",
			key: func(alice, _ *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{User: alice.TypedID(), Tags: []string{"tag:srv"}}
			},
			takes: true,
		},
		{
			name: "other user",
			key: func(_, bob *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{User: bob.TypedID(), Tags: []string{"tag:srv"}}
			},
		},
		{
			name: "other user over v0",
			key: func(_, bob *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{CreatedBy: bob.TypedID(), Tags: []string{"tag:srv"}}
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
			name: "oauth client of the owner",
			key: func(alice, _ *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{
					CreatedBy: alice.TypedID(),
					ByToken:   true,
					Tags:      []string{"tag:srv"},
				}
			},
		},
		{
			name: "other user, restart",
			key: func(_, bob *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{User: bob.TypedID(), Tags: []string{"tag:srv"}}
			},
			restart: true,
		},
		{
			name: "maker deleted",
			key: func(_, bob *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{
					User:     bob.TypedID(),
					Reusable: true,
					Tags:     []string{"tag:srv"},
				}
			},
			deleteMaker: true,
		},
		{
			name: "maker deleted over v0",
			key: func(_, bob *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{
					CreatedBy: bob.TypedID(),
					Reusable:  true,
					Tags:      []string{"tag:srv"},
				}
			},
			deleteMaker: true,
		},
		{
			name: "no maker",
			key: func(_, _ *types.User) hsdb.NewPreAuthKey {
				return hsdb.NewPreAuthKey{Tags: []string{"tag:srv"}}
			},
			takes: true,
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

				machine := key.NewMachine().Public()

				id := types.MustAuthID()
				require.NoError(t, s.SetAuthCacheEntry(
					id,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: machine,
						NodeKey:    key.NewNode().Public(),
						Hostname:   "laptop",
						Hostinfo:   &tailcfg.Hostinfo{Hostname: "laptop"},
					}),
				))

				own, _, err := s.HandleNodeFromAuthPath(
					id,
					types.UserID(alice.ID),
					nil,
					util.RegisterMethodOIDC,
				)
				require.NoError(t, err)

				_, secret, err := s.CreateAuthKeyIf(
					tc.key(alice, bob),
					func(TagPolicy) error { return nil },
				)
				require.NoError(t, err)

				if tc.deleteMaker {
					joined, _, err := s.HandleNodeFromPreAuthKey(
						tailcfg.RegisterRequest{
							Auth:     &tailcfg.RegisterResponseAuth{AuthKey: secret.Key},
							NodeKey:  key.NewNode().Public(),
							Hostinfo: &tailcfg.Hostinfo{Hostname: "elsewhere"},
						},
						key.NewMachine().Public(),
					)
					require.NoError(t, err)

					_, err = s.DeleteUser(types.UserID(bob.ID))
					require.NoError(t, err)

					// The copy of the key on the node is the stored one.
					stored, err := s.GetPreAuthKey(secret.Key)
					require.NoError(t, err)

					mem, ok := s.GetNodeByID(joined.ID())
					require.True(t, ok)
					require.True(t, mem.AuthKey().CreatedByUserID().Valid())
					require.Equal(
						t,
						types.MakerGone,
						mem.AuthKey().CreatedByUserID().Get(),
					)
					require.Equal(
						t,
						stored.CreatedByUserID,
						mem.AuthKey().AsStruct().CreatedByUserID,
					)
				}

				nodeKey := key.NewNode().Public()
				if tc.restart {
					nodeKey = own.NodeKey()
				}

				got, _, err := s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: secret.Key},
						NodeKey:  nodeKey,
						Hostinfo: &tailcfg.Hostinfo{Hostname: "server"},
					},
					machine,
				)
				require.NoError(t, err)

				after, ok := s.GetNodeByID(own.ID())
				require.True(t, ok)

				if tc.restart {
					require.Equal(t, own.ID(), got.ID(), "the key wakes the node")
					require.False(t, after.IsTagged())
					require.Equal(t, alice.ID, after.UserID().Get())

					return
				}

				require.True(t, got.IsTagged())

				if tc.takes {
					require.Equal(t, own.ID(), got.ID(), "the key takes the node over")

					return
				}

				require.NotEqual(t, own.ID(), got.ID(), "the key adds a node")
				require.False(t, after.IsTagged())
				require.Equal(t, alice.ID, after.UserID().Get())
				require.Equal(t, own.IPs(), after.IPs())
				require.Equal(t, own.GivenName(), after.GivenName())
				require.Equal(t, own.NodeKey(), after.NodeKey())
			})
		})
	}
}

// TestOwnNodeKeyBesideATaggedNode: a user's node under its own node key is that
// node restarting, whatever tagged key it sends, also on a machine with a
// tagged node.
func TestOwnNodeKeyBesideATaggedNode(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		alice := s.CreateUserForTest("alice")
		bob := s.CreateUserForTest("bob")
		require.NoError(t, s.UpdatePolicyManagerUsersForTest())

		_, err := s.SetPolicy([]byte(`{"tagOwners": {"tag:srv": ["bob@"]}}`))
		require.NoError(t, err)

		_, secret, err := s.CreateAuthKeyIf(
			hsdb.NewPreAuthKey{
				User:     bob.TypedID(),
				Reusable: true,
				Tags:     []string{"tag:srv"},
			},
			func(TagPolicy) error { return nil },
		)
		require.NoError(t, err)

		machine := key.NewMachine().Public()
		byKey := func(nk key.NodePublic) types.NodeView {
			nv, _, err := s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: secret.Key},
					NodeKey:  nk,
					Hostinfo: &tailcfg.Hostinfo{Hostname: "laptop"},
				},
				machine,
			)
			require.NoError(t, err)

			return nv
		}

		tagged := byKey(key.NewNode().Public())
		require.True(t, tagged.IsTagged())

		ka := key.NewNode().Public()
		id := types.MustAuthID()
		require.NoError(t, s.SetAuthCacheEntry(
			id,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: machine,
				NodeKey:    ka,
				Hostname:   "laptop",
				Hostinfo:   &tailcfg.Hostinfo{Hostname: "laptop"},
			}),
		))

		own, _, err := s.HandleNodeFromAuthPath(
			id,
			types.UserID(alice.ID),
			nil,
			util.RegisterMethodOIDC,
		)
		require.NoError(t, err)
		require.NotEqual(t, tagged.ID(), own.ID())

		got := byKey(ka)
		require.Equal(t, own.ID(), got.ID(), "the key wakes alice's node")
		require.False(t, got.IsTagged())

		after, ok := s.GetNodeByID(tagged.ID())
		require.True(t, ok)
		require.Equal(
			t,
			tagged.NodeKey(),
			after.NodeKey(),
			"the tagged node keeps its key",
		)
	})
}
