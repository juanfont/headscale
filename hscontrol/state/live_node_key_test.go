package state

import (
	"testing"
	"time"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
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
