package state

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestLoginKeyErrorBeforeTagError: a login that needs its auth key and asks
// for a tag it may not have is told about the key when the key is bad, and
// about the tag only when the key is good, as on Tailscale. A restart under
// the live node key needs no key, and stays let in.
func TestLoginKeyErrorBeforeTagError(t *testing.T) {
	t.Parallel()

	kinds := map[string]func(*types.User) (*types.UserID, []string){
		"user key": func(u *types.User) (*types.UserID, []string) {
			return u.TypedID(), nil
		},
		"tagged key": func(*types.User) (*types.UserID, []string) {
			return nil, []string{"tag:mine"}
		},
	}

	// spoil makes key k, of the user and tags given, bad; nil leaves it good.
	spoils := map[string]func(*testing.T, *State, *types.PreAuthKeyNew){
		"good": nil,
		"deleted": func(t *testing.T, s *State, k *types.PreAuthKeyNew) {
			t.Helper()
			require.NoError(t, s.DeletePreAuthKey(k.ID))
		},
		"expired": func(t *testing.T, s *State, k *types.PreAuthKeyNew) {
			t.Helper()
			require.NoError(t, s.ExpirePreAuthKey(k.ID))
		},
		"used by another machine": func(t *testing.T, s *State, k *types.PreAuthKeyNew) {
			t.Helper()

			_, _, err := s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: k.Key},
					NodeKey:  key.NewNode().Public(),
					Hostinfo: &tailcfg.Hostinfo{Hostname: "other"},
				},
				key.NewMachine().Public(),
			)
			require.NoError(t, err)
		},
	}

	for kindName, kind := range kinds {
		for spoilName, spoil := range spoils {
			for _, nodeExpired := range []bool{false, true} {
				name := kindName + ", " + spoilName
				if nodeExpired {
					name += ", node expired"
				}

				t.Run(name, func(t *testing.T) {
					t.Parallel()

					s := newRetagTestState(t)
					alice := s.CreateUserForTest("alice")
					s.CreateUserForTest("bobby")
					require.NoError(t, s.UpdatePolicyManagerUsersForTest())
					_, err := s.SetPolicy([]byte(`{"tagOwners": {
						"tag:mine": ["alice@"],
						"tag:theirs": ["bobby@"]
					}}`))
					require.NoError(t, err)

					uid, tags := kind(alice)
					first, err := s.CreatePreAuthKey(uid, true, false, nil, tags)
					require.NoError(t, err)

					machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()
					node, _, err := s.HandleNodeFromPreAuthKey(
						tailcfg.RegisterRequest{
							Auth:     &tailcfg.RegisterResponseAuth{AuthKey: first.Key},
							NodeKey:  nodeKey,
							Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
						},
						machine,
					)
					require.NoError(t, err)

					if nodeExpired {
						_, _, err = s.SetNodeExpiry(
							node.ID(),
							new(time.Now().Add(-time.Hour)),
						)
						require.NoError(t, err)
					}

					login, err := s.CreatePreAuthKey(uid, false, false, nil, tags)
					require.NoError(t, err)

					if spoil != nil {
						spoil(t, s, login)
					}

					ask := &tailcfg.Hostinfo{
						Hostname:    "device",
						RequestTags: []string{"tag:theirs"},
					}

					// A login under a new node key needs the key.
					_, _, err = s.HandleNodeFromPreAuthKey(
						tailcfg.RegisterRequest{
							Auth:       &tailcfg.RegisterResponseAuth{AuthKey: login.Key},
							NodeKey:    key.NewNode().Public(),
							OldNodeKey: nodeKey,
							Hostinfo:   ask,
						},
						machine,
					)
					require.Error(t, err)

					if spoil == nil {
						require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted)

						return
					}

					require.NotErrorIs(
						t,
						err,
						ErrRequestedTagsInvalidOrNotPermitted,
						"a bad key is named, not the tag",
					)

					// A restart under the live node key sends the key it joined
					// with, and needs it no more.
					if nodeExpired || spoilName != "expired" {
						return
					}

					require.NoError(t, s.ExpirePreAuthKey(first.ID))

					_, _, err = s.HandleNodeFromPreAuthKey(
						tailcfg.RegisterRequest{
							Auth:     &tailcfg.RegisterResponseAuth{AuthKey: first.Key},
							NodeKey:  nodeKey,
							Hostinfo: ask,
						},
						machine,
					)
					assert.NoError(t, err, "a restart is let in")
				})
			}
		}
	}
}
