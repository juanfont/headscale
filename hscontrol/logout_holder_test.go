package hscontrol

import (
	"fmt"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestLogoutEndsTheNodeThatHasTheKey: a login of another user takes the node key for a
// new node of the machine, after a request with that key has found the old one. The
// request is then for the new node, as if it had come after the login.
func TestLogoutEndsTheNodeThatHasTheKey(t *testing.T) {
	t.Parallel()

	later := time.Now().UTC().Truncate(time.Second).Add(time.Hour)

	for name, tt := range map[string]struct {
		ephemeral bool
		oldGone   bool
		expiry    time.Time
	}{
		"logout":                                   {expiry: time.Unix(123, 0)},
		"logout, the old one deleted":              {expiry: time.Unix(123, 0), oldGone: true},
		"logout, ephemeral":                        {expiry: time.Unix(123, 0), ephemeral: true},
		"an expiry asked for":                      {expiry: later},
		"an expiry asked for, the old one deleted": {expiry: later, oldGone: true},
	} {
		for _, approved := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, approved=%t", name, approved), func(t *testing.T) {
				t.Parallel()

				app := createTestApp(t)
				defer func() { require.NoError(t, app.state.Close()) }()

				app.state.SetDeviceApprovalForTesting(!approved)

				machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()
				alice := app.state.CreateUserForTest("alice")
				bob := app.state.CreateUserForTest("bobby")
				join := func(user *types.User, under key.NodePublic, ephemeral bool) types.NodeView {
					t.Helper()

					pak, err := app.state.CreatePreAuthKey(
						user.TypedID(),
						true,
						ephemeral,
						nil,
						nil,
					)
					require.NoError(t, err)

					node, _, err := app.state.HandleNodeFromPreAuthKey(
						tailcfg.RegisterRequest{
							Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
							NodeKey:  under,
							Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
						},
						machine,
					)
					require.NoError(t, err)

					return node
				}

				if tt.ephemeral {
					join(bob, key.NewNode().Public(), true)
				}

				found := join(alice, nodeKey, false)

				// Bob logs in in a browser: a login with a key would wake Alice's node up.
				authID := types.MustAuthID()
				require.NoError(t, app.state.SetAuthCacheEntry(
					authID,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: machine,
						NodeKey:    nodeKey,
						Hostname:   "device",
						Hostinfo:   &tailcfg.Hostinfo{Hostname: "device"},
					}),
				))

				holder, _, err := app.state.HandleNodeFromAuthPath(
					authID,
					types.UserID(bob.ID),
					nil,
					util.RegisterMethodOIDC,
				)
				require.NoError(t, err)
				require.NotEqual(t, found.ID(), holder.ID())
				require.Equal(t, nodeKey, holder.NodeKey())
				require.Equal(t, approved, holder.Approved())
				require.Equal(t, tt.ephemeral, holder.IsEphemeral())

				if tt.oldGone {
					_, err := app.state.DeleteNode(found)
					require.NoError(t, err)
				}

				resp, err := app.handleLogout(
					found,
					tailcfg.RegisterRequest{NodeKey: nodeKey, Expiry: tt.expiry},
					machine,
				)
				require.NoError(t, err)
				assert.Equal(t, !tt.expiry.Equal(later), resp.NodeKeyExpired)
				assert.Equal(t, approved, resp.MachineAuthorized)

				if old, ok := app.state.GetNodeByID(found.ID()); ok {
					assert.False(t, old.IsExpired(), "the old node has another key")
				}

				now, ok := app.state.GetNodeByID(holder.ID())
				require.Equal(t, !tt.ephemeral, ok)

				if !ok {
					return
				}

				assert.Equal(t, resp.NodeKeyExpired, now.IsExpired())
				require.True(t, now.Expiry().Valid())

				if tt.expiry.Equal(later) {
					assert.True(t, now.Expiry().Get().Equal(later))
				}
			})
		}
	}
}
