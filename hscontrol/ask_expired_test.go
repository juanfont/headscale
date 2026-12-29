package hscontrol

import (
	"fmt"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestAskedExpiryOfANodeThatExpires: an admin ends a node after a request for an expiry
// has found it live. The client gets the answer of a node that was expired before.
func TestAskedExpiryOfANodeThatExpires(t *testing.T) {
	t.Parallel()

	past := time.Now().Add(-time.Hour)

	for name, tt := range map[string]struct {
		before, ends func(*testing.T, *state.State, types.NodeID)
	}{
		"a time that is past": {
			ends: func(t *testing.T, s *state.State, id types.NodeID) {
				t.Helper()

				_, _, err := s.SetNodeExpiry(id, &past)
				require.NoError(t, err)
			},
		},
		"key expiry on, with the time it kept": {
			before: func(t *testing.T, s *state.State, id types.NodeID) {
				t.Helper()

				_, _, err := s.SetNodeKeyExpiryDisabled(id, true)
				require.NoError(t, err)
				_, _, err = s.SetNodeExpiry(id, &past)
				require.NoError(t, err)
			},
			ends: func(t *testing.T, s *state.State, id types.NodeID) {
				t.Helper()

				_, _, err := s.SetNodeKeyExpiryDisabled(id, false)
				require.NoError(t, err)
			},
		},
	} {
		for _, approved := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, approved=%t", name, approved), func(t *testing.T) {
				t.Parallel()

				app := createTestApp(t)
				defer func() { require.NoError(t, app.state.Close()) }()

				app.state.SetDeviceApprovalForTesting(!approved)

				machine := key.NewMachine().Public()
				pak, err := app.state.CreatePreAuthKey(
					app.state.CreateUserForTest("alice").TypedID(),
					true,
					false,
					nil,
					nil,
				)
				require.NoError(t, err)

				node, _, err := app.state.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
						NodeKey:  key.NewNode().Public(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
					},
					machine,
				)
				require.NoError(t, err)

				if tt.before != nil {
					tt.before(t, app.state, node.ID())
				}

				found, ok := app.state.GetNodeByID(node.ID())
				require.True(t, ok)
				require.False(t, found.IsExpired())

				tt.ends(t, app.state, node.ID())

				ended, ok := app.state.GetNodeByID(node.ID())
				require.True(t, ok)
				require.True(t, ended.IsExpired())

				ask := tailcfg.RegisterRequest{
					NodeKey: node.NodeKey(),
					Expiry:  time.Now().Add(time.Hour),
				}

				got, err := app.handleLogout(found, ask, machine)
				require.NoError(t, err)

				want, err := app.handleLogout(ended, ask, machine)
				require.NoError(t, err)
				assert.Equal(t, want, got)
				assert.Equal(t, approved, got.MachineAuthorized)

				now, ok := app.state.GetNodeByID(node.ID())
				require.True(t, ok)
				assert.True(t, now.Expiry().Get().Equal(past), "the ask changes nothing")
			})
		}
	}
}
