package servertest_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/control/controlclient"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
	"tailscale.com/types/persist"
)

// A matching peer count can hide an expired profile or an old node key.
func TestLogoutReloginPeerIdentity(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name                     string
		interactive, switchOwner bool
	}{
		{"auth_key_same_user", false, false},
		{"auth_key_new_user", false, true},
		{"web_same_user", true, false},
		{"web_new_user", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := servertest.NewServer(t)
			st := srv.State()

			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()

			approve := func(user *types.User) func(string) error {
				return func(id string) error { return srv.ApproveAuth(ctx, id, user.Name) }
			}

			owners := []*types.User{
				srv.CreateUser(t, "alice"),
				srv.CreateUser(t, "bob"),
			}

			var (
				clients [2]*servertest.TestClient
				before  [2]types.NodeView
			)

			for i, owner := range owners {
				opts := []servertest.ClientOption{servertest.WithUser(owner)}
				if tc.interactive {
					opts = append(opts, servertest.WithInteractiveLogin(approve(owner)))
				}

				cl := servertest.NewClient(t, srv, owner.Name, opts...)
				clients[i] = cl
				node, ok := st.GetNodeByID(findNodeID(t, srv, cl.Name))
				require.True(t, ok)

				before[i] = node
			}

			for _, cl := range clients {
				cl.WaitForPeerCount(t, 1, 10*time.Second)
			}

			for _, cl := range clients {
				require.NoError(t, cl.LogoutAndDisconnect(ctx))
			}

			require.EventuallyWithT(t, func(c *assert.CollectT) {
				assert.Equal(c, 2, st.ListNodes().Len())

				for _, old := range before {
					node, ok := st.GetNodeByID(old.ID())
					require.True(c, ok)
					assert.True(c, node.IsExpired())
					assert.False(c, node.IsOnline().Get())
					assert.True(c, node.LastSeen().Valid())
					assert.Zero(c, node.ActiveSessions())
				}
			}, 20*time.Second, 100*time.Millisecond)

			if tc.switchOwner {
				owners[1] = owners[0]
			}

			for i, cl := range clients {
				hi := &tailcfg.Hostinfo{
					Hostname:     cl.Name,
					BackendLogID: "servertest-" + cl.Name,
				}
				if tc.interactive {
					require.NoError(
						t,
						cl.Login(
							ctx,
							persist.Persist{},
							"",
							controlclient.LoginInteractive,
							hi,
							approve(owners[i]),
						),
					)
				} else {
					key := srv.CreatePreAuthKey(t, types.UserID(owners[i].ID))
					require.NoError(t, cl.Relogin(ctx, key, false, hi))
				}

				cl.WaitForUpdate(t, 10*time.Second)
			}

			var current [2]types.NodeView

			for i, cl := range clients {
				node, ok := st.GetNodeByNodeKey(cl.Netmap().SelfNode.Key())
				require.True(t, ok)

				require.Equal(t, cl.Netmap().SelfNode.ID(), node.ID().NodeID())
				current[i] = node
				require.Equal(t, owners[i].ID, node.UserID().Get())
				require.True(t, node.IsOnline().Get())
				require.False(t, node.IsExpired())
				require.NotEqual(t, before[i].NodeKey(), node.NodeKey())

				if tc.switchOwner && i == 1 {
					require.NotEqual(t, before[i].ID(), node.ID())
					old, found := st.GetNodeByID(before[i].ID())
					require.True(t, found)
					assert.Equal(t, before[i].UserID().Get(), old.UserID().Get())
					assert.False(t, old.IsOnline().Get())
					assert.True(t, old.IsExpired())
					assert.Equal(t, 3, st.ListNodes().Len())
				} else {
					assert.Equal(t, before[i].ID(), node.ID())
					assert.ElementsMatch(t, before[i].IPs(), node.IPs())
				}
			}

			if !tc.switchOwner {
				assert.Equal(t, 2, st.ListNodes().Len())
			}

			for i, cl := range clients {
				peer := current[1-i]

				cl.WaitForCondition(
					t,
					"current peer after relogin",
					15*time.Second,
					func(nm *netmap.NetworkMap) bool {
						live := 0

						for _, p := range nm.Peers {
							if p.Online().Get() {
								if p.ID() != peer.ID().NodeID() ||
									p.Key() != peer.NodeKey() {
									return false
								}

								live++
							}
						}

						return live == 1
					},
				)
			}
		})
	}
}

func TestAuthKeyLogoutAndReloginSameUserRevokedKey(t *testing.T) {
	t.Parallel()
	srv := servertest.NewServer(t)
	user := srv.CreateUser(t, "alice")
	client := servertest.NewClient(t, srv, "laptop", servertest.WithUser(user))
	id := findNodeID(t, srv, client.Name)
	require.NoError(t, client.LogoutAndDisconnect(t.Context()))

	uid := types.UserID(user.ID)
	key, err := srv.State().CreatePreAuthKey(&uid, true, false, nil, nil)
	require.NoError(t, err)
	require.NoError(t, srv.State().RevokePreAuthKey(key.ID))

	hi := &tailcfg.Hostinfo{Hostname: client.Name, BackendLogID: "servertest-laptop"}
	err = client.Relogin(t.Context(), key.Key, false, hi)
	require.ErrorContains(t, err, "authkey revoked")

	node, ok := srv.State().GetNodeByID(id)
	require.True(t, ok)
	assert.True(t, node.IsExpired())
	assert.Equal(t, 1, srv.State().ListNodes().Len())
}

func TestAuthKeyDeleteKey(t *testing.T) {
	t.Parallel()
	srv := servertest.NewServer(t)
	client := servertest.NewClient(t, srv, "laptop")
	id := findNodeID(t, srv, client.Name)
	node, ok := srv.State().GetNodeByID(id)
	require.True(t, ok)
	require.NoError(t, srv.State().DeletePreAuthKey(node.AuthKeyID().Get()))

	// A restart authenticates with the persisted node key after enrollment.
	require.NoError(t, client.Restart(t.Context(), node.Hostinfo().AsStruct()))
	client.WaitForCondition(
		t,
		"same identity after restart",
		10*time.Second,
		func(nm *netmap.NetworkMap) bool {
			return nm.SelfNode.ID() == id.NodeID() &&
				nm.SelfNode.Key() == node.NodeKey()
		},
	)

	after, ok := srv.State().GetNodeByID(id)
	require.True(t, ok)
	assert.Greater(t, after.SessionEpoch(), node.SessionEpoch())
	assert.False(t, after.AuthKeyID().Valid())
	assert.True(t, after.IsOnline().Get())
}

func TestAuthKeyLogoutAndReloginRoutesPreserved(t *testing.T) {
	t.Parallel()
	srv := servertest.NewServer(t)
	user := srv.CreateUser(t, "router")
	_, err := srv.State().SetPolicy([]byte(`{
		"acls": [{"action":"accept","src":["*"],"dst":["*:*"]}],
		"autoApprovers": {"routes": {"10.55.0.0/24": ["router@"]}}
	}`))
	require.NoError(t, err)

	routes := []netip.Prefix{netip.MustParsePrefix("10.55.0.0/24")}
	hi := &tailcfg.Hostinfo{
		Hostname:     "gateway",
		BackendLogID: "servertest-gateway",
		RoutableIPs:  routes,
	}
	router := servertest.NewClient(
		t,
		srv,
		"gateway",
		servertest.WithUser(user),
		servertest.WithHostinfo(hi.Clone()),
	)
	id := findNodeID(t, srv, router.Name)
	// Approval can survive logout while the route disappears from the serving set.
	checkServing := func() {
		t.Helper()
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			assert.Equal(c, 1, srv.State().ListNodes().Len())
			node, ok := srv.State().GetNodeByID(id)
			require.True(c, ok)
			assert.True(c, node.IsOnline().Get())
			assert.Equal(c, routes, node.AnnouncedRoutes().AsSlice())
			assert.Equal(c, routes, node.AllApprovedRoutes())
			assert.Equal(c, routes, srv.State().GetNodePrimaryRoutes(id))
		}, 10*time.Second, 100*time.Millisecond)
	}

	checkServing()
	require.NoError(t, router.LogoutAndDisconnect(t.Context()))
	key := srv.CreatePreAuthKey(t, types.UserID(user.ID))
	require.NoError(t, router.Relogin(t.Context(), key, false, hi))
	router.WaitForUpdate(t, 10*time.Second)
	checkServing()
}
