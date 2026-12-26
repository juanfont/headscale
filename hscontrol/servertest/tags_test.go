package servertest_test

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/control/controlclient"
	"tailscale.com/tailcfg"
)

func tagServer(t *testing.T) (*servertest.TestServer, *types.User) {
	t.Helper()
	srv := servertest.NewServer(t)
	owner := srv.CreateUser(t, "alice")
	srv.CreateUser(t, "bob")
	_, err := srv.State().SetPolicy([]byte(`{
		"tagOwners": {"tag:one": ["alice@"], "tag:two": ["alice@"], "tag:other": ["bob@"]},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`))
	require.NoError(t, err)

	return srv, owner
}

// A tag write has to reach the device's self map as well as the NodeStore.
func requireDeviceTags(
	t *testing.T,
	srv *servertest.TestServer,
	cl *servertest.TestClient,
	id types.NodeID,
	want ...string,
) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		node, ok := srv.State().GetNodeByID(id)
		require.True(c, ok)
		assert.Equal(c, len(want) != 0, node.IsTagged())
		assert.Equal(c, len(want) == 0, node.UserID().Valid())
		assert.ElementsMatch(c, want, node.Tags().AsSlice())

		nm := cl.Netmap()
		require.NotNil(c, nm)
		require.True(c, nm.SelfNode.Valid())
		assert.Equal(c, id.NodeID(), nm.SelfNode.ID())
		assert.ElementsMatch(c, want, nm.SelfNode.Tags().AsSlice())
	}, 10*time.Second, 100*time.Millisecond)
}

func TestTagRegistration(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, login, request, want, refusal string
	}{
		{"plain", "key", "", "", ""},
		{"owned", "key", "tag:one", "tag:one", ""},
		{"unowned", "key", "tag:other", "", "requested tags"},
		{"undefined", "key", "tag:missing", "", "requested tags"},
		{"inherit", "tagged", "", "tag:one", ""},
		{"different", "tagged", "tag:two", "", "requested tags"},
		{"tagged_unowned", "tagged", "tag:other", "", "requested tags"},
		{"tagged_undefined", "tagged", "tag:missing", "", "requested tags"},
		{"no_user_inherit", "no_user", "", "tag:one", ""},
		{"no_user_advertise", "no_user", "tag:two", "", "requested tags"},
		{"web_owned", "web", "tag:one", "tag:one", ""},
		{"web_unowned", "web", "tag:other", "", "tag:other"},
		{"web_undefined", "web", "tag:missing", "", "tag:missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, owner := tagServer(t)

			hi := &tailcfg.Hostinfo{
				Hostname:     "laptop",
				BackendLogID: "servertest-laptop",
			}
			if tc.request != "" {
				hi.RequestTags = []string{tc.request}
			}

			opts := []servertest.ClientOption{
				servertest.WithUser(owner),
				servertest.WithHostinfo(hi),
			}

			switch tc.login {
			case "web":
				opts = append(
					opts,
					servertest.WithInteractiveLogin(func(id string) error {
						return srv.ApproveAuth(t.Context(), id, owner.Name)
					}),
				)
			case "no_user":
				k, err := srv.State().
					CreatePreAuthKey(nil, true, false, nil, []string{"tag:one"})
				require.NoError(t, err)

				opts = append(opts, servertest.WithAuthKey(k.Key))
			case "tagged":
				opts = append(opts, servertest.WithTags("tag:one"))
			}

			cl, err := servertest.TryNewClient(t, srv, "laptop", opts...)
			if tc.refusal != "" {
				require.ErrorContains(t, err, tc.refusal)
				assert.Zero(t, srv.State().ListNodes().Len())

				return
			}

			require.NoError(t, err)

			id := findNodeID(t, srv, cl.Name)
			if tc.want == "" {
				requireDeviceTags(t, srv, cl, id)
			} else {
				requireDeviceTags(t, srv, cl, id, tc.want)
			}
		})
	}
}

func TestAdminTagReplacement(t *testing.T) {
	t.Parallel()
	srv, owner := tagServer(t)
	key := srv.CreateTaggedPreAuthKey(t, types.UserID(owner.ID), []string{"tag:one"})
	cl := servertest.NewClient(
		t,
		srv,
		"laptop",
		servertest.WithUser(owner),
		servertest.WithAuthKey(key),
	)
	id := findNodeID(t, srv, cl.Name)
	requireDeviceTags(t, srv, cl, id, "tag:one")

	for _, tags := range [][]string{nil, {"missing-prefix"}, {"tag:missing"}} {
		_, _, err := srv.State().SetNodeTags(id, tags)
		require.Error(t, err)
		requireDeviceTags(t, srv, cl, id, "tag:one")
	}

	// Administrators may assign a tag the registering user cannot request.
	for _, tag := range []string{"tag:two", "tag:other"} {
		_, change, err := srv.State().SetNodeTags(id, []string{tag})
		require.NoError(t, err)
		srv.App.Change(change)
		requireDeviceTags(t, srv, cl, id, tag)
	}

	hi := srvNodeView(t, srv, id).Hostinfo().AsStruct()
	require.NoError(t, cl.Relogin(t.Context(), key, true, hi))
	cl.WaitForUpdate(t, 10*time.Second)
	requireDeviceTags(t, srv, cl, id, "tag:other")
}

func TestTaggedKeyRelogin(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name            string
		before, after   []string
		reusable, force bool
	}{
		{"single_use", []string{"tag:one"}, []string{"tag:one"}, false, false},
		{"reusable", []string{"tag:one"}, []string{"tag:one"}, true, false},
		{"claim", []string{"tag:one"}, nil, false, true},
		{"replace", []string{"tag:one"}, []string{"tag:two"}, false, true},
		{"reduce", []string{"tag:one", "tag:two"}, []string{"tag:one"}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, owner := tagServer(t)
			uid := types.UserID(owner.ID)
			first, err := srv.State().
				CreatePreAuthKey(&uid, tc.reusable, false, nil, tc.before)
			require.NoError(t, err)
			cl := servertest.NewClient(
				t,
				srv,
				"agent",
				servertest.WithUser(owner),
				servertest.WithAuthKey(first.Key),
			)
			id := findNodeID(t, srv, cl.Name)
			requireDeviceTags(t, srv, cl, id, tc.before...)

			if !tc.force {
				require.NoError(t, cl.LogoutAndDisconnect(t.Context()))
			}

			next := first
			if !tc.reusable {
				next, err = srv.State().
					CreatePreAuthKey(&uid, false, false, nil, tc.after)
				require.NoError(t, err)
			}

			hi := &tailcfg.Hostinfo{Hostname: cl.Name, BackendLogID: "servertest-agent"}
			require.NoError(t, cl.Relogin(t.Context(), next.Key, tc.force, hi))
			cl.WaitForUpdate(t, 10*time.Second)
			requireDeviceTags(t, srv, cl, id, tc.after...)
			require.Equal(t, 1, srv.State().ListNodes().Len())
			node := srv.State().ListNodes().At(0)
			assert.True(t, node.IsOnline().Get())
			assert.True(t, node.KeyExpiryDisabled())
			assert.False(t, node.Expiry().Valid())
			assert.True(t, cl.Netmap().SelfNode.KeyExpiry().IsZero())

			if len(tc.after) == 0 {
				assert.Equal(t, owner.ID, node.UserID().Get())
			}
		})
	}
}

func TestInteractiveTagChanges(t *testing.T) {
	t.Parallel()

	for _, ephemeral := range []bool{false, true} {
		name := "web"
		if ephemeral {
			name = "ephemeral_key"
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, owner := tagServer(t)
			approve := func(id string) error { return srv.ApproveAuth(t.Context(), id, owner.Name) }
			hi := &tailcfg.Hostinfo{
				Hostname:     "device",
				BackendLogID: "servertest-device",
			}

			opts := []servertest.ClientOption{servertest.WithUser(owner)}
			if ephemeral {
				uid := types.UserID(owner.ID)
				k, err := srv.State().
					CreatePreAuthKey(&uid, false, true, nil, []string{"tag:one"})
				require.NoError(t, err)

				opts = append(opts, servertest.WithAuthKey(k.Key))
			} else {
				hi.RequestTags = []string{"tag:one"}
				opts = append(
					opts,
					servertest.WithInteractiveLogin(approve),
					servertest.WithHostinfo(hi.Clone()),
				)
			}

			cl := servertest.NewClient(t, srv, "device", opts...)
			id := findNodeID(t, srv, cl.Name)
			requireDeviceTags(t, srv, cl, id, "tag:one")

			reauth := func(tags ...string) {
				t.Helper()

				hi.RequestTags = tags
				require.NoError(
					t,
					cl.Login(
						t.Context(),
						cl.Persist(),
						"",
						controlclient.LoginInteractive,
						hi.Clone(),
						approve,
					),
				)
				cl.WaitForUpdate(t, 10*time.Second)
				requireDeviceTags(t, srv, cl, id, tags...)
			}
			if !ephemeral {
				reauth("tag:one", "tag:two")
				reauth("tag:one")
			}

			reauth()

			node := srvNodeView(t, srv, id)
			assert.Equal(t, owner.ID, node.UserID().Get())
			assert.False(t, node.IsEphemeral())
			assert.False(t, node.AuthKeyID().Valid())
		})
	}
}

// A map request can update Hostinfo but cannot authorize a tag change.
func TestTagRequestsWithoutReauth(t *testing.T) {
	t.Parallel()

	for _, login := range []string{"key", "tagged", "web"} {
		t.Run(login, func(t *testing.T) {
			t.Parallel()
			srv, owner := tagServer(t)
			opts := []servertest.ClientOption{servertest.WithUser(owner)}

			var initial []string

			switch login {
			case "tagged":
				initial = []string{"tag:one"}
				opts = append(opts, servertest.WithTags(initial...))
			case "web":
				opts = append(
					opts,
					servertest.WithInteractiveLogin(
						func(id string) error { return srv.ApproveAuth(t.Context(), id, owner.Name) },
					),
				)
			}

			cl := servertest.NewClient(t, srv, "agent", opts...)
			id := findNodeID(t, srv, cl.Name)
			request := func(hostname string, requested, want []string) {
				t.Helper()
				hi := srvNodeView(t, srv, id).Hostinfo().AsStruct()
				hi.Hostname = hostname
				hi.RequestTags = requested
				cl.Direct().SetHostinfo(hi)
				require.NoError(t, cl.Direct().SendUpdate(t.Context()))
				require.Eventually(t, func() bool {
					node, ok := srv.State().GetNodeByID(id)
					return ok && node.Hostinfo().Hostname() == hostname
				}, 10*time.Second, 100*time.Millisecond)
				requireDeviceTags(t, srv, cl, id, want...)
			}
			request("add", []string{"tag:two"}, initial)

			admin := []string{"tag:one", "tag:two"}
			_, change, err := srv.State().SetNodeTags(id, admin)
			require.NoError(t, err)
			srv.App.Change(change)
			requireDeviceTags(t, srv, cl, id, admin...)
			request("reduce", []string{"tag:one"}, admin)
			request("clear", nil, admin)
		})
	}
}

// TestKeyTagsPartRestart: a device that joined while a part of its key's tags was
// taken, and still asks for that part, starts again with its tags; only a new login
// with the part is refused.
func TestKeyTagsPartRestart(t *testing.T) {
	t.Parallel()

	srv, owner := tagServer(t)
	uid := types.UserID(owner.ID)
	whole := []string{"tag:one", "tag:two"}
	pak, err := srv.State().CreatePreAuthKey(&uid, false, false, nil, whole)
	require.NoError(t, err)

	cl := servertest.NewClient(
		t,
		srv,
		"agent",
		servertest.WithUser(owner),
		servertest.WithAuthKey(pak.Key),
	)
	id := findNodeID(t, srv, cl.Name)
	requireDeviceTags(t, srv, cl, id, whole...)

	hi := srvNodeView(t, srv, id).Hostinfo().AsStruct()
	hi.RequestTags = []string{"tag:one"}

	require.NoError(t, cl.Restart(t.Context(), hi))
	require.NoError(t, cl.RestartWithKey(t.Context(), pak.Key, hi))
	requireDeviceTags(t, srv, cl, id, whole...)
	require.Equal(t, 1, srv.State().ListNodes().Len())

	next, err := srv.State().CreatePreAuthKey(&uid, false, false, nil, whole)
	require.NoError(t, err)
	require.ErrorContains(
		t,
		cl.Relogin(t.Context(), next.Key, true, hi),
		"requested tags [tag:one] are invalid or not permitted",
	)
	requireDeviceTags(t, srv, cl, id, whole...)
}
