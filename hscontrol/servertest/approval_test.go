package servertest_test

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/types/netmap"
)

// TestDeviceApprovalLiveMap holds a pending node to a map that reaches
// nothing, and every decision to the streams already open: neither the node
// nor its peer reconnects.
func TestDeviceApprovalLiveMap(t *testing.T) {
	srv := servertest.NewServer(t, servertest.WithDNSResolvers("1.1.1.1"))
	user := srv.CreateUser(t, "approval")
	c := v0Client(t, srv)
	ctx := t.Context()

	// SSH among a user's own devices gives an approved node an SSH policy to lose.
	_, err := srv.State().SetPolicy([]byte(`{
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
		"ssh": [{
			"action": "accept", "src": ["autogroup:member"],
			"dst": ["autogroup:self"], "users": ["autogroup:nonroot"]
		}]
	}`))
	require.NoError(t, err)

	srv.State().SetDeviceApprovalForTesting(true)

	preapproved, err := c.CreateAuthKeyWithResponse(ctx, clientv0.CreateAuthKeyBody{
		UserId:      new(user.StringID()),
		Expiry:      new(time.Now().Add(time.Hour)),
		Preapproved: new(true),
	})
	require.NoError(t, err)
	require.Equal(
		t,
		http.StatusCreated,
		preapproved.StatusCode(),
		"%s",
		preapproved.Body,
	)

	observer := servertest.NewClient(
		t,
		srv,
		"observer",
		servertest.WithUser(user),
		servertest.WithAuthKey(preapproved.JSON201.Key),
	)
	subject := servertest.NewClient(
		t,
		srv,
		"subject",
		servertest.WithUser(user),
		servertest.WithAuthKey(srv.CreatePreAuthKey(t, types.UserID(user.ID))),
	)

	id := strconv.FormatInt(int64(subject.Netmap().SelfNode.ID()), 10)

	requireMaps := func(t *testing.T, approved bool) {
		t.Helper()

		peers := 0
		if approved {
			peers = 1
		}

		subject.WaitForCondition(t, "the subject's own map", 10*time.Second,
			func(nm *netmap.NetworkMap) bool {
				ssh := nm.SSHPolicy != nil && len(nm.SSHPolicy.Rules) > 0

				return nm.SelfNode.Valid() &&
					nm.SelfNode.MachineAuthorized() == approved &&
					len(nm.Peers) == peers &&
					(len(nm.PacketFilter) > 0) == approved &&
					(len(nm.DNS.Resolvers) > 0) == approved &&
					ssh == approved
			})
		observer.WaitForCondition(t, "the observer's peers", 10*time.Second,
			func(nm *netmap.NetworkMap) bool {
				return nm.SelfNode.MachineAuthorized() && len(nm.Peers) == peers
			})
	}

	requireMaps(t, false)

	for _, approved := range []bool{true, false, true} {
		resp, err := c.SetNodeApprovalWithResponse(
			ctx,
			id,
			nil,
			clientv0.SetNodeApprovalBody{Approved: approved},
		)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode(), "%s", resp.Body)

		requireMaps(t, approved)
	}

	// Nothing above arrived by reconnecting.
	for _, cl := range []*servertest.TestClient{observer, subject} {
		streams, _ := cl.Stream()
		require.Equal(t, 1, streams, cl.Name)
	}
}

// TestDeviceApprovalAtRegistration holds each way to register to what it
// decides while approval is on: an administrator's own registration and a
// pre-approved key approve the device, an ordinary key leaves it waiting.
func TestDeviceApprovalAtRegistration(t *testing.T) {
	srv := servertest.NewServer(t)
	user := srv.CreateUser(t, "approval")
	c := v0Client(t, srv)

	srv.State().SetDeviceApprovalForTesting(true)

	key := func(preapproved bool) servertest.ClientOption {
		created, err := c.CreateAuthKeyWithResponse(
			t.Context(),
			clientv0.CreateAuthKeyBody{
				UserId:      new(user.StringID()),
				Expiry:      new(time.Now().Add(time.Hour)),
				Preapproved: new(preapproved),
			},
		)
		require.NoError(t, err)
		require.Equal(t, http.StatusCreated, created.StatusCode(), "%s", created.Body)
		require.Equal(t, preapproved, created.JSON201.Preapproved)

		return servertest.WithAuthKey(created.JSON201.Key)
	}

	// A connected peer learns of each approved device as it joins, and of
	// none that waits.
	observer := servertest.NewClient(
		t,
		srv,
		"observer",
		servertest.WithUser(user),
		key(true),
	)
	approved := 0

	for _, tt := range []struct {
		name     string
		register servertest.ClientOption
		want     bool
	}{
		{
			"ordinary-key",
			key(false),
			false,
		},
		{
			"preapproved-key",
			key(true),
			true,
		},
		{
			"v0-register",
			servertest.WithInteractiveLogin(func(id string) error {
				reg, err := c.RegisterAuthRequestWithResponse(
					t.Context(),
					id,
					clientv0.RegisterAuthRequestJSONRequestBody{UserId: user.StringID()},
				)
				require.NoError(t, err)
				require.Equal(t, http.StatusCreated, reg.StatusCode(), "%s", reg.Body)
				require.True(t, reg.JSON201.Approved)

				return nil
			}),
			true,
		},
		{
			"v1-register",
			servertest.WithInteractiveLogin(func(id string) error {
				return srv.ApproveAuth(t.Context(), id, user.Name)
			}),
			true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cl := servertest.NewClient(
				t,
				srv,
				tt.name,
				servertest.WithUser(user),
				tt.register,
			)
			self := cl.Netmap().SelfNode
			require.Equal(t, tt.want, self.MachineAuthorized())

			node, err := c.GetNodeWithResponse(
				t.Context(),
				strconv.FormatInt(int64(self.ID()), 10),
			)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, node.StatusCode(), "%s", node.Body)
			require.Equal(t, tt.want, node.JSON200.Approved)

			// Each approved device sees the observer and those before it.
			peers := 0

			if tt.want {
				approved++
				peers = approved
			}

			cl.WaitForCondition(t, "the device's peers", 10*time.Second,
				func(nm *netmap.NetworkMap) bool { return len(nm.Peers) == peers })
			observer.WaitForCondition(t, "the observer's peers", 10*time.Second,
				func(nm *netmap.NetworkMap) bool { return len(nm.Peers) == approved })
		})
	}
}

// TestDeviceApprovalLogout holds that a logout and a new login keep the
// decision of the device: one that waits still waits, an approved one is
// still approved, and both keep their node.
func TestDeviceApprovalLogout(t *testing.T) {
	srv := servertest.NewServer(t)
	user := srv.CreateUser(t, "approval")

	srv.State().SetDeviceApprovalForTesting(true)

	for _, approved := range []bool{false, true} {
		t.Run(strconv.FormatBool(approved), func(t *testing.T) {
			cl := servertest.NewClient(
				t,
				srv,
				"device-"+strconv.FormatBool(approved),
				servertest.WithUser(user),
				servertest.WithAuthKey(srv.CreatePreAuthKey(t, types.UserID(user.ID))),
			)
			self := cl.Netmap().SelfNode.ID()
			//nolint:gosec // a node ID is positive
			id := types.NodeID(self)

			if approved {
				_, c, err := srv.State().SetNodeApproval(id, "", true)
				require.NoError(t, err)
				srv.App.Change(c)
			}

			authorized := func(nm *netmap.NetworkMap) bool {
				return nm.SelfNode.Valid() &&
					nm.SelfNode.ID() == self &&
					nm.SelfNode.MachineAuthorized() == approved
			}
			cl.WaitForCondition(
				t,
				"the decision before the logout",
				10*time.Second,
				authorized,
			)

			require.NoError(t, cl.LogoutAndDisconnect(t.Context()))

			nv, ok := srv.State().GetNodeByID(id)
			require.True(t, ok)
			require.True(t, nv.IsExpired(), "a logout expires the node")
			require.Equal(t, approved, nv.Approved(), "a logout keeps the decision")

			require.NoError(t, cl.ReloginAndPoll(t.Context()))
			cl.WaitForCondition(
				t,
				"the decision after the login",
				10*time.Second,
				authorized,
			)
		})
	}
}

// TestDeviceApprovalFilterSources holds the observer's packet filter to the
// approved devices: a device that waits is no source in it until approved.
func TestDeviceApprovalFilterSources(t *testing.T) {
	srv := servertest.NewServer(t)
	user := srv.CreateUser(t, "approval")
	c := v0Client(t, srv)

	_, err := srv.State().SetPolicy([]byte(`{
		"acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["*:*"]}]
	}`))
	require.NoError(t, err)

	srv.State().SetDeviceApprovalForTesting(true)

	created, err := c.CreateAuthKeyWithResponse(
		t.Context(),
		clientv0.CreateAuthKeyBody{
			UserId:      new(user.StringID()),
			Expiry:      new(time.Now().Add(time.Hour)),
			Preapproved: new(true),
		},
	)
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, created.StatusCode(), "%s", created.Body)

	observer := servertest.NewClient(
		t,
		srv,
		"observer",
		servertest.WithUser(user),
		servertest.WithAuthKey(created.JSON201.Key),
	)
	subject := servertest.NewClient(
		t,
		srv,
		"subject",
		servertest.WithUser(user),
		servertest.WithAuthKey(srv.CreatePreAuthKey(t, types.UserID(user.ID))),
	)
	addr := subject.Netmap().SelfNode.Addresses().At(0).Addr()
	id := strconv.FormatInt(int64(subject.Netmap().SelfNode.ID()), 10)

	requireSource := func(t *testing.T, want bool) {
		t.Helper()

		observer.WaitForCondition(t, "the observer's filter sources", 10*time.Second,
			func(nm *netmap.NetworkMap) bool {
				source := false

				for _, m := range nm.PacketFilter {
					for _, p := range m.Srcs {
						source = source || p.Contains(addr)
					}
				}

				return nm.SelfNode.MachineAuthorized() && source == want
			})
	}

	requireSource(t, false)

	for _, approved := range []bool{true, false} {
		resp, err := c.SetNodeApprovalWithResponse(
			t.Context(),
			id,
			nil,
			clientv0.SetNodeApprovalBody{Approved: approved},
		)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode(), "%s", resp.Body)

		requireSource(t, approved)
	}
}
