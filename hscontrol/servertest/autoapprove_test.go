package servertest_test

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
)

func TestAutoApproveMultiNetwork(t *testing.T) {
	t.Parallel()

	for _, login := range []string{"key", "web"} {
		for _, approver := range []string{"router@", "group:routers", "tag:router"} {
			for _, atLogin := range []bool{false, true} {
				t.Run(
					fmt.Sprintf("%s/%s/at_login=%t", login, approver, atLogin),
					func(t *testing.T) {
						t.Parallel()
						testAutoApprove(t, login, approver, atLogin)
					},
				)
			}
		}
	}
}

func testAutoApprove(t *testing.T, login, approver string, atLogin bool) {
	t.Helper()
	srv := servertest.NewServer(
		t,
		servertest.WithBatchDelay(10*time.Millisecond),
		servertest.WithNodeStoreBatchTimeout(5*time.Millisecond),
	)
	st := srv.State()
	user := srv.CreateUser(t, "router")
	policy := func(enabled bool) {
		t.Helper()

		routes := "{}"
		if enabled {
			routes = fmt.Sprintf(`{"10.42.0.0/16":[%q]}`, approver)
		}

		pol := fmt.Sprintf(
			`{
			"groups":{"group:routers":["router@"]},
			"tagOwners":{"tag:router":["router@"]},
			"autoApprovers":{"routes":%s,"exitNode":[%q]},
			"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]
		}`,
			routes,
			approver,
		)
		_, changes, err := st.UpdatePolicy([]byte(pol))
		require.NoError(t, err)
		srv.App.Change(changes...)
	}
	policy(true)

	viewer := servertest.NewClient(t, srv, "viewer")
	parent := []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")}
	child := []netip.Prefix{netip.MustParsePrefix("10.42.7.0/24")}
	outside := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24")}
	exit := []netip.Prefix{tsaddr.AllIPv4(), tsaddr.AllIPv6()}

	hi := &tailcfg.Hostinfo{Hostname: "gateway", BackendLogID: "servertest-gateway"}
	if atLogin {
		hi.RoutableIPs = parent
	}

	opts := []servertest.ClientOption{servertest.WithUser(user)}
	if login == "web" {
		opts = append(
			opts,
			servertest.WithInteractiveLogin(
				func(id string) error { return srv.ApproveAuth(t.Context(), id, user.Name) },
			),
		)

		if approver == "tag:router" {
			hi.RequestTags = []string{approver}
		}
	} else if approver == "tag:router" {
		opts = append(opts, servertest.WithTags(approver))
	}

	router := servertest.NewClient(
		t,
		srv,
		"gateway",
		append(opts, servertest.WithHostinfo(hi.Clone()))...)
	id := findNodeID(t, srv, router.Name)
	router.WaitForPeerCount(t, 1, 10*time.Second)

	announce := func(routes []netip.Prefix) {
		t.Helper()

		hi.RoutableIPs = routes
		router.Direct().SetHostinfo(hi.Clone())
		require.NoError(t, router.Direct().SendUpdate(t.Context()))
	}
	check := func(want []netip.Prefix) {
		t.Helper()
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			node, ok := st.GetNodeByID(id)
			require.True(c, ok)
			assert.ElementsMatch(c, hi.RoutableIPs, node.AnnouncedRoutes().AsSlice())
			assert.ElementsMatch(c, want, node.AllApprovedRoutes())

			peer, ok := viewer.PeerByName(router.Name)
			require.True(c, ok)
			assert.ElementsMatch(
				c,
				slices.Concat(peer.Addresses().AsSlice(), want),
				peer.AllowedIPs().AsSlice(),
			)
		}, 10*time.Second, 50*time.Millisecond)
	}

	if !atLogin {
		announce(parent)
	}

	check(parent)
	policy(false)
	check(parent)

	_, change, err := st.SetApprovedRoutes(id, nil)
	require.NoError(t, err)
	srv.App.Change(change)
	check(nil)
	// Restoring policy alone should not override an explicit revocation.
	policy(true)
	check(nil)
	announce(nil)
	check(nil)

	announce(parent)
	check(parent)
	announce(child)
	check(child)
	announce(outside)
	check(nil)
	announce(exit)
	check(exit)
}
