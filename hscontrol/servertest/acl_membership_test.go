package servertest_test

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go4.org/netipx"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/wgengine/filter"
)

// Changing ports on each policy write keeps a stale map from passing (#2967).
func TestACLGroupMembershipChanges(t *testing.T) {
	t.Parallel()
	srv := servertest.NewServer(t)
	st := srv.State()
	alice := srv.CreateUser(t, "alice")
	bob := srv.CreateUser(t, "bob")
	carol := srv.CreateUser(t, "carol")
	policy := func(extra string, port uint16) {
		t.Helper()

		pol := fmt.Sprintf(
			`{
			"groups":{"group:team":["alice@","bob@"%s]},
			"acls":[{"action":"accept","src":["group:team"],"dst":["group:team:%d"]}]
		}`,
			extra,
			port,
		)
		_, changes, err := st.UpdatePolicy([]byte(pol))
		require.NoError(t, err)
		srv.App.Change(changes...)
	}
	policy(`,"unknown@"`, 80)

	a := servertest.NewClient(t, srv, "a", servertest.WithUser(alice))
	b := servertest.NewClient(t, srv, "b", servertest.WithUser(bob))
	c := servertest.NewClient(t, srv, "c", servertest.WithUser(carol))
	check := func(port uint16, others ...string) {
		t.Helper()
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			for _, cl := range []*servertest.TestClient{a, b} {
				nm := cl.Netmap()
				require.NotNil(ct, nm)
				assert.True(ct, hasDstPort(nm.PacketFilter, port))
			}

			assert.ElementsMatch(ct, append([]string{"b"}, others...), a.PeerNames())
			assert.ElementsMatch(ct, append([]string{"a"}, others...), b.PeerNames())
		}, 10*time.Second, 100*time.Millisecond)
	}
	check(80)
	policy("", 81)
	check(81)
	policy(`,"carol@","dave@"`, 82)
	check(82, "c")

	node := srvNodeView(t, srv, findNodeID(t, srv, c.Name))
	changes, err := st.DeleteNode(node)
	require.NoError(t, err)
	srv.App.Change(changes...)
	changes, err = st.DeleteUser(types.UserID(carol.ID))
	require.NoError(t, err)
	srv.App.Change(changes...)
	check(82)

	dave, change, err := st.CreateUser(types.User{Name: "dave"})
	require.NoError(t, err)
	srv.App.Change(change)
	servertest.NewClient(t, srv, "d", servertest.WithUser(dave))
	check(82, "d")
	policy(`,"carol@","dave@","unknown@"`, 83)
	check(83, "d")
}

// A tag change can revoke a port without removing the peer (#2389).
func TestACLTagPortChange(t *testing.T) {
	t.Parallel()
	srv := servertest.NewServer(t)
	alice := srv.CreateUser(t, "alice")
	bob := srv.CreateUser(t, "bob")
	_, err := srv.State().SetPolicy([]byte(`{
		"tagOwners":{"tag:web":["alice@"],"tag:ssh":["alice@"],"tag:hidden":["alice@"]},
		"acls":[
			{"action":"accept","src":["bob@"],"dst":["tag:web:80","tag:ssh:22"]}
		]
	}`))
	require.NoError(t, err)
	server := servertest.NewClient(
		t,
		srv,
		"server",
		servertest.WithUser(alice),
		servertest.WithTags("tag:web"),
	)
	viewer := servertest.NewClient(
		t,
		srv,
		"viewer",
		servertest.WithUser(bob),
	)
	id := findNodeID(t, srv, server.Name)
	check := func(tag string, allow, deny uint16) {
		t.Helper()
		server.WaitForCondition(
			t,
			"only current service allowed",
			10*time.Second,
			func(nm *netmap.NetworkMap) bool {
				return hasDstPort(nm.PacketFilter, allow) &&
					!hasDstPort(nm.PacketFilter, deny)
			},
		)
		viewer.WaitForCondition(
			t,
			"same peer with current tag",
			10*time.Second,
			func(nm *netmap.NetworkMap) bool {
				return len(nm.Peers) == 1 && nm.Peers[0].ID() == id.NodeID() &&
					slices.Equal(nm.Peers[0].Tags().AsSlice(), []string{tag})
			},
		)
	}
	check("tag:web", 80, 22)

	setTags := func(tags ...string) {
		t.Helper()

		_, change, err := srv.State().SetNodeTags(id, tags)
		require.NoError(t, err)
		srv.App.Change(change)
		requireDeviceTags(t, srv, server, id, tags...)
	}
	setTags("tag:ssh")
	check("tag:ssh", 22, 80)
	setTags("tag:hidden")
	viewer.WaitForPeerCount(t, 0, 10*time.Second)
	server.WaitForPeerCount(t, 0, 10*time.Second)
	setTags("tag:web")
	check("tag:web", 80, 22)
}

// Clients keep the same map streams through grants, revocations and re-grants.
func TestACLAutogroupChanges(t *testing.T) {
	t.Parallel()
	srv := servertest.NewServer(t, servertest.WithBatchDelay(10*time.Millisecond))
	alice := srv.CreateUser(t, "alice")
	bob := srv.CreateUser(t, "bob")
	policy := func(rules string) {
		t.Helper()

		pol := fmt.Sprintf(
			`{
			"groups":{"group:home":["alice@","bob@"]},
			"tagOwners":{"tag:router":["alice@"],"tag:other":["bob@"]},
			"acls":[%s]
		}`,
			rules,
		)
		_, changes, err := srv.State().UpdatePolicy([]byte(pol))
		require.NoError(t, err)
		srv.App.Change(changes...)
	}

	const all = `{"action":"accept","src":["*"],"dst":["*:*"]}`
	policy(all)

	clients := []*servertest.TestClient{
		servertest.NewClient(
			t,
			srv,
			"a",
			servertest.WithUser(alice),
		),
		servertest.NewClient(
			t,
			srv,
			"b",
			servertest.WithUser(alice),
		),
		servertest.NewClient(
			t,
			srv,
			"c",
			servertest.WithUser(bob),
		),
		servertest.NewClient(
			t,
			srv,
			"d",
			servertest.WithUser(bob),
		),
		servertest.NewClient(
			t,
			srv,
			"router",
			servertest.WithUser(alice),
			servertest.WithTags("tag:router"),
		),
		servertest.NewClient(
			t,
			srv,
			"other",
			servertest.WithUser(bob),
			servertest.WithTags("tag:other"),
		),
	}
	check := func(expected ...string) {
		t.Helper()
		require.Len(t, expected, len(clients))
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			for i, cl := range clients {
				assert.ElementsMatch(
					ct,
					strings.Fields(expected[i]),
					cl.PeerNames(),
					cl.Name,
				)
			}
		}, 10*time.Second, 50*time.Millisecond)
	}
	checkTCP := func(src, dst *servertest.TestClient, http, https filter.Response) {
		t.Helper()

		require.Equal(t, 2, src.Netmap().SelfNode.Addresses().Len())
		require.Equal(t, 2, dst.Netmap().SelfNode.Addresses().Len())

		rulesFor := localPacketFilter(t, dst)
		dst.WaitForCondition(
			t,
			src.Name+" to "+dst.Name,
			10*time.Second,
			func(nm *netmap.NetworkMap) bool {
				rules := rulesFor(nm)
				for i, p := range nm.SelfNode.Addresses().All() {
					from := src.Netmap().SelfNode.Addresses().At(i).Addr()
					if rules.CheckTCP(from, p.Addr(), 80) != http ||
						rules.CheckTCP(from, p.Addr(), 443) != https {
						return false
					}
				}

				return true
			},
		)
	}
	full := func() {
		t.Helper()
		check(
			"b c d router other",
			"a c d router other",
			"a b d router other",
			"a b c router other",
			"a b c d other",
			"a b c d router",
		)
	}
	full()
	checkTCP(clients[0], clients[2], filter.Accept, filter.Accept)

	for range 2 {
		policy(
			`{"action":"accept","src":["autogroup:member"],"dst":["autogroup:member:*"]}`,
		)
		check("b c d", "a c d", "a b d", "a b c", "", "")
		policy(
			`{"action":"accept","src":["autogroup:member"],"dst":["autogroup:self:*"]},
			{"action":"accept","src":["group:home"],"dst":["tag:router:*"]}`,
		)
		check("b router", "a router", "d router", "c router", "a b c d", "")
		policy(
			`{"action":"accept","src":["autogroup:tagged"],"dst":["autogroup:tagged:*"]}`,
		)
		// Own devices stay visible for file sharing even when TCP is denied.
		check("b", "a", "d", "c", "other", "router")
		checkTCP(clients[0], clients[1], filter.Drop, filter.Drop)
		checkTCP(clients[4], clients[5], filter.Accept, filter.Accept)
		policy(`{"action":"accept","src":["alice@"],"dst":["bob@:*"]}`)
		check("b c d", "a c d", "a b d", "a b c", "", "")
		checkTCP(clients[0], clients[2], filter.Accept, filter.Accept)
		checkTCP(clients[2], clients[0], filter.Drop, filter.Drop)
		policy(`{"action":"accept","src":["alice@"],"dst":["bob@:80"]}`)
		checkTCP(clients[0], clients[2], filter.Accept, filter.Drop)
		policy("")
		check("b", "a", "d", "c", "", "")
		checkTCP(clients[0], clients[2], filter.Drop, filter.Drop)
		policy(all)
		full()
	}
}

func localPacketFilter(
	t *testing.T,
	dst *servertest.TestClient,
) func(*netmap.NetworkMap) *filter.Filter {
	t.Helper()

	var ips netipx.IPSetBuilder
	for _, p := range dst.Netmap().SelfNode.Addresses().All() {
		ips.AddPrefix(p)
	}

	local, err := ips.IPSet()
	require.NoError(t, err)

	return func(nm *netmap.NetworkMap) *filter.Filter {
		return filter.New(nm.PacketFilter, nil, local, nil, nil, logger.Discard)
	}
}

func TestACLHostAddresses(t *testing.T) {
	t.Parallel()

	for _, family := range []string{"ipv4", "ipv6"} {
		t.Run(family, func(t *testing.T) {
			t.Parallel()

			h := servertest.NewHarness(
				t,
				3,
				servertest.WithServerOptions(
					servertest.WithBatchDelay(10*time.Millisecond),
				),
			)

			var ips [3]netip.Addr
			for i := range ips {
				for _, p := range h.Client(i).Netmap().SelfNode.Addresses().All() {
					if p.Addr().Is4() == (family == "ipv4") {
						ips[i] = p.Addr()
					}
				}

				require.True(t, ips[i].IsValid())
			}
			// Rows are sources, columns are destinations. Skip loopback.
			check := func(want [3][3]bool) {
				t.Helper()

				for i, dst := range ips {
					cl := h.Client(i)
					rulesFor := localPacketFilter(t, cl)
					require.EventuallyWithT(t, func(c *assert.CollectT) {
						rules := rulesFor(cl.Netmap())

						for j, src := range ips {
							if i == j {
								continue
							}

							verdict := filter.Drop
							if want[j][i] {
								verdict = filter.Accept
							}

							assert.Equalf(
								c,
								verdict,
								rules.CheckTCP(src, dst, 80),
								"%s to %s",
								src,
								dst,
							)
						}
					}, 10*time.Second, 50*time.Millisecond)
				}
			}
			hosts := fmt.Sprintf(
				`"hosts":{"one":%q,"two":%q,"three":%q}`,
				ips[0].String(),
				ips[1].String(),
				ips[2].String(),
			)

			const oneToTwo = `{"action":"accept","src":["one"],"dst":["two:*"]}`
			h.ChangePolicy(t, []byte(fmt.Sprintf(
				`{
				%s,
				"acls":[%s,{"action":"accept","src":["*"],"dst":["three:*"]}]
			}`,
				hosts,
				oneToTwo,
			)))
			check([3][3]bool{{false, true, true}, {false, false, true}, {}})
			h.ChangePolicy(t, []byte(fmt.Sprintf(`{%s,"acls":[%s]}`, hosts, oneToTwo)))
			check([3][3]bool{{false, true, false}, {}, {}})

			bits := 24
			if family == "ipv6" {
				bits = 64
			}

			subnet := netip.PrefixFrom(ips[0], bits).Masked()
			h.ChangePolicy(t, []byte(fmt.Sprintf(
				`{
				"hosts":{"network":%q},
				"acls":[{"action":"accept","src":["*"],"dst":["network:*"]}]
			}`,
				subnet.String(),
			)))
			check(
				[3][3]bool{
					{false, true, true},
					{true, false, true},
					{true, true, false},
				},
			)
			h.ChangePolicy(t, []byte(fmt.Sprintf(
				`{
				"acls":[{"action":"accept","src":["%s/%d"],"dst":["%s/%d:*"]}]
			}`,
				ips[0],
				ips[0].BitLen(),
				ips[1],
				ips[1].BitLen(),
			)))
			check([3][3]bool{{false, true, false}, {}, {}})
		})
	}
}
