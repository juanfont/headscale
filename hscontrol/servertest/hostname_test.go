package servertest_test

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/util/dnsname"
)

func TestUpdateHostnameFromClient(t *testing.T) {
	t.Parallel()
	h := servertest.NewHarness(
		t,
		2,
		servertest.WithServerOptions(servertest.WithMagicDNS("mesh.test")),
	)
	device, observer := h.Client(0), h.Client(1)
	id := findNodeID(t, h.Server, device.Name)
	hi := srvNodeView(t, h.Server, id).Hostinfo().AsStruct()
	send := func(host string) {
		t.Helper()

		hi.Hostname = host
		device.Direct().SetHostinfo(hi.Clone())
		require.NoError(t, device.Direct().SendUpdate(t.Context()))
	}
	check := func(given string) {
		t.Helper()
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			node, ok := h.Server.State().GetNodeByID(id)
			require.True(c, ok)
			assert.Equal(c, hi.Hostname, node.Hostname())
			assert.Equal(c, given, node.GivenName())

			peer, ok := observer.PeerByName(hi.Hostname)
			require.True(c, ok)

			for _, view := range []tailcfg.NodeView{device.Netmap().SelfNode, peer} {
				assert.Equal(c, id.NodeID(), view.ID())
				assert.Equal(c, hi.Hostname, view.Hostinfo().Hostname())
				assert.Equal(c, given+".mesh.test.", view.Name())
			}
		}, 10*time.Second, 100*time.Millisecond)
	}

	for _, host := range []string{"Joe's Mac mini", "Test@Host", "mail.server"} {
		send(host)
		check(dnsname.SanitizeHostname(host))
	}

	_, change, err := h.Server.State().RenameNode(id, "chosen")
	require.NoError(t, err)
	h.Server.App.Change(change)
	check("chosen")
	send("mail.serverNEW")
	check("chosen")
}
