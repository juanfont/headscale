package integration

import (
	"net/url"
	"strings"
	"testing"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/juanfont/headscale/integration/dockertestutil"
	"github.com/juanfont/headscale/integration/hsic"
	"github.com/juanfont/headscale/integration/integrationutil"
	"github.com/juanfont/headscale/integration/tsic"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The rules of device approval are held in memory by hscontrol/servertest.
// These tests hold only what a real tailscaled shows: its backend state, its
// peers, its traffic and its DNS.

var approvalOn = map[string]string{"HEADSCALE_NODE_DEVICE_APPROVAL": "true"}

// TestDeviceApprovalAuthKey joins a device with an ordinary auth key: it
// waits until it is approved, leaves the tailnet when it is unapproved, and
// comes back when it is approved again.
func TestDeviceApprovalAuthKey(t *testing.T) {
	IntegrationSkip(t)

	scenario, err := NewScenario(ScenarioSpec{})
	require.NoError(t, err)

	defer scenario.ShutdownAssertNoPanics(t)

	hs, err := scenario.Headscale(
		hsic.WithTestName("approval-authkey"),
		hsic.WithConfigEnv(approvalOn),
		// The relay refuses the device while it waits; it must still come up.
		hsic.WithConfigEnv(
			map[string]string{"HEADSCALE_DERP_SERVER_VERIFY_CLIENTS": "true"},
		),
	)
	require.NoError(t, err)

	// The latest release sees the oldest supported client come and go.
	observer := approvalDaemon(
		t,
		scenario,
		"observer",
		MustTestVersions[2],
	)
	dut := approvalDaemon(
		t,
		scenario,
		"subject",
		MustTestVersions[len(MustTestVersions)-1],
	)

	for _, user := range []string{"observer", "subject"} {
		_, err = scenario.CreateUser(user)
		require.NoError(t, err)
	}

	preapproved, err := hs.Execute(
		[]string{"headscale", "auth", "keys", "create", "observer", "--preapproved"},
	)
	require.NoError(
		t,
		err,
	)
	require.NoError(
		t,
		observer.Login(hs.GetEndpoint(), strings.TrimSpace(preapproved)),
	)
	require.NoError(
		t,
		observer.WaitForRunning(integrationutil.PeerSyncTimeout()),
	)

	ordinary, err := hs.Execute(
		[]string{"headscale", "auth", "keys", "create", "subject"},
	)
	require.NoError(t, err)

	// tailscale up does not return while the device waits.
	login := make(chan error, 1)
	go func() { login <- dut.Login(hs.GetEndpoint(), strings.TrimSpace(ordinary)) }()

	row := approvalNode(t, hs, dut.Hostname(), false)
	waitApprovalState(t, dut, "NeedsMachineAuth", 0)
	waitApprovalState(t, observer, "Running", 0)

	approve := []string{"headscale", "nodes", "approve", row.Id}
	unapprove := []string{"headscale", "nodes", "unapprove", row.Id, "--force"}

	_, err = hs.Execute(approve)
	require.NoError(t, err)
	require.NoError(t, <-login)

	waitApprovalState(t, dut, "Running", 1)
	waitApprovalState(t, observer, "Running", 1)

	dutIP := dut.MustIPv4().String()
	observerIP := observer.MustIPv4().String()
	fqdn := dut.MustFQDN()
	resolve := []string{"tailscale", "dns", "query", fqdn, "A"}

	approvalTCP(t, observer, dutIP, true)
	approvalTCP(t, dut, observerIP, true)
	assertCommandOutputContains(t, observer, resolve, dutIP)

	_, err = hs.Execute(unapprove)
	require.NoError(t, err)

	// The peer goes first: once it is out of the netmap, traffic that fails
	// fails for that reason, not because the path is slow to come up.
	waitApprovalState(t, observer, "Running", 0)
	waitApprovalState(t, dut, "NeedsMachineAuth", 0)
	approvalTCP(t, observer, dutIP, false)
	approvalTCP(t, dut, observerIP, false)
	assertCommandOutputContains(t, observer, resolve, "RCodeNameError")

	_, err = hs.Execute(approve)
	require.NoError(t, err)

	waitApprovalState(t, dut, "Running", 1)
	waitApprovalState(t, observer, "Running", 1)
	assertCommandOutputContains(t, observer, resolve, dutIP)
	approvalTCP(t, observer, fqdn, true)
	approvalTCP(t, dut, observerIP, true)

	// The device came back as the node it was.
	again := approvalNode(t, hs, dut.Hostname(), true)
	require.Equal(t, row.Id, again.Id)
	require.Equal(t, row.NodeKey, again.NodeKey)
	require.Equal(t, row.Addresses, again.Addresses)
}

// TestDeviceApprovalOIDC logs a device in through OIDC: the user is told to
// ask an administrator, and the device waits until it is approved.
func TestDeviceApprovalOIDC(t *testing.T) {
	IntegrationSkip(t)

	scenario, err := NewScenario(ScenarioSpec{
		OIDCUsers: []mockoidc.MockUser{oidcMockUser("approver", true)},
	})
	require.NoError(t, err)

	defer scenario.ShutdownAssertNoPanics(t)

	hs, err := scenario.Headscale(
		hsic.WithTestName("approval-oidc"),
		hsic.WithConfigEnv(approvalOn),
		hsic.WithConfigEnv(map[string]string{
			"HEADSCALE_OIDC_ISSUER":        scenario.mockOIDC.Issuer(),
			"HEADSCALE_OIDC_CLIENT_ID":     scenario.mockOIDC.ClientID(),
			"CREDENTIALS_DIRECTORY_TEST":   "/tmp",
			"HEADSCALE_OIDC_CLIENT_SECRET": oidcClientFileRef,
		}),
		hsic.WithFileInContainer(
			"/tmp/hs_client_oidc_secret",
			[]byte(scenario.mockOIDC.ClientSecret()),
		),
	)
	require.NoError(t, err)

	dut := approvalDaemon(t, scenario, "subject", MustTestVersions[2])
	loginURL, err := dut.LoginWithURL(hs.GetEndpoint())
	require.NoError(t, err)

	body, err := doLoginURL(dut.Hostname(), loginURL)
	require.NoError(t, err)

	row := approvalNode(t, hs, dut.Hostname(), false)
	require.Contains(t, dockertestutil.Redact(body), "Contact your administrator")
	require.Contains(t, dockertestutil.Redact(body), row.Name)

	waitApprovalState(t, dut, "NeedsMachineAuth", 0)

	_, err = hs.Execute([]string{"headscale", "nodes", "approve", row.Id})
	require.NoError(t, err)
	require.NoError(t, dut.WaitForRunning(integrationutil.PeerSyncTimeout()))
}

// approvalDaemon starts a tailscaled that is not logged in.
func approvalDaemon(t *testing.T, s *Scenario, user, version string) TailscaleClient {
	t.Helper()
	s.GetOrCreateUser(user)

	require.NoError(t, s.CreateTailscaleNodesInUser(
		user,
		version,
		1,
		tsic.WithNetwork(s.networks[s.testDefaultNetwork]),
		tsic.WithWebserver(80),
		tsic.WithDockerWorkdir("/"),
		tsic.WithPackages("curl"),
	))

	clients, err := s.ListTailscaleClients(user)
	require.NoError(t, err)
	require.Len(t, clients, 1)
	t.Logf("%s runs %s", user, clients[0].Version())

	return clients[0]
}

// approvalNode waits for the node of hostname to be approved, or not.
func approvalNode(
	t *testing.T,
	hs ControlServer,
	hostname string,
	approved bool,
) *clientv0.Node {
	t.Helper()

	var row *clientv0.Node

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := hs.NodesByName()
		if assert.NoError(c, err) {
			if row = nodes[hostname]; assert.NotNil(c, row) {
				assert.Equal(c, approved, row.Approved)
			}
		}
	}, integrationutil.PeerSyncTimeout(), integrationutil.FastPoll, "%s approved=%t", hostname, approved)

	return row
}

// waitApprovalState waits for the backend state and the number of peers the
// client reports in tailscale status.
func waitApprovalState(t *testing.T, client TailscaleClient, backend string, peers int) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		status, err := client.Status()
		if !assert.NoError(c, err) {
			return
		}

		assert.Equal(c, backend, status.BackendState)
		assert.Len(c, status.Peer, peers)

		if backend == "NeedsMachineAuth" {
			// The device is registered: it is not asked to log in again.
			assert.Empty(c, status.AuthURL)
		}
	}, integrationutil.PeerSyncTimeout(), integrationutil.FastPoll, "%s is %s with %d peers", client.Hostname(), backend, peers)
}

// approvalTCP fetches a file from the web server of host. A refusal proves
// little alone, as the first failed attempt satisfies it: call it only after
// waitApprovalState has seen the peer leave.
func approvalTCP(t *testing.T, client TailscaleClient, host string, allowed bool) {
	t.Helper()

	u := (&url.URL{Scheme: "http", Host: host, Path: "/etc/hostname"}).String()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		body, err := client.CurlFailFast(u)
		if allowed {
			assert.NoError(c, err)
			assert.NotEmpty(c, strings.TrimSpace(body))
		} else {
			assert.Error(c, err)
		}
	}, integrationutil.PeerSyncTimeout(), integrationutil.FastPoll, "%s to %s allowed=%t", client.Hostname(), host, allowed)
}
