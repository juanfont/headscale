package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/integration/hsic"
	"github.com/juanfont/headscale/integration/integrationutil"
	"github.com/juanfont/headscale/integration/tsic"
	"github.com/rs/zerolog/log"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/cmpver"
	"tailscale.com/util/dnsname"
)

func TestPingAllByIP(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: len(MustTestVersions),
		Users:        []string{"user1", "user2"},
		MaxWait:      dockertestMaxWait(),
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithTestName("pingallbyip"),
		// All other tests use the default sequential allocation.
		// This test uses random allocation to ensure it does not
		// break basic connectivity.
		hsic.WithIPAllocationStrategy(types.IPAllocationStrategyRandom),
	)
	requireNoErrHeadscaleEnv(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	allIps, err := scenario.ListTailscaleClientsIPs()
	requireNoErrListClientIPs(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	hs, err := scenario.Headscale()
	require.NoError(t, err)

	// Extract node IDs for validation
	expectedNodes := make([]types.NodeID, 0, len(allClients))
	for _, client := range allClients {
		status := client.MustStatus()
		nodeID, err := strconv.ParseUint(string(status.Self.ID), 10, 64)
		require.NoError(t, err, "failed to parse node ID")
		expectedNodes = append(expectedNodes, types.NodeID(nodeID))
	}
	requireAllClientsOnline(t, hs, expectedNodes, true, "all clients should be online across all systems", integrationutil.ScaledTimeout(30*time.Second))

	// assertClientsState(t, allClients)

	allAddrs := lo.Map(allIps, func(x netip.Addr, index int) string {
		return x.String()
	})

	// Get headscale instance for batcher debug check
	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	// Test our DebugBatcher functionality
	t.Logf("Testing DebugBatcher functionality...")
	requireAllClientsOnline(t, headscale, expectedNodes, true, "all clients should be connected to the batcher", integrationutil.ScaledTimeout(30*time.Second))

	assertPingAll(t, allClients, allAddrs)
}

func TestPingAllByIPPublicDERP(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: len(MustTestVersions),
		Users:        []string{"user1", "user2"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithTestName("pingallbyippubderp"),
		// Explicitly use public DERP relays instead of the embedded
		// DERP server to verify connectivity through Tailscale's
		// infrastructure. TLS is disabled because the headscale
		// server does not need to terminate TLS for this test.
		hsic.WithPublicDERP(),
		hsic.WithoutTLS(),
	)
	requireNoErrHeadscaleEnv(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	allIps, err := scenario.ListTailscaleClientsIPs()
	requireNoErrListClientIPs(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	// assertClientsState(t, allClients)

	allAddrs := lo.Map(allIps, func(x netip.Addr, index int) string {
		return x.String()
	})

	assertPingAll(t, allClients, allAddrs)
}

func TestEphemeral(t *testing.T) {
	testEphemeralWithOptions(t, hsic.WithTestName("ephemeral"))
}

// TestEphemeralInAlternateTimezone verifies that ephemeral node
// expiry works correctly when the server runs in a non-UTC timezone.
func TestEphemeralInAlternateTimezone(t *testing.T) {
	testEphemeralWithOptions(
		t,
		hsic.WithTestName("ephemeral-tz"),
		hsic.WithTimezone("America/Los_Angeles"),
	)
}

func testEphemeralWithOptions(t *testing.T, opts ...hsic.Option) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: len(MustTestVersions),
		Users:        []string{"user1", "user2"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	headscale, err := scenario.Headscale(opts...)
	requireNoErrHeadscaleEnv(t, err)

	for _, userName := range spec.Users {
		user, err := scenario.CreateUser(userName)
		if err != nil {
			t.Fatalf("failed to create user %s: %s", userName, err)
		}

		err = scenario.CreateTailscaleNodesInUser(userName, "all", spec.NodesPerUser, tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]))
		if err != nil {
			t.Fatalf("failed to create tailscale nodes in user %s: %s", userName, err)
		}

		key, err := scenario.CreatePreAuthKey(mustParseID(user.Id), true, true)
		if err != nil {
			t.Fatalf("failed to create pre-auth key for user %s: %s", userName, err)
		}

		err = scenario.RunTailscaleUp(userName, headscale.GetEndpoint(), key.Key)
		if err != nil {
			t.Fatalf("failed to run tailscale up for user %s: %s", userName, err)
		}
	}

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	allIps, err := scenario.ListTailscaleClientsIPs()
	requireNoErrListClientIPs(t, err)

	allAddrs := lo.Map(allIps, func(x netip.Addr, index int) string {
		return x.String()
	})

	assertPingAll(t, allClients, allAddrs)

	for _, client := range allClients {
		err := client.Logout()
		if err != nil {
			t.Fatalf("failed to logout client %s: %s", client.Hostname(), err)
		}
	}

	err = scenario.WaitForTailscaleLogout()
	requireNoErrLogout(t, err)

	t.Logf("all clients logged out")

	assert.EventuallyWithT(t, func(ct *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(ct, err)
		assert.Len(ct, nodes, 0, "All ephemeral nodes should be cleaned up after logout")
	}, integrationutil.StatusReadyTimeout, 2*time.Second)
}

// TestEphemeral2006DeletedTooQuickly verifies that ephemeral nodes are not
// deleted by accident if they are still online and active.
func TestEphemeral2006DeletedTooQuickly(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: len(MustTestVersions),
		Users:        []string{"user1", "user2"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	headscale, err := scenario.Headscale(
		hsic.WithTestName("ephemeral2006"),
		hsic.WithConfigEnv(map[string]string{
			"HEADSCALE_NODE_EPHEMERAL_INACTIVITY_TIMEOUT": "1m6s",
		}),
	)
	requireNoErrHeadscaleEnv(t, err)

	for _, userName := range spec.Users {
		user, err := scenario.CreateUser(userName)
		if err != nil {
			t.Fatalf("failed to create user %s: %s", userName, err)
		}

		err = scenario.CreateTailscaleNodesInUser(userName, "all", spec.NodesPerUser, tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]))
		if err != nil {
			t.Fatalf("failed to create tailscale nodes in user %s: %s", userName, err)
		}

		key, err := scenario.CreatePreAuthKey(mustParseID(user.Id), true, true)
		if err != nil {
			t.Fatalf("failed to create pre-auth key for user %s: %s", userName, err)
		}

		err = scenario.RunTailscaleUp(userName, headscale.GetEndpoint(), key.Key)
		if err != nil {
			t.Fatalf("failed to run tailscale up for user %s: %s", userName, err)
		}
	}

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	allIps, err := scenario.ListTailscaleClientsIPs()
	requireNoErrListClientIPs(t, err)

	allAddrs := lo.Map(allIps, func(x netip.Addr, index int) string {
		return x.String()
	})

	// All ephemeral nodes should be online and reachable.
	assertPingAll(t, allClients, allAddrs)

	// Take down all clients, this should start an expiry timer for each.
	for _, client := range allClients {
		err := client.Down()
		if err != nil {
			t.Fatalf("failed to take down client %s: %s", client.Hostname(), err)
		}
	}

	// Wait a bit and bring up the clients again before the expiry
	// time of the ephemeral nodes.
	// Nodes should be able to reconnect and work fine.
	for _, client := range allClients {
		err := client.Up()
		if err != nil {
			t.Fatalf("failed to take down client %s: %s", client.Hostname(), err)
		}
	}

	// Wait for clients to sync and be able to ping each other after reconnection
	assert.EventuallyWithT(t, func(ct *assert.CollectT) {
		err = scenario.WaitForTailscaleSync()
		assert.NoError(ct, err)

		assertPingAllWithCollect(ct, allClients, allAddrs)
	}, integrationutil.HAConvergeTimeout, 2*time.Second)

	// Take down all clients, this should start an expiry timer for each.
	for _, client := range allClients {
		err := client.Down()
		if err != nil {
			t.Fatalf("failed to take down client %s: %s", client.Hostname(), err)
		}
	}

	// This time wait for all of the nodes to expire and check that they are no longer
	// registered.
	assert.EventuallyWithT(t, func(ct *assert.CollectT) {
		for _, userName := range spec.Users {
			nodes, err := headscale.ListNodes(userName)
			assert.NoError(ct, err)
			assert.Len(ct, nodes, 0, "Ephemeral nodes should be expired and removed for user %s", userName)
		}
	}, integrationutil.ScaledTimeout(4*time.Minute), 10*time.Second)

	for _, userName := range spec.Users {
		nodes, err := headscale.ListNodes(userName)
		if err != nil {
			log.Error().
				Err(err).
				Str("user", userName).
				Msg("Error listing nodes in user")

			return
		}

		if len(nodes) != 0 {
			t.Fatalf("expected no nodes, got %d in user %s", len(nodes), userName)
		}
	}
}

func TestPingAllByHostname(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: len(MustTestVersions),
		Users:        []string{"user1", "user2"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv([]tsic.Option{}, hsic.WithTestName("pingallbyname"))
	requireNoErrHeadscaleEnv(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	// assertClientsState(t, allClients)

	allHostnames, err := scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	assertPingAll(t, allClients, allHostnames)
}

// TestCurlMixedCapVer moves TCP between every pair of versions in
// [MustTestVersions]. A client picks per-peer features, such as the hybrid
// WireGuard handshake, from the peer's capability version; a peer that is
// handed the wrong one never completes a session.
// Curl, not tailscale ping: disco pings succeed without a WireGuard session.
func TestCurlMixedCapVer(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: len(MustTestVersions),
		Users:        []string{"user1"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)

	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{
			// Released images ship without curl.
			tsic.WithPackages("curl"),
			tsic.WithWebserver(80),
		},
		hsic.WithTestName("curlmixedcapver"),
	)
	requireNoErrHeadscaleEnv(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	for _, client := range allClients {
		for _, peer := range allClients {
			if client == peer {
				continue
			}

			url := fmt.Sprintf("http://%s/etc/hostname", peer.MustIPv4())
			msg := fmt.Sprintf("%s (%s) -> %s (%s)", client.Hostname(), client.Version(), peer.Hostname(), peer.Version())

			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				assertCurlSuccessWithCollect(c, client, url, msg)
			}, integrationutil.ScaledTimeout(30*time.Second), time.Second, msg)
		}
	}
}

// If subtests are parallel, then they will start before setup is run.
// This might mean we approach setup slightly wrong, but for now, ignore
// the linter
// nolint:tparallel
// TestTaildrop tests the Taildrop file sharing functionality across multiple scenarios:
// 1. Same-user transfers: Nodes owned by the same user can send files to each other
// 2. Cross-user transfers: Nodes owned by different users cannot send files to each other
// 3. Tagged device transfers: Tagged devices cannot send nor receive files
//
// Each user gets len(MustTestVersions) nodes to ensure compatibility across all supported versions.
func TestTaildrop(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: 0, // We'll create nodes manually to control tags
		Users:        []string{"user1", "user2"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	// Every node may reach every other, as with no policy; a key for tags
	// needs tags the policy names.
	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithTestName("taildrop"),
		hsic.WithACLPolicy(&policyv2.Policy{
			ACLs: []policyv2.ACL{{
				Action:       "accept",
				Sources:      []policyv2.Alias{wildcard()},
				Destinations: []policyv2.AliasWithPorts{aliasWithPorts(wildcard(), tailcfg.PortRangeAny)},
			}},
			TagOwners: policyv2.TagOwners{policyv2.Tag("tag:server"): policyv2.Owners{usernameOwner("user1@")}},
		}),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	networks := scenario.Networks()
	require.NotEmpty(t, networks, "scenario should have at least one network")
	network := networks[0]

	// Create untagged nodes for user1 using all test versions
	user1Key, err := scenario.CreatePreAuthKey(mustParseID(userMap["user1"].Id), true, false)
	require.NoError(t, err)

	var user1Clients []TailscaleClient
	for i, version := range MustTestVersions {
		t.Logf("Creating user1 client %d with version %s", i, version)
		client, err := scenario.CreateTailscaleNode(
			version,
			tsic.WithNetwork(network),
		)
		require.NoError(t, err)

		err = client.Login(headscale.GetEndpoint(), user1Key.Key)
		require.NoError(t, err)

		err = client.WaitForRunning(integrationutil.PeerSyncTimeout())
		require.NoError(t, err)

		user1Clients = append(user1Clients, client)
		scenario.GetOrCreateUser("user1").Clients[client.Hostname()] = client
	}

	// Create untagged nodes for user2 using all test versions
	user2Key, err := scenario.CreatePreAuthKey(mustParseID(userMap["user2"].Id), true, false)
	require.NoError(t, err)

	var user2Clients []TailscaleClient
	for i, version := range MustTestVersions {
		t.Logf("Creating user2 client %d with version %s", i, version)
		client, err := scenario.CreateTailscaleNode(
			version,
			tsic.WithNetwork(network),
		)
		require.NoError(t, err)

		err = client.Login(headscale.GetEndpoint(), user2Key.Key)
		require.NoError(t, err)

		err = client.WaitForRunning(integrationutil.PeerSyncTimeout())
		require.NoError(t, err)

		user2Clients = append(user2Clients, client)
		scenario.GetOrCreateUser("user2").Clients[client.Hostname()] = client
	}

	// Create a tagged device (tags-as-identity: tags come from PreAuthKey)
	// Use "head" version to test latest behavior
	taggedKey, err := scenario.CreatePreAuthKeyWithTags(mustParseID(userMap["user1"].Id), true, false, []string{"tag:server"})
	require.NoError(t, err)

	taggedClient, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(network),
	)
	require.NoError(t, err)

	err = taggedClient.Login(headscale.GetEndpoint(), taggedKey.Key)
	require.NoError(t, err)

	err = taggedClient.WaitForRunning(integrationutil.PeerSyncTimeout())
	require.NoError(t, err)

	// Add tagged client to user1 for tracking (though it's tagged, not user-owned)
	scenario.GetOrCreateUser("user1").Clients[taggedClient.Hostname()] = taggedClient

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	// Expected: len(MustTestVersions) for user1 + len(MustTestVersions) for user2 + 1 tagged
	expectedClientCount := len(MustTestVersions)*2 + 1
	require.Len(
		t,
		allClients,
		expectedClientCount,
		"should have %d clients: %d user1 + %d user2 + 1 tagged",
		expectedClientCount,
		len(MustTestVersions),
		len(MustTestVersions),
	)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	// Cache FQDNs
	_, err = scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	// Use the client's LocalAPI transport so the test needs no package mirror.
	getFileTargets := func(client TailscaleClient) ([]apitype.FileTarget, error) {
		result, _, err := client.Execute([]string{"tailscale", "debug", "localapi", "file-targets"})
		if err != nil {
			return nil, err
		}

		var fts []apitype.FileTarget
		if err := json.Unmarshal([]byte(result), &fts); err != nil {
			return nil, fmt.Errorf("failed to parse file-targets response: %w (response: %s)", err, result)
		}

		return fts, nil
	}

	// Helper to check if a client is in the FileTargets list
	isInFileTargets := func(fts []apitype.FileTarget, targetHostname string) bool {
		for _, ft := range fts {
			if strings.Contains(ft.Node.Name, targetHostname) {
				return true
			}
		}
		return false
	}

	// Test 1: Verify user1 nodes can see each other in FileTargets but not user2 nodes or tagged node
	t.Run("FileTargets-user1", func(t *testing.T) {
		for _, client := range user1Clients {
			assert.EventuallyWithT(t, func(ct *assert.CollectT) {
				fts, err := getFileTargets(client)
				assert.NoError(ct, err)

				// Should see the other user1 clients
				for _, peer := range user1Clients {
					if peer.Hostname() == client.Hostname() {
						continue
					}
					assert.True(
						ct,
						isInFileTargets(fts, peer.Hostname()),
						"user1 client %s should see user1 peer %s in FileTargets",
						client.Hostname(),
						peer.Hostname(),
					)
				}

				// Should NOT see user2 clients
				for _, peer := range user2Clients {
					assert.False(
						ct,
						isInFileTargets(fts, peer.Hostname()),
						"user1 client %s should NOT see user2 peer %s in FileTargets",
						client.Hostname(),
						peer.Hostname(),
					)
				}

				// Should NOT see tagged client
				assert.False(
					ct,
					isInFileTargets(fts, taggedClient.Hostname()),
					"user1 client %s should NOT see tagged client %s in FileTargets",
					client.Hostname(),
					taggedClient.Hostname(),
				)
			}, integrationutil.ScaledTimeout(10*time.Second), 1*time.Second)
		}
	})

	// Test 2: Verify user2 nodes can see each other in FileTargets but not user1 nodes or tagged node
	t.Run("FileTargets-user2", func(t *testing.T) {
		for _, client := range user2Clients {
			assert.EventuallyWithT(t, func(ct *assert.CollectT) {
				fts, err := getFileTargets(client)
				assert.NoError(ct, err)

				// Should see the other user2 clients
				for _, peer := range user2Clients {
					if peer.Hostname() == client.Hostname() {
						continue
					}
					assert.True(
						ct,
						isInFileTargets(fts, peer.Hostname()),
						"user2 client %s should see user2 peer %s in FileTargets",
						client.Hostname(),
						peer.Hostname(),
					)
				}

				// Should NOT see user1 clients
				for _, peer := range user1Clients {
					assert.False(
						ct,
						isInFileTargets(fts, peer.Hostname()),
						"user2 client %s should NOT see user1 peer %s in FileTargets",
						client.Hostname(),
						peer.Hostname(),
					)
				}

				// Should NOT see tagged client
				assert.False(
					ct,
					isInFileTargets(fts, taggedClient.Hostname()),
					"user2 client %s should NOT see tagged client %s in FileTargets",
					client.Hostname(),
					taggedClient.Hostname(),
				)
			}, integrationutil.ScaledTimeout(10*time.Second), 1*time.Second)
		}
	})

	// Test 3: Verify tagged device has no FileTargets (empty list)
	t.Run("FileTargets-tagged", func(t *testing.T) {
		assert.EventuallyWithT(t, func(ct *assert.CollectT) {
			fts, err := getFileTargets(taggedClient)
			assert.NoError(ct, err)
			assert.Empty(ct, fts, "tagged client %s should have no FileTargets", taggedClient.Hostname())
		}, integrationutil.ScaledTimeout(10*time.Second), 1*time.Second)
	})

	// Test 4: Same-user file transfer works (user1 -> user1) for all version combinations
	t.Run("SameUserTransfer", func(t *testing.T) {
		for _, sender := range user1Clients {
			// Create file on sender
			filename := fmt.Sprintf("file_from_%s", sender.Hostname())
			command := []string{"touch", fmt.Sprintf("/tmp/%s", filename)}
			_, _, err := sender.Execute(command)
			require.NoError(t, err, "failed to create taildrop file on %s", sender.Hostname())

			for _, receiver := range user1Clients {
				if sender.Hostname() == receiver.Hostname() {
					continue
				}

				receiverFQDN, _ := receiver.FQDN()

				t.Run(fmt.Sprintf("%s->%s", sender.Hostname(), receiver.Hostname()), func(t *testing.T) {
					sendCommand := []string{
						"tailscale", "file", "cp",
						fmt.Sprintf("/tmp/%s", filename),
						fmt.Sprintf("%s:", receiverFQDN),
					}

					assert.EventuallyWithT(t, func(ct *assert.CollectT) {
						t.Logf("Sending file from %s to %s", sender.Hostname(), receiver.Hostname())
						_, _, err := sender.Execute(sendCommand)
						assert.NoError(ct, err)
					}, integrationutil.ScaledTimeout(10*time.Second), 1*time.Second)
				})
			}
		}

		// Receive files on all user1 clients
		for _, client := range user1Clients {
			getCommand := []string{"tailscale", "file", "get", "/tmp/"}
			_, _, err := client.Execute(getCommand)
			require.NoError(t, err, "failed to get taildrop file on %s", client.Hostname())

			// Verify files from all other user1 clients exist
			for _, peer := range user1Clients {
				if client.Hostname() == peer.Hostname() {
					continue
				}

				t.Run(fmt.Sprintf("verify-%s-received-from-%s", client.Hostname(), peer.Hostname()), func(t *testing.T) {
					lsCommand := []string{"ls", fmt.Sprintf("/tmp/file_from_%s", peer.Hostname())}
					result, _, err := client.Execute(lsCommand)
					require.NoErrorf(t, err, "failed to ls taildrop file from %s", peer.Hostname())
					assert.Equal(t, fmt.Sprintf("/tmp/file_from_%s\n", peer.Hostname()), result)
				})
			}
		}
	})

	// Test 5: Cross-user file transfer fails (user1 -> user2)
	t.Run("CrossUserTransferBlocked", func(t *testing.T) {
		sender := user1Clients[0]
		receiver := user2Clients[0]

		// Create file on sender
		filename := fmt.Sprintf("cross_user_file_from_%s", sender.Hostname())
		command := []string{"touch", fmt.Sprintf("/tmp/%s", filename)}
		_, _, err := sender.Execute(command)
		require.NoError(t, err, "failed to create taildrop file on %s", sender.Hostname())

		// Attempt to send file - this should fail
		receiverFQDN, _ := receiver.FQDN()
		sendCommand := []string{
			"tailscale", "file", "cp",
			fmt.Sprintf("/tmp/%s", filename),
			fmt.Sprintf("%s:", receiverFQDN),
		}

		t.Logf("Attempting cross-user file send from %s to %s (should fail)", sender.Hostname(), receiver.Hostname())
		_, stderr, err := sender.Execute(sendCommand)

		// The file transfer should fail because user2 is not in user1's FileTargets
		// Either the command errors, or it silently fails (check stderr for error message)
		if err != nil {
			t.Logf("Cross-user transfer correctly failed with error: %v", err)
		} else if strings.Contains(stderr, "not a valid peer") || strings.Contains(stderr, "unknown target") {
			t.Logf("Cross-user transfer correctly rejected: %s", stderr)
		} else {
			// Even if command succeeded, verify the file was NOT received
			getCommand := []string{"tailscale", "file", "get", "/tmp/"}
			receiver.Execute(getCommand)

			lsCommand := []string{"ls", fmt.Sprintf("/tmp/%s", filename)}
			_, _, lsErr := receiver.Execute(lsCommand)
			assert.Error(t, lsErr, "Cross-user file should NOT have been received")
		}
	})

	// Test 6: Tagged device cannot send files
	t.Run("TaggedCannotSend", func(t *testing.T) {
		// Create file on tagged client
		filename := fmt.Sprintf("file_from_tagged_%s", taggedClient.Hostname())
		command := []string{"touch", fmt.Sprintf("/tmp/%s", filename)}
		_, _, err := taggedClient.Execute(command)
		require.NoError(t, err, "failed to create taildrop file on tagged client")

		// Attempt to send to user1 client - should fail because tagged client has no FileTargets
		receiver := user1Clients[0]
		receiverFQDN, _ := receiver.FQDN()
		sendCommand := []string{
			"tailscale", "file", "cp",
			fmt.Sprintf("/tmp/%s", filename),
			fmt.Sprintf("%s:", receiverFQDN),
		}

		t.Logf("Attempting tagged->user file send from %s to %s (should fail)", taggedClient.Hostname(), receiver.Hostname())
		_, stderr, err := taggedClient.Execute(sendCommand)

		if err != nil {
			t.Logf("Tagged client send correctly failed with error: %v", err)
		} else if strings.Contains(stderr, "not a valid peer") || strings.Contains(stderr, "unknown target") || strings.Contains(stderr, "no matches for") {
			t.Logf("Tagged client send correctly rejected: %s", stderr)
		} else {
			// Verify file was NOT received
			getCommand := []string{"tailscale", "file", "get", "/tmp/"}
			receiver.Execute(getCommand)

			lsCommand := []string{"ls", fmt.Sprintf("/tmp/%s", filename)}
			_, _, lsErr := receiver.Execute(lsCommand)
			assert.Error(t, lsErr, "Tagged client's file should NOT have been received")
		}
	})

	// Test 7: Tagged device cannot receive files (user1 tries to send to tagged)
	t.Run("TaggedCannotReceive", func(t *testing.T) {
		sender := user1Clients[0]

		// Create file on sender
		filename := fmt.Sprintf("file_to_tagged_from_%s", sender.Hostname())
		command := []string{"touch", fmt.Sprintf("/tmp/%s", filename)}
		_, _, err := sender.Execute(command)
		require.NoError(t, err, "failed to create taildrop file on %s", sender.Hostname())

		// Attempt to send to tagged client - should fail because tagged is not in user1's FileTargets
		taggedFQDN, _ := taggedClient.FQDN()
		sendCommand := []string{
			"tailscale", "file", "cp",
			fmt.Sprintf("/tmp/%s", filename),
			fmt.Sprintf("%s:", taggedFQDN),
		}

		t.Logf("Attempting user->tagged file send from %s to %s (should fail)", sender.Hostname(), taggedClient.Hostname())
		_, stderr, err := sender.Execute(sendCommand)

		if err != nil {
			t.Logf("Send to tagged client correctly failed with error: %v", err)
		} else if strings.Contains(stderr, "not a valid peer") || strings.Contains(stderr, "unknown target") || strings.Contains(stderr, "no matches for") {
			t.Logf("Send to tagged client correctly rejected: %s", stderr)
		} else {
			// Verify file was NOT received by tagged client
			getCommand := []string{"tailscale", "file", "get", "/tmp/"}
			taggedClient.Execute(getCommand)

			lsCommand := []string{"ls", fmt.Sprintf("/tmp/%s", filename)}
			_, _, lsErr := taggedClient.Execute(lsCommand)
			assert.Error(t, lsErr, "File to tagged client should NOT have been received")
		}
	})
}

func TestUpdateHostnameFromClient(t *testing.T) {
	IntegrationSkip(t)

	// Hostnames chosen to exercise the SaaS sanitisation rules end-to-end:
	//   - Joe's Mac mini → apostrophes dropped + spaces to dashes (#3188)
	//   - Test@Host      → `@` replaced with dash
	//   - mail.server    → dots replaced with dashes (MagicDNS breaker)
	// Pre-rewrite these were rejected by ApplyHostnameFromHostInfo with
	// "invalid characters" and the node was stuck on an invalid-<rand>
	// GivenName with the HostName update dropped. The assertions below
	// verify both raw preservation ([clientv0.Node.Name]) and SaaS-matching sanitisation
	// ([clientv0.Node.GivenName]) for each awkward input.
	hostnames := map[string]string{
		"1": "Joe's Mac mini",
		"2": "Test@Host",
		"3": "mail.server",
	}

	spec := ScenarioSpec{
		NodesPerUser: 3,
		Users:        []string{"user1"},
	}

	scenario, err := NewScenario(spec)
	require.NoErrorf(t, err, "failed to create scenario")
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv([]tsic.Option{}, hsic.WithTestName("updatehostname"))
	requireNoErrHeadscaleEnv(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	// update hostnames using the up command
	for _, client := range allClients {
		status := client.MustStatus()

		command := []string{
			"tailscale",
			"set",
			"--hostname=" + hostnames[string(status.Self.ID)],
		}
		_, _, err = client.Execute(command)
		require.NoErrorf(t, err, "failed to set hostname")
	}

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	// Wait for nodestore batch processing to complete
	// [state.NodeStore] batching timeout is 500ms, so we wait up to 1 second
	var nodes []*clientv0.Node
	assert.EventuallyWithT(t, func(ct *assert.CollectT) {
		err := executeAndUnmarshal(
			headscale,
			[]string{
				"headscale",
				"nodes",
				"list",
				"--output",
				"json",
			},
			&nodes,
		)
		assert.NoError(ct, err)
		assert.Len(ct, nodes, 3, "Should have 3 nodes after hostname updates")

		for _, node := range nodes {
			hostname := hostnames[node.Id]
			assert.Equal(ct, hostname, node.Hostname, "Node name should match hostname")

			// GivenName is sanitised via [dnsname.SanitizeHostname] (SaaS algorithm).
			assert.Equal(
				ct,
				dnsname.SanitizeHostname(hostname),
				node.Name,
				"Given name should match SaaS hostname-sanitisation rules",
			)
		}
	}, integrationutil.ScaledTimeout(20*time.Second), 1*time.Second)

	// Rename givenName in nodes
	for _, node := range nodes {
		givenName := fmt.Sprintf("%s-givenname", node.Id)
		_, err = headscale.Execute(
			[]string{
				"headscale",
				"nodes",
				"set",
				node.Id,
				"--name",
				givenName,
			},
		)
		require.NoError(t, err)
	}

	// Verify that the server-side rename is reflected in DNSName while HostName remains unchanged
	assert.EventuallyWithT(t, func(ct *assert.CollectT) {
		// Build a map of expected DNSNames by node ID
		expectedDNSNames := make(map[string]string)
		for _, node := range nodes {
			nodeID := node.Id
			expectedDNSNames[nodeID] = fmt.Sprintf("%s-givenname.headscale.net.", node.Id)
		}

		// Verify from each client's perspective
		for _, client := range allClients {
			status, err := client.Status()
			assert.NoError(ct, err)

			// Check self node
			selfID := string(status.Self.ID)
			expectedDNS := expectedDNSNames[selfID]
			assert.Equal(
				ct,
				expectedDNS,
				status.Self.DNSName,
				"Self DNSName should be renamed for client %s (ID: %s)",
				client.Hostname(),
				selfID,
			)

			// HostName should remain as the original client-reported hostname
			originalHostname := hostnames[selfID]
			assert.Equal(
				ct,
				originalHostname,
				status.Self.HostName,
				"Self HostName should remain unchanged for client %s (ID: %s)",
				client.Hostname(),
				selfID,
			)

			// Check peers
			for _, peer := range status.Peer {
				peerID := string(peer.ID)
				if expectedDNS, ok := expectedDNSNames[peerID]; ok {
					assert.Equal(
						ct,
						expectedDNS,
						peer.DNSName,
						"Peer DNSName should be renamed for peer ID %s as seen by client %s",
						peerID,
						client.Hostname(),
					)

					// HostName should remain as the original client-reported hostname
					originalHostname := hostnames[peerID]
					assert.Equal(
						ct,
						originalHostname,
						peer.HostName,
						"Peer HostName should remain unchanged for peer ID %s as seen by client %s",
						peerID,
						client.Hostname(),
					)
				}
			}
		}
	}, integrationutil.HAConvergeTimeout, 2*time.Second)

	for _, client := range allClients {
		status := client.MustStatus()

		command := []string{
			"tailscale",
			"set",
			"--hostname=" + hostnames[string(status.Self.ID)] + "NEW",
		}
		_, _, err = client.Execute(command)
		require.NoErrorf(t, err, "failed to set hostname")
	}

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	// Wait for nodestore batch processing to complete
	// [state.NodeStore] batching timeout is 500ms, so we wait up to 1 second
	assert.Eventually(t, func() bool {
		err = executeAndUnmarshal(
			headscale,
			[]string{
				"headscale",
				"nodes",
				"list",
				"--output",
				"json",
			},
			&nodes,
		)

		if err != nil || len(nodes) != 3 {
			return false
		}

		for _, node := range nodes {
			hostname := hostnames[node.Id]
			givenName := fmt.Sprintf("%s-givenname", node.Id)
			if node.Hostname != hostname+"NEW" || node.Name != givenName {
				return false
			}
		}
		return true
	}, time.Second, 50*time.Millisecond, "hostname updates should be reflected in node list with new suffix")
}

// peersMapResponseType is the [change.Change.Type] label that
// headscale_mapresponse_generated_total carries for a whole-peer resend,
// which is what [change.NodeAdded] produces.
const peersMapResponseType = "peers"

// mapResponseCountsByType reads headscale_mapresponse_generated_total keyed by
// its response_type label. curl runs inside the container because the metrics
// listener is published to the Docker host, not to the network the test
// process shares with the server.
func mapResponseCountsByType(headscale ControlServer) (map[string]float64, error) {
	const (
		metricName  = "headscale_mapresponse_generated_total"
		labelPrefix = `response_type="`
	)

	out, err := headscale.Execute(
		[]string{"curl", "-s", "http://localhost:9090/metrics"},
	)
	if err != nil {
		return nil, fmt.Errorf("fetching metrics: %w", err)
	}

	counts := make(map[string]float64)

	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, metricName+"{") {
			continue
		}

		labelStart := strings.Index(line, labelPrefix)
		if labelStart < 0 {
			continue
		}

		rest := line[labelStart+len(labelPrefix):]

		labelEnd := strings.Index(rest, `"`)
		if labelEnd < 0 {
			continue
		}

		valueStart := strings.LastIndex(line, " ")
		if valueStart < 0 {
			continue
		}

		value, err := strconv.ParseFloat(strings.TrimSpace(line[valueStart+1:]), 64)
		if err != nil {
			return nil, fmt.Errorf("parsing metric line %q: %w", line, err)
		}

		counts[rest[:labelEnd]] = value
	}

	return counts, nil
}

// quiescedMapResponseCounts waits until the whole-peer map response counter
// stops moving and then returns the whole counter family. A read taken
// mid-fan-out charges someone else's responses to the change under test.
func quiescedMapResponseCounts(
	t *testing.T,
	headscale ControlServer,
	waitingFor string,
) map[string]float64 {
	t.Helper()

	var counts map[string]float64

	previous := -1.0

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		current, err := mapResponseCountsByType(headscale)
		assert.NoError(ct, err)
		assert.NotEmpty(ct, current, "metrics should carry the map response counter")
		assert.Equal(
			ct,
			previous,
			current[peersMapResponseType],
			"whole-peer fan-out is still moving",
		)

		previous = current[peersMapResponseType]
		counts = current
	}, integrationutil.HAConvergeTimeout, 2*time.Second, waitingFor)

	return counts
}

// TestHostinfoChangeReachesPeersOnlyWhenPeerVisible pins which Hostinfo edits
// are worth a whole-peer resend.
//
// Peers render only a handful of Hostinfo fields, so a client toggling one they
// never read should cost their peers nothing, while a field they do render has
// to arrive. Shields-up and hostname sit on either side of that line.
//
// The observable is headscale_mapresponse_generated_total{response_type="peers"}:
// [change.NodeAdded] is the whole-peer broadcast the map request path emits for
// a Hostinfo edit peers read, and [change.Change.Type] labels it "peers".
func TestHostinfoChangeReachesPeersOnlyWhenPeerVisible(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: 2,
		Users:        []string{"user1"},
	}

	scenario, err := NewScenario(spec)
	require.NoErrorf(t, err, "failed to create scenario")
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithTestName("hostinfopeervisible"),
	)
	requireNoErrHeadscaleEnv(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)
	require.Len(t, allClients, 2, "one client changes Hostinfo, the other observes")

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	subject, observer := allClients[0], allClients[1]

	subjectStableID := string(subject.MustStatus().Self.ID)
	subjectNodeID, err := strconv.ParseUint(subjectStableID, 10, 64)
	require.NoErrorf(
		t,
		err,
		"headscale issues numeric stable node IDs, got %q",
		subjectStableID,
	)

	baseline := quiescedMapResponseCounts(
		t,
		headscale,
		"registration fan-out should settle before the baseline counter read",
	)

	// Shields-up moves Hostinfo.ShieldsUp and nothing a peer reads.
	_, _, err = subject.Execute([]string{"tailscale", "set", "--shields-up=true"})
	require.NoErrorf(t, err, "failed to raise shields on %s", subject.Hostname())

	// Storing Hostinfo and telling peers about it are separate decisions, so
	// the NodeStore is the sync point that proves the map request landed
	// whatever the server chose to broadcast.
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		store, err := headscale.DebugNodeStore()
		assert.NoError(ct, err)

		node, ok := store[types.NodeID(subjectNodeID)]
		if !assert.True(ct, ok, "node %d should be in the NodeStore", subjectNodeID) {
			return
		}

		if !assert.NotNil(ct, node.Hostinfo, "node %d should carry Hostinfo", subjectNodeID) {
			return
		}

		assert.True(
			ct,
			node.Hostinfo.ShieldsUp,
			"headscale should have processed the shields-up map request",
		)
	}, integrationutil.HAConvergeTimeout, 1*time.Second,
		"headscale should record the shields-up Hostinfo change")

	afterShields := quiescedMapResponseCounts(
		t,
		headscale,
		"map response counter should settle after the shields-up change",
	)

	t.Logf("map response counts: baseline=%v afterShields=%v", baseline, afterShields)

	// assert, not require: the peer-visible half below is the other side of
	// the same contract and its evidence is worth having in the same run.
	assert.Equal(
		t,
		baseline[peersMapResponseType],
		afterShields[peersMapResponseType],
		"shields-up touches no Hostinfo field a peer reads, so no peer should be handed the whole node again",
	)

	// Hostname is rendered by every peer, so this one has to travel.
	const newHostname = "shields-up-renamed"

	_, _, err = subject.Execute([]string{"tailscale", "set", "--hostname=" + newHostname})
	require.NoErrorf(t, err, "failed to set hostname on %s", subject.Hostname())

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		status, err := observer.Status()
		assert.NoError(ct, err)

		var seen bool

		for _, peer := range status.Peer {
			if string(peer.ID) != subjectStableID {
				continue
			}

			seen = true

			assert.Equal(
				ct,
				newHostname,
				peer.HostName,
				"peer %s should be seen under its new hostname",
				subjectStableID,
			)
		}

		assert.True(ct, seen, "observer should still have node %s as a peer", subjectStableID)
	}, integrationutil.HAConvergeTimeout, 1*time.Second,
		"hostname is peer-visible, so the rename must reach the peer")

	afterHostname := quiescedMapResponseCounts(
		t,
		headscale,
		"map response counter should settle after the hostname change",
	)

	t.Logf("map response counts after hostname change: %v", afterHostname)

	require.Greater(
		t,
		afterHostname[peersMapResponseType],
		afterShields[peersMapResponseType],
		"a hostname change is peer-visible and must fan out as a whole-peer resend",
	)
}

func TestExpireNode(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: len(MustTestVersions),
		Users:        []string{"user1"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv([]tsic.Option{}, hsic.WithTestName("expirenode"))
	requireNoErrHeadscaleEnv(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	allIps, err := scenario.ListTailscaleClientsIPs()
	requireNoErrListClientIPs(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	// assertClientsState(t, allClients)

	allAddrs := lo.Map(allIps, func(x netip.Addr, index int) string {
		return x.String()
	})

	assertPingAll(t, allClients, allAddrs)

	for _, client := range allClients {
		assert.EventuallyWithT(t, func(ct *assert.CollectT) {
			status, err := client.Status()
			assert.NoError(ct, err)

			// Assert that we have the original count - self
			assert.Len(ct, status.Peers(), spec.NodesPerUser-1, "Client %s should see correct number of peers", client.Hostname())
		}, integrationutil.StatusReadyTimeout, 1*time.Second)
	}

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	// Exercise expiry and recovery on every supported test client version.
	for _, target := range allClients {
		t.Run(target.Hostname(), func(t *testing.T) {
			var (
				selfID  string
				selfKey key.NodePublic
			)

			require.EventuallyWithT(t, func(c *assert.CollectT) {
				status, err := target.Status()
				if !assert.NoError(c, err) {
					return
				}
				selfID, selfKey = string(status.Self.ID), status.Self.PublicKey
			}, integrationutil.StatusReadyTimeout, integrationutil.FastPoll, "client must report its own status before expiry")

			result, err := headscale.Execute([]string{
				"headscale", "nodes", "expire", selfID, "--output", "json",
			})
			require.NoError(t, err)
			var node clientv0.Node
			require.NoError(t, json.Unmarshal([]byte(result), &node))

			require.EventuallyWithT(t, func(c *assert.CollectT) {
				status, err := target.Status()
				if !assert.NoError(c, err) {
					return
				}
				assert.Equal(c, "NeedsLogin", status.BackendState)
				assert.Equal(c, selfKey, status.Self.PublicKey)
			}, integrationutil.StatusReadyTimeout, integrationutil.FastPoll, "expired client must require authentication")

			require.EventuallyWithT(t, func(c *assert.CollectT) {
				nodes, err := headscale.ListNodes()
				if !assert.NoError(c, err) {
					return
				}
				for _, current := range nodes {
					if current.Id == node.Id {
						// The expired node keeps its control session, which the
						// batcher and its peers below see too.
						assert.True(c, current.Expired, "expired node must be expired in the admin API")
						assert.True(c, current.ConnectedToControl, "expired node keeps its control session in the admin API")
						return
					}
				}
				c.Errorf("expired node %s disappeared", node.Id)
			}, integrationutil.StatusReadyTimeout, integrationutil.FastPoll, "Headscale must report the expired node expired and connected")

			require.EventuallyWithT(t, func(c *assert.CollectT) {
				info, err := headscale.DebugBatcher()
				if !assert.NoError(c, err) {
					return
				}
				connection, found := info.ConnectedNodes[node.Id]
				if assert.True(c, found) {
					assert.True(c, connection.Connected)
					assert.Positive(c, connection.ActiveConnections)
				}
			}, integrationutil.StatusReadyTimeout, integrationutil.FastPoll, "expired client must retain its control connection")

			for _, peer := range allClients {
				if peer.Hostname() == target.Hostname() {
					continue
				}
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					status, err := peer.Status()
					if !assert.NoError(c, err) {
						return
					}
					expired, found := status.Peer[selfKey]
					if !assert.True(c, found, "expired node must remain visible") {
						return
					}
					assert.True(c, expired.Expired)
					// It keeps its control connection, so it stays online to
					// its peers, as on Tailscale SaaS.
					assert.True(c, expired.Online)
					if assert.NotNil(c, expired.KeyExpiry) {
						assert.True(c, expired.KeyExpiry.Before(time.Now()))
					}
				}, integrationutil.StatusReadyTimeout, integrationutil.FastPoll, "peer must see the expired node expired and online")

				require.EventuallyWithT(t, func(c *assert.CollectT) {
					_, stderr, _ := peer.Execute([]string{"tailscale", "ping", node.Hostname})
					assert.Contains(c, stderr, "node key has expired")
				}, integrationutil.StatusReadyTimeout, integrationutil.FastPoll, "expired node must not be reachable")
			}

			// No tailscale up/login: restoring expiry must recover the client
			// using its existing node key and control connection.
			_, err = headscale.Execute([]string{
				"headscale", "nodes", "set", node.Id, "--expiry", "never",
			})
			require.NoError(t, err)
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				status, err := target.Status()
				if !assert.NoError(c, err) {
					return
				}
				assert.Equal(c, "Running", status.BackendState)
				assert.Equal(c, selfKey, status.Self.PublicKey)
			}, integrationutil.StatusReadyTimeout, integrationutil.FastPoll, "restored key must recover the client without login")

			require.EventuallyWithT(t, func(c *assert.CollectT) {
				nodes, err := headscale.ListNodes()
				if !assert.NoError(c, err) {
					return
				}
				for _, current := range nodes {
					if current.Id == node.Id {
						assert.True(c, current.ConnectedToControl)
						return
					}
				}
				c.Errorf("restored node %s disappeared", node.Id)
			}, integrationutil.StatusReadyTimeout, integrationutil.FastPoll, "restored node must be online in the admin API")

			require.EventuallyWithT(t, func(c *assert.CollectT) {
				for _, peer := range allClients {
					if peer.Hostname() == target.Hostname() {
						continue
					}
					status, err := peer.Status()
					if !assert.NoError(c, err) {
						continue
					}
					restored, found := status.Peer[selfKey]
					if assert.True(c, found) {
						assert.False(c, restored.Expired)
						assert.True(c, restored.Online)
					}
				}
			}, integrationutil.StatusReadyTimeout, integrationutil.FastPoll, "peers must see the restored node online")
		})
	}

	assertPingAll(t, allClients, allAddrs)
}

// TestSetNodeExpiryInFuture tests setting arbitrary expiration date
// New expiration date should be stored in the db and propagated to all peers
func TestSetNodeExpiryInFuture(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: len(MustTestVersions),
		Users:        []string{"user1"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv([]tsic.Option{}, hsic.WithTestName("expirenodefuture"))
	requireNoErrHeadscaleEnv(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	targetExpiry := time.Now().Add(2 * time.Hour).Round(time.Second).UTC()

	result, err := headscale.Execute(
		[]string{
			"headscale", "nodes", "set", "1",
			"--output", "json",
			"--expiry", targetExpiry.Format(time.RFC3339),
		},
	)
	require.NoError(t, err)

	var node clientv0.Node
	err = json.Unmarshal([]byte(result), &node)
	require.NoError(t, err)

	expiry, err := node.Expiry.Get()
	require.NoError(t, err)
	require.True(t, expiry.After(time.Now()))
	require.WithinDuration(t, targetExpiry, expiry, 2*time.Second)

	var nodeKey key.NodePublic
	err = nodeKey.UnmarshalText([]byte(node.NodeKey))
	require.NoError(t, err)

	for _, client := range allClients {
		if client.Hostname() == node.Hostname {
			continue
		}

		assert.EventuallyWithT(
			t, func(ct *assert.CollectT) {
				status, err := client.Status()
				assert.NoError(ct, err)

				peerStatus, ok := status.Peer[nodeKey]
				assert.True(ct, ok, "node key should be present in peer list")

				if !ok {
					return
				}

				assert.NotNil(ct, peerStatus.KeyExpiry)
				assert.NotNil(ct, peerStatus.Expired)

				if peerStatus.KeyExpiry != nil {
					assert.WithinDuration(
						ct,
						targetExpiry,
						*peerStatus.KeyExpiry,
						5*time.Second,
						"node %q should have key expiry near the requested future time",
						peerStatus.HostName,
					)

					assert.Truef(
						ct,
						peerStatus.KeyExpiry.After(time.Now()),
						"node %q should have a key expiry timestamp in the future",
						peerStatus.HostName,
					)
				}

				assert.Falsef(
					ct,
					peerStatus.Expired,
					"node %q should not be marked as expired",
					peerStatus.HostName,
				)
			}, integrationutil.ScaledTimeout(3*time.Minute), 5*time.Second, "Waiting for future expiry to propagate",
		)
	}
}

// TestDisableNodeExpiry tests disabling key expiry for a node.
// First sets an expiry, then disables it and verifies the node never expires.
func TestDisableNodeExpiry(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: len(MustTestVersions),
		Users:        []string{"user1"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv([]tsic.Option{}, hsic.WithTestName("disableexpiry"))
	requireNoErrHeadscaleEnv(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	// First set an expiry on the node.
	result, err := headscale.Execute(
		[]string{
			"headscale", "nodes", "set", "1",
			"--output", "json",
			"--expiry", time.Now().Add(time.Hour).Format(time.RFC3339),
		},
	)
	require.NoError(t, err)

	var node clientv0.Node
	err = json.Unmarshal([]byte(result), &node)
	require.NoError(t, err)
	require.False(t, node.Expiry.IsNull(), "node should have an expiry set")

	// Now disable the expiry.
	result, err = headscale.Execute(
		[]string{
			"headscale", "nodes", "set", "1",
			"--output", "json",
			"--expiry", "never",
		},
	)
	require.NoError(t, err)

	var nodeDisabled clientv0.Node
	err = json.Unmarshal([]byte(result), &nodeDisabled)
	require.NoError(t, err)

	// Expiry is null when disabled.
	require.True(t, nodeDisabled.Expiry.IsNull(), "node expiry should be null after disabling")

	var nodeKey key.NodePublic
	err = nodeKey.UnmarshalText([]byte(nodeDisabled.NodeKey))
	require.NoError(t, err)

	// Verify peers see the node as not expired.
	for _, client := range allClients {
		if client.Hostname() == nodeDisabled.Hostname {
			continue
		}

		assert.EventuallyWithT(
			t, func(ct *assert.CollectT) {
				status, err := client.Status()
				assert.NoError(ct, err)

				peerStatus, ok := status.Peer[nodeKey]
				assert.True(ct, ok, "node key should be present in peer list")

				if !ok {
					return
				}

				// Node should not be expired.
				assert.Falsef(
					ct,
					peerStatus.Expired,
					"node %q should not be marked as expired after disabling expiry",
					peerStatus.HostName,
				)
			}, integrationutil.ScaledTimeout(3*time.Minute), 5*time.Second, "waiting for disabled expiry to propagate",
		)
	}
}

func TestNodeOnlineStatus(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: len(MustTestVersions),
		Users:        []string{"user1"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv([]tsic.Option{}, hsic.WithTestName("online"))
	requireNoErrHeadscaleEnv(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	allIps, err := scenario.ListTailscaleClientsIPs()
	requireNoErrListClientIPs(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	// assertClientsState(t, allClients)

	allAddrs := lo.Map(allIps, func(x netip.Addr, index int) string {
		return x.String()
	})

	assertPingAll(t, allClients, allAddrs)

	for _, client := range allClients {
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			status, err := client.Status()
			assert.NoError(c, err)

			// Assert that we have the original count - self
			assert.Len(c, status.Peers(), len(MustTestVersions)-1)
		}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.FastPoll, "Waiting for expected peer count")
	}

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	// Duration is chosen arbitrarily, 10m is reported in #1561
	testDuration := 12 * time.Minute
	start := time.Now()
	end := start.Add(testDuration)

	log.Printf("Starting online test from %v to %v", start, end)

	// Pace the outer loop at one iteration per second so the
	// continuous online-check does not hammer the docker daemon.
	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	for {
		// Let the test run continuously for X minutes to verify
		// all nodes stay connected and has the expected status over time.
		if end.Before(time.Now()) {
			return
		}

		var nodes []*clientv0.Node
		assert.EventuallyWithT(t, func(ct *assert.CollectT) {
			result, err := headscale.Execute([]string{
				"headscale", "nodes", "list", "--output", "json",
			})
			assert.NoError(ct, err)

			err = json.Unmarshal([]byte(result), &nodes)
			assert.NoError(ct, err)

			// Verify that headscale reports the nodes as online
			for _, node := range nodes {
				// All nodes should be online
				assert.Truef(
					ct,
					node.ConnectedToControl,
					"expected %s to have online status in Headscale, marked as offline %s after start",
					node.Hostname,
					time.Since(start),
				)
			}
		}, integrationutil.ScaledTimeout(15*time.Second), 1*time.Second)

		// Verify that all nodes report all nodes to be online
		for _, client := range allClients {
			assert.EventuallyWithT(t, func(ct *assert.CollectT) {
				status, err := client.Status()
				assert.NoError(ct, err)
				if status == nil {
					assert.Fail(ct, "status is nil")
					return
				}

				for _, peerKey := range status.Peers() {
					peerStatus := status.Peer[peerKey]

					// .Online is only available from CapVer 16, which
					// is not present in 1.18 which is the lowest we
					// test.
					if strings.Contains(client.Hostname(), "1-18") {
						continue
					}

					// All peers of this nodes are reporting to be
					// connected to the control server
					assert.Truef(
						ct,
						peerStatus.Online,
						"expected node %s to be marked as online in %s peer list, marked as offline %s after start",
						peerStatus.HostName,
						client.Hostname(),
						time.Since(start),
					)
				}
			}, integrationutil.ScaledTimeout(15*time.Second), 1*time.Second)
		}

		<-tick.C
	}
}

// TestPingAllByIPManyUpDown is a variant of the PingAll
// test which will take the tailscale node up and down
// five times ensuring they are able to restablish connectivity.
func TestPingAllByIPManyUpDown(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: len(MustTestVersions),
		Users:        []string{"user1", "user2"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithTestName("pingallbyipmany"),
	)
	requireNoErrHeadscaleEnv(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	allIps, err := scenario.ListTailscaleClientsIPs()
	requireNoErrListClientIPs(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	// assertClientsState(t, allClients)

	allAddrs := lo.Map(allIps, func(x netip.Addr, index int) string {
		return x.String()
	})

	// Get headscale instance for batcher debug checks
	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	// Initial check: all nodes should be connected to batcher
	// Extract node IDs for validation
	expectedNodes := make([]types.NodeID, 0, len(allClients))
	for _, client := range allClients {
		status := client.MustStatus()
		nodeID, err := strconv.ParseUint(string(status.Self.ID), 10, 64)
		require.NoError(t, err)
		expectedNodes = append(expectedNodes, types.NodeID(nodeID))
	}
	requireAllClientsOnline(t, headscale, expectedNodes, true, "all clients should be connected to batcher", integrationutil.ScaledTimeout(30*time.Second))

	assertPingAll(t, allClients, allAddrs)

	for run := range 3 {
		t.Logf("Starting DownUpPing run %d at %s", run+1, time.Now().Format(TimestampFormat))

		// Create fresh errgroup with timeout for each run
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		wg, _ := errgroup.WithContext(ctx)

		for _, client := range allClients {
			c := client
			wg.Go(func() error {
				t.Logf("taking down %q", c.Hostname())
				return c.Down()
			})
		}

		if err := wg.Wait(); err != nil {
			t.Fatalf("failed to take down all nodes: %s", err)
		}
		t.Logf("All nodes taken down at %s", time.Now().Format(TimestampFormat))

		// After taking down all nodes, verify all systems show nodes offline
		requireAllClientsOnline(t, headscale, expectedNodes, false, fmt.Sprintf("Run %d: all nodes should be offline after Down()", run+1), integrationutil.ScaledTimeout(120*time.Second))

		for _, client := range allClients {
			c := client
			wg.Go(func() error {
				t.Logf("bringing up %q", c.Hostname())
				return c.Up()
			})
		}

		if err := wg.Wait(); err != nil {
			t.Fatalf("failed to bring up all nodes: %s", err)
		}
		t.Logf("All nodes brought up at %s", time.Now().Format(TimestampFormat))

		// After bringing up all nodes, verify batcher shows all reconnected
		requireAllClientsOnline(t, headscale, expectedNodes, true, fmt.Sprintf("Run %d: all nodes should be reconnected after Up()", run+1), integrationutil.ScaledTimeout(120*time.Second))

		// Wait for sync and successful pings after nodes come back up
		err = scenario.WaitForTailscaleSync()
		assert.NoError(t, err)

		t.Logf("All nodes synced up %s", time.Now().Format(TimestampFormat))

		requireAllClientsOnline(t, headscale, expectedNodes, true, fmt.Sprintf("Run %d: all systems should show nodes online after reconnection", run+1), integrationutil.ScaledTimeout(60*time.Second))

		assertPingAll(t, allClients, allAddrs)

		// Clean up context for this run
		cancel()
	}
}

// TestNodeDeletionEndsLongPoll verifies that deleting a node ends its map
// session without disturbing its peers. Before the fix the deleted node's long
// poll was orphaned: the client stayed Running forever against a node that no
// longer existed, and the server could not shut down while that stream was
// open.
//
// The reconnecting client then gets a bare 404, as from Tailscale's control
// server. Only clients that read a map 404 as removal reach NeedsLogin; older
// ones keep retrying, as they do against Tailscale.
//
// See: https://github.com/juanfont/headscale/issues/3410
// See: https://github.com/juanfont/headscale/issues/3688
func TestNodeDeletionEndsLongPoll(t *testing.T) {
	IntegrationSkip(t)
	t.Parallel()

	spec := ScenarioSpec{
		NodesPerUser: len(MustTestVersions),
		Users:        []string{"user1"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv([]tsic.Option{}, hsic.WithTestName("deletelongpoll"))
	requireNoErrHeadscaleEnv(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)
	require.NotEmpty(t, allClients)

	for _, client := range allClients {
		require.NoError(
			t,
			client.WaitForRunning(integrationutil.StatusReadyTimeout),
			"client %s must be Running before the deletion",
			client.Hostname(),
		)
	}

	var nodeIDsByName map[string]uint64

	assert.EventuallyWithT(t, func(ct *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		if !assert.NoError(ct, err) || !assert.Len(ct, nodes, len(allClients)) {
			return
		}

		ids := make(map[string]uint64, len(nodes))

		for _, node := range nodes {
			ids[node.Hostname] = mustParseID(node.Id)
		}

		for _, client := range allClients {
			if !assert.Contains(ct, ids, client.Hostname()) {
				return
			}
		}

		nodeIDsByName = ids
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "node list should name every client before deletion")
	require.Len(t, nodeIDsByName, len(allClients))

	for i, deleted := range allClients {
		deletedID, ok := nodeIDsByName[deleted.Hostname()]
		require.True(t, ok, "node list must contain client %s", deleted.Hostname())
		require.NoError(t, headscale.DeleteNode(deletedID))

		// Clients read a map 404 as removal since 1.106; "unstable" may predate it.
		if v := deleted.Version(); v == "head" || (v != "unstable" && cmpver.Compare(v, "1.106") >= 0) {
			require.NoError(
				t,
				deleted.WaitForNeedsLogin(integrationutil.StatusReadyTimeout),
				"deleted client %s must stop polling and ask for a new login",
				deleted.Hostname(),
			)
		}

		for _, client := range allClients[i+1:] {
			assert.EventuallyWithT(t, func(ct *assert.CollectT) {
				status, err := client.Status()
				if !assert.NoError(ct, err) || !assert.NotNil(ct, status) {
					return
				}

				assert.Equal(ct, "Running", status.BackendState)
			}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll,
				"deleting a peer must not disturb client %s", client.Hostname())
		}
	}
}

func Test2118DeletingOnlineNodePanics(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: 1,
		Users:        []string{"user1", "user2"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithTestName("deletenocrash"),
	)
	requireNoErrHeadscaleEnv(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	allIps, err := scenario.ListTailscaleClientsIPs()
	requireNoErrListClientIPs(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	allAddrs := lo.Map(allIps, func(x netip.Addr, index int) string {
		return x.String()
	})

	assertPingAll(t, allClients, allAddrs)

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	// Test list all nodes after added otherUser
	var nodeList []clientv0.Node
	err = executeAndUnmarshal(
		headscale,
		[]string{
			"headscale",
			"nodes",
			"list",
			"--output",
			"json",
		},
		&nodeList,
	)
	require.NoError(t, err)
	assert.Len(t, nodeList, 2)
	assert.True(t, nodeList[0].ConnectedToControl)
	assert.True(t, nodeList[1].ConnectedToControl)

	// Delete the first node, which is online
	_, err = headscale.Execute(
		[]string{
			"headscale",
			"nodes",
			"delete",
			nodeList[0].Id,
			"--force",
		},
	)
	require.NoError(t, err)

	// Ensure that the node has been deleted, this did not occur due to a panic.
	var nodeListAfter []clientv0.Node
	assert.EventuallyWithT(t, func(ct *assert.CollectT) {
		err = executeAndUnmarshal(
			headscale,
			[]string{
				"headscale",
				"nodes",
				"list",
				"--output",
				"json",
			},
			&nodeListAfter,
		)
		assert.NoError(ct, err)
		assert.Len(ct, nodeListAfter, 1, "Node should be deleted from list")
	}, integrationutil.ScaledTimeout(10*time.Second), 1*time.Second)

	err = executeAndUnmarshal(
		headscale,
		[]string{
			"headscale",
			"nodes",
			"list",
			"--output",
			"json",
		},
		&nodeListAfter,
	)
	require.NoError(t, err)
	assert.Len(t, nodeListAfter, 1)
	assert.True(t, nodeListAfter[0].ConnectedToControl)
	assert.Equal(t, nodeList[1].Id, nodeListAfter[0].Id)
}
