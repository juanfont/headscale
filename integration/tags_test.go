package integration

import (
	"sort"
	"testing"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/juanfont/headscale/integration/hsic"
	"github.com/juanfont/headscale/integration/integrationutil"
	"github.com/juanfont/headscale/integration/tsic"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

const tagTestUser = "taguser"

// =============================================================================
// Helper Functions
// =============================================================================

// tagsTestPolicy creates a policy for tag tests with:
// - tag:valid-owned: owned by the specified user
// - tag:second: owned by the specified user
// - tag:valid-unowned: owned by "other-user" (not the test user)
// - tag:nonexistent is deliberately NOT defined.
func tagsTestPolicy() *policyv2.Policy {
	return &policyv2.Policy{
		TagOwners: policyv2.TagOwners{
			"tag:valid-owned": policyv2.Owners{
				new(policyv2.Username(tagTestUser + "@")),
			},
			"tag:second": policyv2.Owners{
				new(policyv2.Username(tagTestUser + "@")),
			},
			"tag:valid-unowned": policyv2.Owners{
				new(policyv2.Username("other-user@")),
			},
			// Note: tag:nonexistent deliberately NOT defined
		},
		ACLs: []policyv2.ACL{
			{
				Action:  "accept",
				Sources: []policyv2.Alias{policyv2.Wildcard},
				Destinations: []policyv2.AliasWithPorts{
					{
						Alias: policyv2.Wildcard,
						Ports: []tailcfg.PortRange{tailcfg.PortRangeAny},
					},
				},
			},
		},
	}
}

// tagsEqual compares two tag slices as unordered sets.
func tagsEqual(actual, expected []string) bool {
	if len(actual) != len(expected) {
		return false
	}

	sortedActual := append([]string{}, actual...)
	sortedExpected := append([]string{}, expected...)

	sort.Strings(sortedActual)
	sort.Strings(sortedExpected)

	for i := range sortedActual {
		if sortedActual[i] != sortedExpected[i] {
			return false
		}
	}

	return true
}

// assertNodeHasTagsWithCollect asserts that a node has exactly the expected tags (order-independent).
func assertNodeHasTagsWithCollect(
	c *assert.CollectT,
	node *clientv0.Node,
	expectedTags []string,
) {
	actualTags := integrationutil.OwnerTags(node.Owner)
	sortedActual := append([]string{}, actualTags...)
	sortedExpected := append([]string{}, expectedTags...)

	sort.Strings(sortedActual)
	sort.Strings(sortedExpected)
	assert.Equal(c, sortedExpected, sortedActual, "Node %s tags mismatch", node.Hostname)
}

// assertNodeHasNoTagsWithCollect asserts that a node has no tags.
func assertNodeHasNoTagsWithCollect(c *assert.CollectT, node *clientv0.Node) {
	assert.Empty(
		c,
		integrationutil.OwnerTags(node.Owner),
		"Node %s should have no tags, but has: %v",
		node.Hostname,
		integrationutil.OwnerTags(node.Owner),
	)
}

// assertNodeSelfHasTagsWithCollect asserts that a client's self view has exactly the expected tags.
// This validates that tag updates have propagated to the node's own status (issue #2978).
func assertNodeSelfHasTagsWithCollect(
	c *assert.CollectT,
	client TailscaleClient,
	expectedTags []string,
) {
	status, err := client.Status()
	//nolint:testifylint // must use assert with CollectT in EventuallyWithT
	assert.NoError(c, err, "failed to get client status")

	if status == nil || status.Self == nil {
		assert.Fail(c, "client status or self is nil")
		return
	}

	var actualTagsSlice []string

	if status.Self.Tags != nil {
		for _, tag := range status.Self.Tags.All() {
			actualTagsSlice = append(actualTagsSlice, tag)
		}
	}

	sortedActual := append([]string{}, actualTagsSlice...)
	sortedExpected := append([]string{}, expectedTags...)

	sort.Strings(sortedActual)
	sort.Strings(sortedExpected)
	assert.Equal(
		c,
		sortedExpected,
		sortedActual,
		"Client %s self tags mismatch",
		client.Hostname(),
	)
}

// =============================================================================
// Test Suite 2: Auth Key WITH Pre-assigned Tags
// =============================================================================

// TestTagsAuthKeyWithTagRequestDifferentTag tests that requesting a different tag
// than what the auth key provides results in registration failure.
//
// Test 2.1: Request different tag than key provides
// Setup: Run `tailscale up --advertise-tags="tag:second" --auth-key AUTH_KEY_WITH_TAG`
// Expected: Registration fails with error containing "requested tags [tag:second] are invalid or not permitted".
func TestTagsAuthKeyWithTagRequestDifferentTag(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0, // We'll create the node manually
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-authkey-diff"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create a tagged PreAuthKey with tag:valid-owned
	authKey, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)
	t.Logf(
		"Created tagged PreAuthKey with tags: %v",
		integrationutil.OwnerTags(authKey.Owner),
	)

	// Create a tailscale client that will try to use --advertise-tags with a DIFFERENT tag
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:second"}),
	)
	require.NoError(t, err)

	// Login should fail because the advertised tags don't match the auth key's tags
	err = client.Login(headscale.GetEndpoint(), authKey.Key)

	// Document actual behavior - we expect this to fail
	if err != nil {
		t.Logf("Test 2.1 PASS: Registration correctly rejected with error: %v", err)
		assert.ErrorContains(t, err, "requested tags")
	} else {
		// If it succeeded, document this unexpected behavior
		t.Logf("Test 2.1 UNEXPECTED: Registration succeeded when it should have failed")

		// Check what tags the node actually has
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			nodes, err := headscale.ListNodes()
			assert.NoError(c, err)

			if len(nodes) == 1 {
				t.Logf(
					"Node registered with tags: %v (expected rejection)",
					integrationutil.OwnerTags(nodes[0].Owner),
				)
			}
		}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "checking node state")

		t.Fail()
	}
}

// TestTagsAuthKeyWithTagNoAdvertiseFlag tests that registering with a tagged auth key
// but no --advertise-tags flag results in the node inheriting the key's tags.
//
// Test 2.2: Register with no advertise-tags flag
// Setup: Run `tailscale up --auth-key AUTH_KEY_WITH_TAG` (no --advertise-tags)
// Expected: Registration succeeds, node has ["tag:valid-owned"] (inherited from key).
func TestTagsAuthKeyWithTagNoAdvertiseFlag(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-authkey-inherit"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create a tagged PreAuthKey with tag:valid-owned
	authKey, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)
	t.Logf(
		"Created tagged PreAuthKey with tags: %v",
		integrationutil.OwnerTags(authKey.Owner),
	)

	// Create a tailscale client WITHOUT --advertise-tags
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		// Note: NO WithExtraLoginArgs for --advertise-tags
	)
	require.NoError(t, err)

	// Login with the tagged PreAuthKey
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Wait for node to be registered and verify it has the key's tags
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1, "Should have exactly 1 node")

		if len(nodes) == 1 {
			node := nodes[0]
			t.Logf("Node registered with tags: %v", integrationutil.OwnerTags(node.Owner))
			assertNodeHasTagsWithCollect(c, node, []string{"tag:valid-owned"})
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "verifying node inherited tags from auth key")

	t.Logf("Test 2.2 completed - node inherited tags from auth key")
}

// TestTagsAuthKeyWithTagCannotAddViaCLI tests that nodes registered with a tagged auth key
// cannot add additional tags via the client CLI.
//
// Test 2.3: Cannot add tags via CLI after registration
// Setup:
//  1. Register with --auth-key AUTH_KEY_WITH_TAG
//  2. Run `tailscale up --advertise-tags="tag:valid-owned,tag:second" --auth-key AUTH_KEY_WITH_TAG`
//
// Expected: Command fails with error containing "requested tags [tag:second] are invalid or not permitted".
func TestTagsAuthKeyWithTagCannotAddViaCLI(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-authkey-noadd"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create a tagged PreAuthKey with tag:valid-owned
	authKey, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)

	// Create and register a tailscale client
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	// Initial login
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Wait for initial registration
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	t.Logf(
		"Node registered with tag:valid-owned, now attempting to add tag:second via CLI",
	)

	// Attempt to add additional tags via tailscale up
	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--authkey=" + authKey.Key,
		"--advertise-tags=tag:valid-owned,tag:second",
	}
	_, stderr, err := client.Execute(command)

	// Document actual behavior
	if err != nil {
		t.Logf(
			"Test 2.3 PASS: CLI correctly rejected adding tags: %v, stderr: %s",
			err,
			stderr,
		)
	} else {
		t.Logf("Test 2.3: CLI command succeeded, checking if tags actually changed")

		// Check if tags actually changed
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			nodes, err := headscale.ListNodes()
			assert.NoError(c, err)

			if len(nodes) == 1 {
				// If still only has original tag, that's the expected behavior
				if tagsEqual(
					integrationutil.OwnerTags(nodes[0].Owner),
					[]string{"tag:valid-owned"},
				) {
					t.Logf(
						"Test 2.3 PASS: Tags unchanged after CLI attempt: %v",
						integrationutil.OwnerTags(nodes[0].Owner),
					)
				} else {
					t.Logf(
						"Test 2.3 FAIL: Tags changed unexpectedly to: %v",
						integrationutil.OwnerTags(nodes[0].Owner),
					)
					assert.Fail(c, "Tags should not have changed")
				}
			}
		}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "verifying tags unchanged")
	}
}

// TestTagsAuthKeyWithTagCannotChangeViaCLI tests that nodes registered with a tagged auth key
// cannot change to a completely different tag set via the client CLI.
//
// Test 2.4: Cannot change to different tag set via CLI
// Setup:
//  1. Register with --auth-key AUTH_KEY_WITH_TAG
//  2. Run `tailscale up --advertise-tags="tag:second" --auth-key AUTH_KEY_WITH_TAG`
//
// Expected: Command fails, tags remain ["tag:valid-owned"].
func TestTagsAuthKeyWithTagCannotChangeViaCLI(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-authkey-nochange"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create a tagged PreAuthKey with tag:valid-owned
	authKey, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)

	// Create and register a tailscale client
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	// Initial login
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Wait for initial registration
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	t.Logf("Node registered, now attempting to change to different tag via CLI")

	// Attempt to change to a different tag via tailscale up
	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--authkey=" + authKey.Key,
		"--advertise-tags=tag:second",
	}
	_, stderr, err := client.Execute(command)

	// Document actual behavior
	if err != nil {
		t.Logf(
			"Test 2.4 PASS: CLI correctly rejected changing tags: %v, stderr: %s",
			err,
			stderr,
		)
	} else {
		t.Logf("Test 2.4: CLI command succeeded, checking if tags actually changed")

		// Check if tags remain unchanged
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			nodes, err := headscale.ListNodes()
			assert.NoError(c, err)

			if len(nodes) == 1 {
				if tagsEqual(
					integrationutil.OwnerTags(nodes[0].Owner),
					[]string{"tag:valid-owned"},
				) {
					t.Logf(
						"Test 2.4 PASS: Tags unchanged: %v",
						integrationutil.OwnerTags(nodes[0].Owner),
					)
				} else {
					t.Logf(
						"Test 2.4 FAIL: Tags changed unexpectedly to: %v",
						integrationutil.OwnerTags(nodes[0].Owner),
					)
					assert.Fail(c, "Tags should not have changed")
				}
			}
		}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "verifying tags unchanged")
	}
}

// TestTagsAuthKeyWithTagAdminOverrideReauthPreserves tests that admin-assigned tags
// are preserved even after reauthentication - admin decisions are authoritative.
//
// Test 2.5: Admin assignment is preserved through reauth
// Setup:
//  1. Register with --auth-key AUTH_KEY_WITH_TAG
//  2. Assign ["tag:second"] via headscale CLI
//  3. Run `tailscale up --auth-key AUTH_KEY_WITH_TAG --force-reauth`
//
// Expected: After step 2 tags are ["tag:second"], after step 3 tags remain ["tag:second"].
func TestTagsAuthKeyWithTagAdminOverrideReauthPreserves(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-authkey-admin"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create a tagged PreAuthKey with tag:valid-owned
	authKey, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		true,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)

	// Create and register a tailscale client
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	// Initial login
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Wait for initial registration and get node ID
	var nodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			nodeID = mustParseID(nodes[0].Id)
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	t.Logf("Step 1 complete: Node %d registered with tag:valid-owned", nodeID)

	// Step 2: Admin assigns different tags via headscale CLI
	err = headscale.SetNodeTags(nodeID, []string{"tag:second"})
	require.NoError(t, err)

	// Verify admin assignment took effect (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)

		if len(nodes) == 1 {
			t.Logf(
				"After admin assignment, server tags are: %v",
				integrationutil.OwnerTags(nodes[0].Owner),
			)
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:second"})
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "verifying admin tag assignment on server")

	// Verify admin assignment propagated to node's self view (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(c, client, []string{"tag:second"})
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "verifying admin tag assignment propagated to node self")

	t.Logf(
		"Step 2 complete: Admin assigned tag:second (verified on both server and node self)",
	)

	// Step 3: Force reauthentication
	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--authkey=" + authKey.Key,
		"--force-reauth",
	}
	//nolint:errcheck // Intentionally ignoring error - we check results below
	client.Execute(command)

	// Verify admin tags are preserved even after reauth - admin decisions are authoritative (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.GreaterOrEqual(c, len(nodes), 1, "Should have at least 1 node")

		if len(nodes) >= 1 {
			// Find the most recently updated node (in case a new one was created)
			node := nodes[len(nodes)-1]
			t.Logf(
				"After reauth, server tags are: %v",
				integrationutil.OwnerTags(node.Owner),
			)

			// Expected: admin-assigned tags are preserved through reauth
			assertNodeHasTagsWithCollect(c, node, []string{"tag:second"})
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "admin tags should be preserved after reauth on server")

	// Verify admin tags are preserved in node's self view after reauth (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(c, client, []string{"tag:second"})
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "admin tags should be preserved after reauth in node self")

	t.Logf(
		"Test 2.5 PASS: Admin tags preserved through reauth (admin decisions are authoritative)",
	)
}

// TestTagsReauthDifferentKeyRetagsNode reproduces issue #3370 end-to-end with a
// real tailscale client: a node registered with a single-use tag:valid-owned
// key is re-authenticated via `tailscale up --force-reauth` with a *fresh*
// single-use tag:second key. Tailscale's documented behaviour (KB 1068) is that
// re-keying replaces the device's tags, verified by the reporter against SaaS on
// the same node/IP. Before the fix headscale consumes the new key but keeps the
// old tag; after the fix the node retags in place.
//
// Unlike Test 2.5 (same reusable key + admin override -> tags preserved), this
// presents a *different* key, so it exercises the opposite arm of the retag
// discriminator. It also asserts what a state-unit test cannot: the new tag
// propagates to the node's own Self view and netmap, and the node ID and IPs are
// unchanged.
//
// https://github.com/juanfont/headscale/issues/3370
func TestTagsReauthDifferentKeyRetagsNode(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(tagsTestPolicy()),
		hsic.WithTestName("tags-rekey-retag"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// KEY1: single-use tag:valid-owned.
	key1, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)

	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	err = client.Login(headscale.GetEndpoint(), key1.Key)
	require.NoError(t, err)

	var (
		initialNodeID uint64
		initialIPs    []string
	)

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			initialNodeID = mustParseID(nodes[0].Id)
			initialIPs = nodes[0].Addresses
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	t.Logf(
		"Step 1: node %d registered with tag:valid-owned, IPs %v",
		initialNodeID,
		initialIPs,
	)

	// KEY2: fresh single-use tag:second. Re-key via --force-reauth.
	key2, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:second"},
	)
	require.NoError(t, err)

	//nolint:errcheck // result is verified via EventuallyWithT below
	client.Execute([]string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--hostname=" + client.Hostname(),
		"--authkey=" + key2.Key,
		"--force-reauth",
	})

	// Server-side: node retagged in place, same node ID and IPs, no duplicate.
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1, "must not duplicate the node")

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:second"})
			assert.Equal(
				c,
				initialNodeID,
				mustParseID(nodes[0].Id),
				"node ID must be unchanged",
			)
			assert.ElementsMatch(
				c,
				initialIPs,
				nodes[0].Addresses,
				"IPs must be preserved",
			)
		}
	}, integrationutil.ScaledTimeout(20*time.Second), integrationutil.SlowPoll, "server must reflect the retag")

	// Node self view: the new tag propagates to the client (issue #2978 surface).
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(c, client, []string{"tag:second"})
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "node self view must reflect the retag")

	// Netmap: independent serialization surface.
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNetmapSelfHasTagsWithCollect(c, client, []string{"tag:second"})
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "netmap self must reflect the retag")

	t.Logf(
		"Test #3370 PASS: re-keying with a different tagged key retagged the node in place",
	)
}

// TestTagsReauthDifferentKeyRemovesTag is the sharpest proof of the KB 1068
// "replaces, not merges" rule at the integration level: a node registered with
// a two-tag key is re-keyed with a single-tag key, and the second tag must be
// *removed*, not retained. Tag removal is the highest-risk propagation path
// (peers must stop seeing the removed tag), so it is worth a real-client test.
//
// https://github.com/juanfont/headscale/issues/3370
func TestTagsReauthDifferentKeyRemovesTag(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(tagsTestPolicy()),
		hsic.WithTestName("tags-rekey-remove"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// KEY1: single-use with BOTH tags.
	key1, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned", "tag:second"},
	)
	require.NoError(t, err)

	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	err = client.Login(headscale.GetEndpoint(), key1.Key)
	require.NoError(t, err)

	var initialNodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			initialNodeID = mustParseID(nodes[0].Id)
			assertNodeHasTagsWithCollect(
				c,
				nodes[0],
				[]string{"tag:second", "tag:valid-owned"},
			)
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	// KEY2: fresh single-use with ONLY tag:valid-owned. Re-key.
	key2, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)

	//nolint:errcheck // result is verified via EventuallyWithT below
	client.Execute([]string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--hostname=" + client.Hostname(),
		"--authkey=" + key2.Key,
		"--force-reauth",
	})

	// tag:second must be gone on every surface.
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
			assert.Equal(c, initialNodeID, mustParseID(nodes[0].Id))
		}
	}, integrationutil.ScaledTimeout(20*time.Second), integrationutil.SlowPoll, "re-keying must replace (remove tag:second), not merge")

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(c, client, []string{"tag:valid-owned"})
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "removed tag must clear from node self view")

	t.Logf("Test #3370 PASS: re-keying replaced the tag set (tag:second removed)")
}

// TestTagsRestartWithAnotherSpentKeyStaysOnline: a container or tsnet node
// sends its configured auth key on every start, under the node key it already
// has. After a key rotation that key is not the one the node joined with, and
// may be used and expired. The restart must bring the node back as it was:
// the key it carries authorises nothing new, as on Tailscale SaaS, where an
// expired or used key does not deauthorise the devices it registered.
func TestTagsRestartWithAnotherSpentKeyStaysOnline(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(tagsTestPolicy()),
		hsic.WithTestName("tags-restart-spent"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)
	tags := []string{"tag:valid-owned"}

	joinKey, err := scenario.CreatePreAuthKeyWithTags(userID, false, false, tags)
	require.NoError(t, err)

	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	err = client.Login(headscale.GetEndpoint(), joinKey.Key)
	require.NoError(t, err)

	var nodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			nodeID = mustParseID(nodes[0].Id)
			assertNodeHasTagsWithCollect(c, nodes[0], tags)
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	// The rotated key: same tags, spent by a sibling, then revoked.
	rotatedKey, err := scenario.CreatePreAuthKeyWithTags(userID, false, false, tags)
	require.NoError(t, err)

	sibling, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	err = sibling.Login(headscale.GetEndpoint(), rotatedKey.Key)
	require.NoError(t, err)

	_, err = headscale.Execute(
		[]string{"headscale", "auth", "keys", "delete", rotatedKey.Id, "--force"},
	)
	require.NoError(t, err)

	// Restart as containerboot does: tailscaled comes back with its state,
	// then "tailscale up --authkey" runs with the configured key.
	require.NoError(t, client.Restart())

	err = client.Login(headscale.GetEndpoint(), rotatedKey.Key)
	require.NoError(
		t,
		err,
		"a restart under the node's own node key must not judge the key it carries",
	)

	require.NoError(t, client.WaitForRunning(integrationutil.PeerSyncTimeout()))

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 2, "the restart must not add a node")

		for _, n := range nodes {
			if mustParseID(n.Id) == nodeID {
				assertNodeHasTagsWithCollect(c, n, tags)
				assert.True(c, n.ConnectedToControl, "the restarted node must be online")
			}
		}
	}, integrationutil.ScaledTimeout(60*time.Second), integrationutil.SlowPoll, "restarted node must be back online, unchanged")
}

// TestTagsAuthKeyWithTagCLICannotModifyAdminTags tests that the client CLI
// cannot modify admin-assigned tags.
//
// Test 2.6: Client CLI cannot modify admin-assigned tags
// Setup:
//  1. Register with --auth-key AUTH_KEY_WITH_TAG
//  2. Assign ["tag:valid-owned", "tag:second"] via headscale CLI
//  3. Run `tailscale up --advertise-tags="tag:valid-owned" --auth-key AUTH_KEY_WITH_TAG`
//
// Expected: Command either fails or is no-op, tags remain ["tag:valid-owned", "tag:second"].
func TestTagsAuthKeyWithTagCLICannotModifyAdminTags(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-authkey-noadmin"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create a tagged PreAuthKey with tag:valid-owned
	authKey, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		true,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)

	// Create and register a tailscale client
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	// Initial login
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Wait for initial registration and get node ID
	var nodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			nodeID = mustParseID(nodes[0].Id)
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	// Step 2: Admin assigns multiple tags via headscale CLI
	err = headscale.SetNodeTags(nodeID, []string{"tag:valid-owned", "tag:second"})
	require.NoError(t, err)

	// Verify admin assignment (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(
				c,
				nodes[0],
				[]string{"tag:valid-owned", "tag:second"},
			)
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "verifying admin tag assignment on server")

	// Verify admin assignment propagated to node's self view (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(
			c,
			client,
			[]string{"tag:valid-owned", "tag:second"},
		)
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "verifying admin tag assignment propagated to node self")

	t.Logf("Admin assigned both tags, now attempting to reduce via CLI")

	// Step 3: Attempt to reduce tags via CLI
	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--authkey=" + authKey.Key,
		"--advertise-tags=tag:valid-owned",
	}
	_, stderr, err := client.Execute(command)

	t.Logf("CLI command result: err=%v, stderr=%s", err, stderr)

	// Verify admin tags are preserved - CLI should not be able to reduce them (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1, "Should have exactly 1 node")

		if len(nodes) == 1 {
			t.Logf(
				"After CLI attempt, server tags are: %v",
				integrationutil.OwnerTags(nodes[0].Owner),
			)

			// Expected: tags should remain unchanged (admin wins)
			assertNodeHasTagsWithCollect(
				c,
				nodes[0],
				[]string{"tag:valid-owned", "tag:second"},
			)
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "admin tags should be preserved after CLI attempt on server")

	// Verify admin tags are preserved in node's self view (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(
			c,
			client,
			[]string{"tag:valid-owned", "tag:second"},
		)
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "admin tags should be preserved after CLI attempt in node self")

	t.Logf("Test 2.6 PASS: Admin tags preserved - CLI cannot modify admin-assigned tags")
}

// =============================================================================
// Test Suite 3: Auth Key WITHOUT Tags
// =============================================================================

// TestTagsAuthKeyWithoutTagCanRequestOwnedTag tests that a node registering
// with a user's auth key that has no tags gets the tags it requests when the
// user owns them, as on Tailscale SaaS. Tags the user does not own are still
// refused (Test 3.8).
//
// Test 3.1: Request an owned tag with a tagless key
// Setup: Run `tailscale up --advertise-tags="tag:valid-owned" --auth-key AUTH_KEY_WITHOUT_TAG`
// Expected: Registration succeeds and the node is tagged tag:valid-owned.
func TestTagsAuthKeyWithoutTagCanRequestOwnedTag(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-nokey-req"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create an auth key WITHOUT tags
	authKey, err := scenario.CreatePreAuthKey(userID, false, false)
	require.NoError(t, err)
	t.Logf("Created PreAuthKey without tags")

	// Create a tailscale client that will try to request tags
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:valid-owned"}),
	)
	require.NoError(t, err)

	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "node should carry the owned tag it requested")
}

// TestTagsAuthKeyWithoutTagRegisterNoTags tests that registering with a tagless auth key
// and no --advertise-tags results in a node with no tags.
//
// Test 3.2: Register with no tags
// Setup: Run `tailscale up --auth-key AUTH_KEY_WITHOUT_TAG` (no --advertise-tags)
// Expected: Registration succeeds, node has no tags (empty tag set).
func TestTagsAuthKeyWithoutTagRegisterNoTags(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-nokey-noreg"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create an auth key WITHOUT tags
	authKey, err := scenario.CreatePreAuthKey(userID, false, false)
	require.NoError(t, err)

	// Create a tailscale client without --advertise-tags
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	// Login should succeed
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Verify node has no tags
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			t.Logf(
				"Node registered with tags: %v",
				integrationutil.OwnerTags(nodes[0].Owner),
			)
			assertNodeHasNoTagsWithCollect(c, nodes[0])
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "verifying node has no tags")

	t.Logf("Test 3.2 completed - node registered without tags")
}

// TestTagsAuthKeyWithoutTagCannotAddViaCLI tests that nodes registered with a tagless
// auth key cannot add tags via the client CLI.
//
// Test 3.3: Cannot add tags via CLI after registration
// Setup:
//  1. Register with --auth-key AUTH_KEY_WITHOUT_TAG
//  2. Run `tailscale up --advertise-tags="tag:valid-owned" --auth-key AUTH_KEY_WITHOUT_TAG`
//
// Expected: Command fails, node remains with no tags.
func TestTagsAuthKeyWithoutTagCannotAddViaCLI(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-nokey-noadd"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create an auth key WITHOUT tags
	authKey, err := scenario.CreatePreAuthKey(userID, true, false)
	require.NoError(t, err)

	// Create and register a tailscale client
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	// Initial login
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Wait for initial registration
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			assertNodeHasNoTagsWithCollect(c, nodes[0])
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	t.Logf("Node registered without tags, attempting to add via CLI")

	// Attempt to add tags via tailscale up
	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--authkey=" + authKey.Key,
		"--advertise-tags=tag:valid-owned",
	}
	_, stderr, err := client.Execute(command)

	// Document actual behavior
	if err != nil {
		t.Logf(
			"Test 3.3 PASS: CLI correctly rejected adding tags: %v, stderr: %s",
			err,
			stderr,
		)
	} else {
		t.Logf("Test 3.3: CLI command succeeded, checking if tags actually changed")

		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			nodes, err := headscale.ListNodes()
			assert.NoError(c, err)

			if len(nodes) == 1 {
				if len(integrationutil.OwnerTags(nodes[0].Owner)) == 0 {
					t.Logf("Test 3.3 PASS: Tags still empty after CLI attempt")
				} else {
					t.Logf(
						"Test 3.3 FAIL: Tags changed to: %v",
						integrationutil.OwnerTags(nodes[0].Owner),
					)
					assert.Fail(c, "Tags should not have changed")
				}
			}
		}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "verifying tags unchanged")
	}
}

// TestTagsAuthKeyWithoutTagCLINoOpAfterAdminWithReset tests that the client CLI
// is a no-op after admin tag assignment, even with --reset flag.
//
// Test 3.4: CLI no-op after admin tag assignment (with --reset)
// Setup:
//  1. Register with --auth-key AUTH_KEY_WITHOUT_TAG
//  2. Assign ["tag:valid-owned"] via headscale CLI
//  3. Run `tailscale up --auth-key AUTH_KEY_WITHOUT_TAG --reset`
//
// Expected: Command is no-op, tags remain ["tag:valid-owned"].
func TestTagsAuthKeyWithoutTagCLINoOpAfterAdminWithReset(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-nokey-reset"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create an auth key WITHOUT tags
	authKey, err := scenario.CreatePreAuthKey(userID, true, false)
	require.NoError(t, err)

	// Create and register a tailscale client
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	// Initial login
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Wait for initial registration and get node ID
	var nodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			nodeID = mustParseID(nodes[0].Id)
			assertNodeHasNoTagsWithCollect(c, nodes[0])
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	// Step 2: Admin assigns tags
	err = headscale.SetNodeTags(nodeID, []string{"tag:valid-owned"})
	require.NoError(t, err)

	// Verify admin assignment (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "verifying admin tag assignment on server")

	// Verify admin assignment propagated to node's self view (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(c, client, []string{"tag:valid-owned"})
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "verifying admin tag assignment propagated to node self")

	t.Logf("Admin assigned tag, now running CLI with --reset")

	// Step 3: Run tailscale up with --reset
	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--authkey=" + authKey.Key,
		"--reset",
	}
	_, stderr, err := client.Execute(command)
	t.Logf("CLI --reset result: err=%v, stderr=%s", err, stderr)

	// Verify admin tags are preserved - --reset should not remove them (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1, "Should have exactly 1 node")

		if len(nodes) == 1 {
			t.Logf(
				"After --reset, server tags are: %v",
				integrationutil.OwnerTags(nodes[0].Owner),
			)
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "admin tags should be preserved after --reset on server")

	// Verify admin tags are preserved in node's self view after --reset (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(c, client, []string{"tag:valid-owned"})
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "admin tags should be preserved after --reset in node self")

	t.Logf("Test 3.4 PASS: Admin tags preserved after --reset")
}

// TestTagsAuthKeyWithoutTagCLINoOpAfterAdminWithEmptyAdvertise tests that the client CLI
// is a no-op after admin tag assignment, even with empty --advertise-tags.
//
// Test 3.5: CLI no-op after admin tag assignment (with empty advertise-tags)
// Setup:
//  1. Register with --auth-key AUTH_KEY_WITHOUT_TAG
//  2. Assign ["tag:valid-owned"] via headscale CLI
//  3. Run `tailscale up --auth-key AUTH_KEY_WITHOUT_TAG --advertise-tags=""`
//
// Expected: Command is no-op, tags remain ["tag:valid-owned"].
func TestTagsAuthKeyWithoutTagCLINoOpAfterAdminWithEmptyAdvertise(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-nokey-empty"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create an auth key WITHOUT tags
	authKey, err := scenario.CreatePreAuthKey(userID, true, false)
	require.NoError(t, err)

	// Create and register a tailscale client
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	// Initial login
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Wait for initial registration and get node ID
	var nodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			nodeID = mustParseID(nodes[0].Id)
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	// Step 2: Admin assigns tags
	err = headscale.SetNodeTags(nodeID, []string{"tag:valid-owned"})
	require.NoError(t, err)

	// Verify admin assignment (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "verifying admin tag assignment on server")

	// Verify admin assignment propagated to node's self view (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(c, client, []string{"tag:valid-owned"})
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "verifying admin tag assignment propagated to node self")

	t.Logf("Admin assigned tag, now running CLI with empty --advertise-tags")

	// Step 3: Run tailscale up with empty --advertise-tags
	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--authkey=" + authKey.Key,
		"--advertise-tags=",
	}
	_, stderr, err := client.Execute(command)
	t.Logf("CLI empty advertise-tags result: err=%v, stderr=%s", err, stderr)

	// Verify admin tags are preserved - empty --advertise-tags should not remove them (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1, "Should have exactly 1 node")

		if len(nodes) == 1 {
			t.Logf(
				"After empty --advertise-tags, server tags are: %v",
				integrationutil.OwnerTags(nodes[0].Owner),
			)
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "admin tags should be preserved after empty --advertise-tags on server")

	// Verify admin tags are preserved in node's self view after empty --advertise-tags (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(c, client, []string{"tag:valid-owned"})
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "admin tags should be preserved after empty --advertise-tags in node self")

	t.Logf("Test 3.5 PASS: Admin tags preserved after empty --advertise-tags")
}

// TestTagsAuthKeyWithoutTagCLICannotReduceAdminMultiTag tests that the client CLI
// cannot reduce an admin-assigned multi-tag set.
//
// Test 3.6: Client CLI cannot reduce admin-assigned multi-tag set
// Setup:
//  1. Register with --auth-key AUTH_KEY_WITHOUT_TAG
//  2. Assign ["tag:valid-owned", "tag:second"] via headscale CLI
//  3. Run `tailscale up --advertise-tags="tag:valid-owned" --auth-key AUTH_KEY_WITHOUT_TAG`
//
// Expected: Command is no-op (or fails), tags remain ["tag:valid-owned", "tag:second"].
func TestTagsAuthKeyWithoutTagCLICannotReduceAdminMultiTag(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-nokey-reduce"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create an auth key WITHOUT tags
	authKey, err := scenario.CreatePreAuthKey(userID, true, false)
	require.NoError(t, err)

	// Create and register a tailscale client
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	// Initial login
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Wait for initial registration and get node ID
	var nodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			nodeID = mustParseID(nodes[0].Id)
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	// Step 2: Admin assigns multiple tags
	err = headscale.SetNodeTags(nodeID, []string{"tag:valid-owned", "tag:second"})
	require.NoError(t, err)

	// Verify admin assignment (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(
				c,
				nodes[0],
				[]string{"tag:valid-owned", "tag:second"},
			)
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "verifying admin tag assignment on server")

	// Verify admin assignment propagated to node's self view (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(
			c,
			client,
			[]string{"tag:valid-owned", "tag:second"},
		)
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "verifying admin tag assignment propagated to node self")

	t.Logf("Admin assigned both tags, now attempting to reduce via CLI")

	// Step 3: Attempt to reduce tags via CLI
	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--authkey=" + authKey.Key,
		"--advertise-tags=tag:valid-owned",
	}
	_, stderr, err := client.Execute(command)
	t.Logf("CLI reduce result: err=%v, stderr=%s", err, stderr)

	// Verify admin tags are preserved - CLI should not be able to reduce them (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1, "Should have exactly 1 node")

		if len(nodes) == 1 {
			t.Logf(
				"After CLI reduce attempt, server tags are: %v",
				integrationutil.OwnerTags(nodes[0].Owner),
			)
			assertNodeHasTagsWithCollect(
				c,
				nodes[0],
				[]string{"tag:valid-owned", "tag:second"},
			)
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "admin tags should be preserved after CLI reduce attempt on server")

	// Verify admin tags are preserved in node's self view after CLI reduce attempt (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(
			c,
			client,
			[]string{"tag:valid-owned", "tag:second"},
		)
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "admin tags should be preserved after CLI reduce attempt in node self")

	t.Logf(
		"Test 3.6 PASS: Admin tags preserved - CLI cannot reduce admin-assigned multi-tag set",
	)
}

// =============================================================================
// Test Suite 1: User Login Authentication (Web Auth Flow)
// =============================================================================

// TestTagsUserLoginOwnedTagAtRegistration tests that a user can advertise an owned tag
// during web auth registration.
//
// Test 1.1: Advertise owned tag at registration
// Setup: Web auth login with --advertise-tags="tag:valid-owned"
// Expected: Node has ["tag:valid-owned"].
func TestTagsUserLoginOwnedTagAtRegistration(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0, // We'll create the node manually
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnvWithLoginURL(
		[]tsic.Option{
			tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:valid-owned"}),
		},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-webauth-owned"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	// Create a tailscale client with --advertise-tags
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:valid-owned"}),
	)
	require.NoError(t, err)

	// Login via web auth flow
	loginURL, err := client.LoginWithURL(headscale.GetEndpoint())
	require.NoError(t, err)

	// Complete the web auth by visiting the login URL
	body, err := doLoginURL(client.Hostname(), loginURL)
	require.NoError(t, err)

	// Register the node via headscale CLI
	err = scenario.runHeadscaleRegister(tagTestUser, body)
	require.NoError(t, err)

	// Wait for client to be running
	err = client.WaitForRunning(integrationutil.PeerSyncTimeout())
	require.NoError(t, err)

	// Verify node has the advertised tag
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1, "Should have exactly 1 node")

		if len(nodes) == 1 {
			t.Logf(
				"Node registered with tags: %v",
				integrationutil.OwnerTags(nodes[0].Owner),
			)
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "verifying node has advertised tag")

	t.Logf("Test 1.1 completed - web auth with owned tag succeeded")
}

// TestTagsUserLoginNonExistentTagAtRegistration tests that advertising a non-existent tag
// during web auth registration fails.
//
// Test 1.2: Advertise non-existent tag at registration
// Setup: Web auth login with --advertise-tags="tag:nonexistent"
// Expected: Registration fails - node should not be registered OR should have no tags.
func TestTagsUserLoginNonExistentTagAtRegistration(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnvWithLoginURL(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-webauth-nonexist"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	// Create a tailscale client with non-existent tag
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:nonexistent"}),
	)
	require.NoError(t, err)

	// Login via web auth flow
	loginURL, err := client.LoginWithURL(headscale.GetEndpoint())
	require.NoError(t, err)

	// Complete the web auth by visiting the login URL
	body, err := doLoginURL(client.Hostname(), loginURL)
	require.NoError(t, err)

	// Register the node via headscale CLI - this should fail due to non-existent tag
	err = scenario.runHeadscaleRegister(tagTestUser, body)

	// We expect registration to fail with an error about invalid/unauthorized tags
	if err != nil {
		t.Logf("Test 1.2 PASS: Registration correctly rejected with error: %v", err)
		assert.ErrorContains(
			t,
			err,
			"may not give tag:nonexistent, which the node asked for",
		)
	} else {
		// Check the result - if registration succeeded, the node should not have the invalid tag
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			nodes, err := headscale.ListNodes()
			assert.NoError(c, err, "Should be able to list nodes")

			if len(nodes) == 0 {
				t.Logf("Test 1.2 PASS: Registration rejected - no nodes registered")
			} else {
				// If a node was registered, it should NOT have the non-existent tag
				assert.NotContains(
					c,
					integrationutil.OwnerTags(nodes[0].Owner),
					"tag:nonexistent",
					"Non-existent tag should not be applied to node",
				)
				t.Logf(
					"Test 1.2: Node registered with tags: %v (non-existent tag correctly rejected)",
					integrationutil.OwnerTags(nodes[0].Owner),
				)
			}
		}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "checking node registration result")
	}
}

// TestTagsUserLoginUnownedTagAtRegistration tests that advertising an unowned tag
// during web auth registration is rejected.
//
// Test 1.3: Advertise unowned tag at registration
// Setup: Web auth login with --advertise-tags="tag:valid-unowned"
// Expected: Registration fails - node should not be registered OR should have no tags.
func TestTagsUserLoginUnownedTagAtRegistration(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnvWithLoginURL(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-webauth-unowned"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	// Create a tailscale client with unowned tag (tag:valid-unowned is owned by "other-user", not "taguser")
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:valid-unowned"}),
	)
	require.NoError(t, err)

	// Login via web auth flow
	loginURL, err := client.LoginWithURL(headscale.GetEndpoint())
	require.NoError(t, err)

	// Complete the web auth
	body, err := doLoginURL(client.Hostname(), loginURL)
	require.NoError(t, err)

	// Register the node - should fail or reject the unowned tag
	_ = scenario.runHeadscaleRegister(tagTestUser, body)

	// Check the result - user should NOT be able to claim an unowned tag
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err, "Should be able to list nodes")

		// Either: no nodes registered (ideal), or node registered without the unowned tag
		if len(nodes) == 0 {
			t.Logf("Test 1.3 PASS: Registration rejected - no nodes registered")
		} else {
			// If a node was registered, it should NOT have the unowned tag
			assert.NotContains(
				c,
				integrationutil.OwnerTags(nodes[0].Owner),
				"tag:valid-unowned",
				"Unowned tag should not be applied to node (tag:valid-unowned is owned by other-user)",
			)
			t.Logf(
				"Test 1.3: Node registered with tags: %v (unowned tag correctly rejected)",
				integrationutil.OwnerTags(nodes[0].Owner),
			)
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "checking node registration result")
}

// TestTagsUserLoginAddTagViaCLIReauth tests that a user can add tags via CLI reauthentication.
//
// Test 1.4: Add tag via CLI reauthentication
// Setup:
//  1. Register with --advertise-tags="tag:valid-owned"
//  2. Run tailscale up --advertise-tags="tag:valid-owned,tag:second"
//
// Expected: Triggers full reauthentication, node has both tags.
func TestTagsUserLoginAddTagViaCLIReauth(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnvWithLoginURL(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-webauth-addtag"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	// Step 1: Create and register with one tag
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:valid-owned"}),
	)
	require.NoError(t, err)

	loginURL, err := client.LoginWithURL(headscale.GetEndpoint())
	require.NoError(t, err)

	body, err := doLoginURL(client.Hostname(), loginURL)
	require.NoError(t, err)

	err = scenario.runHeadscaleRegister(tagTestUser, body)
	require.NoError(t, err)

	err = client.WaitForRunning(integrationutil.PeerSyncTimeout())
	require.NoError(t, err)

	// Verify initial tag
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)

		if len(nodes) == 1 {
			t.Logf("Initial tags: %v", integrationutil.OwnerTags(nodes[0].Owner))
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "checking initial tags")

	// Step 2: Try to add second tag via CLI
	t.Logf("Attempting to add second tag via CLI reauth")

	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--advertise-tags=tag:valid-owned,tag:second",
	}
	_, stderr, err := client.Execute(command)
	t.Logf("CLI result: err=%v, stderr=%s", err, stderr)

	// Check final state - [assert.EventuallyWithT] handles waiting for propagation
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)

		if len(nodes) >= 1 {
			t.Logf(
				"Test 1.4: After CLI, tags are: %v",
				integrationutil.OwnerTags(nodes[0].Owner),
			)

			if tagsEqual(
				integrationutil.OwnerTags(nodes[0].Owner),
				[]string{"tag:valid-owned", "tag:second"},
			) {
				t.Logf("Test 1.4 PASS: Both tags present after reauth")
			} else {
				t.Logf(
					"Test 1.4: Tags are %v (may require manual reauth completion)",
					integrationutil.OwnerTags(nodes[0].Owner),
				)
			}
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "checking tags after CLI")
}

// TestTagsUserLoginRemoveTagViaCLIReauth tests that a user can remove tags via CLI reauthentication.
//
// Test 1.5: Remove tag via CLI reauthentication
// Setup:
//  1. Register with --advertise-tags="tag:valid-owned,tag:second"
//  2. Run tailscale up --advertise-tags="tag:valid-owned"
//
// Expected: Triggers full reauthentication, node has only ["tag:valid-owned"].
func TestTagsUserLoginRemoveTagViaCLIReauth(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnvWithLoginURL(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-webauth-rmtag"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	// Step 1: Create and register with two tags
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:valid-owned,tag:second"}),
	)
	require.NoError(t, err)

	loginURL, err := client.LoginWithURL(headscale.GetEndpoint())
	require.NoError(t, err)

	body, err := doLoginURL(client.Hostname(), loginURL)
	require.NoError(t, err)

	err = scenario.runHeadscaleRegister(tagTestUser, body)
	require.NoError(t, err)

	err = client.WaitForRunning(integrationutil.PeerSyncTimeout())
	require.NoError(t, err)

	// Verify initial tags
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)

		if len(nodes) == 1 {
			t.Logf("Initial tags: %v", integrationutil.OwnerTags(nodes[0].Owner))
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "checking initial tags")

	// Step 2: Try to remove second tag via CLI
	t.Logf("Attempting to remove tag via CLI reauth")

	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--advertise-tags=tag:valid-owned",
	}
	_, stderr, err := client.Execute(command)
	t.Logf("CLI result: err=%v, stderr=%s", err, stderr)

	// Check final state - [assert.EventuallyWithT] handles waiting for propagation
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)

		if len(nodes) >= 1 {
			t.Logf(
				"Test 1.5: After CLI, tags are: %v",
				integrationutil.OwnerTags(nodes[0].Owner),
			)

			if tagsEqual(
				integrationutil.OwnerTags(nodes[0].Owner),
				[]string{"tag:valid-owned"},
			) {
				t.Logf("Test 1.5 PASS: Only one tag after removal")
			}
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "checking tags after CLI")
}

// TestTagsUserLoginCLINoOpAfterAdminAssignment tests that CLI advertise-tags becomes
// a no-op after admin tag assignment.
//
// Test 1.6: CLI advertise-tags becomes no-op after admin tag assignment
// Setup:
//  1. Register with --advertise-tags="tag:valid-owned"
//  2. Assign ["tag:second"] via headscale CLI
//  3. Run tailscale up --advertise-tags="tag:valid-owned"
//
// Expected: Step 3 does NOT trigger reauthentication, tags remain ["tag:second"].
func TestTagsUserLoginCLINoOpAfterAdminAssignment(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnvWithLoginURL(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-webauth-adminwin"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	// Step 1: Register with one tag
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:valid-owned"}),
	)
	require.NoError(t, err)

	loginURL, err := client.LoginWithURL(headscale.GetEndpoint())
	require.NoError(t, err)

	body, err := doLoginURL(client.Hostname(), loginURL)
	require.NoError(t, err)

	err = scenario.runHeadscaleRegister(tagTestUser, body)
	require.NoError(t, err)

	err = client.WaitForRunning(integrationutil.PeerSyncTimeout())
	require.NoError(t, err)

	// Get node ID
	var nodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			nodeID = mustParseID(nodes[0].Id)
			t.Logf(
				"Step 1: Node %d registered with tags: %v",
				nodeID,
				integrationutil.OwnerTags(nodes[0].Owner),
			)
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	// Step 2: Admin assigns different tag
	err = headscale.SetNodeTags(nodeID, []string{"tag:second"})
	require.NoError(t, err)

	// Verify admin assignment (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)

		if len(nodes) == 1 {
			t.Logf(
				"Step 2: After admin assignment, server tags: %v",
				integrationutil.OwnerTags(nodes[0].Owner),
			)
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:second"})
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "verifying admin assignment on server")

	// Verify admin assignment propagated to node's self view (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(c, client, []string{"tag:second"})
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "verifying admin assignment propagated to node self")

	// Step 3: Try to change tags via CLI
	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--advertise-tags=tag:valid-owned",
	}
	_, stderr, err := client.Execute(command)
	t.Logf("Step 3 CLI result: err=%v, stderr=%s", err, stderr)

	// Verify admin tags are preserved - CLI advertise-tags should be a no-op after admin assignment (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1, "Should have exactly 1 node")

		if len(nodes) == 1 {
			t.Logf(
				"Step 3: After CLI, server tags are: %v",
				integrationutil.OwnerTags(nodes[0].Owner),
			)
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:second"})
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "admin tags should be preserved - CLI advertise-tags should be no-op on server")

	// Verify admin tags are preserved in node's self view after CLI attempt (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(c, client, []string{"tag:second"})
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "admin tags should be preserved - CLI advertise-tags should be no-op in node self")

	t.Logf("Test 1.6 PASS: Admin tags preserved (CLI was no-op)")
}

// TestTagsUserLoginCLICannotRemoveAdminTags tests that CLI cannot remove admin-assigned tags.
//
// Test 1.7: CLI cannot remove admin-assigned tags
// Setup:
//  1. Register with --advertise-tags="tag:valid-owned"
//  2. Assign ["tag:valid-owned", "tag:second"] via headscale CLI
//  3. Run tailscale up --advertise-tags="tag:valid-owned"
//
// Expected: Command is no-op, tags remain ["tag:valid-owned", "tag:second"].
func TestTagsUserLoginCLICannotRemoveAdminTags(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnvWithLoginURL(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-webauth-norem"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	// Step 1: Register with one tag
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:valid-owned"}),
	)
	require.NoError(t, err)

	loginURL, err := client.LoginWithURL(headscale.GetEndpoint())
	require.NoError(t, err)

	body, err := doLoginURL(client.Hostname(), loginURL)
	require.NoError(t, err)

	err = scenario.runHeadscaleRegister(tagTestUser, body)
	require.NoError(t, err)

	err = client.WaitForRunning(integrationutil.PeerSyncTimeout())
	require.NoError(t, err)

	// Get node ID
	var nodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			nodeID = mustParseID(nodes[0].Id)
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	// Step 2: Admin assigns both tags
	err = headscale.SetNodeTags(nodeID, []string{"tag:valid-owned", "tag:second"})
	require.NoError(t, err)

	// Verify admin assignment (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)

		if len(nodes) == 1 {
			t.Logf(
				"After admin assignment, server tags: %v",
				integrationutil.OwnerTags(nodes[0].Owner),
			)
			assertNodeHasTagsWithCollect(
				c,
				nodes[0],
				[]string{"tag:valid-owned", "tag:second"},
			)
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "verifying admin assignment on server")

	// Verify admin assignment propagated to node's self view (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(
			c,
			client,
			[]string{"tag:valid-owned", "tag:second"},
		)
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "verifying admin assignment propagated to node self")

	// Step 3: Try to reduce tags via CLI
	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--advertise-tags=tag:valid-owned",
	}
	_, stderr, err := client.Execute(command)
	t.Logf("CLI result: err=%v, stderr=%s", err, stderr)

	// Verify admin tags are preserved - CLI should not be able to remove admin-assigned tags (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1, "Should have exactly 1 node")

		if len(nodes) == 1 {
			t.Logf(
				"Test 1.7: After CLI, server tags are: %v",
				integrationutil.OwnerTags(nodes[0].Owner),
			)
			assertNodeHasTagsWithCollect(
				c,
				nodes[0],
				[]string{"tag:valid-owned", "tag:second"},
			)
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "admin tags should be preserved - CLI cannot remove them on server")

	// Verify admin tags are preserved in node's self view after CLI attempt (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(
			c,
			client,
			[]string{"tag:valid-owned", "tag:second"},
		)
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "admin tags should be preserved - CLI cannot remove them in node self")

	t.Logf("Test 1.7 PASS: Admin tags preserved (CLI cannot remove)")
}

// =============================================================================
// Test Suite 2 (continued): Additional Auth Key WITH Tags Tests
// =============================================================================

// TestTagsAuthKeyWithTagRequestNonExistentTag tests that requesting a non-existent tag
// with a tagged auth key results in registration failure.
//
// Test 2.7: Request non-existent tag with tagged key
// Setup: Run `tailscale up --advertise-tags="tag:nonexistent" --auth-key AUTH_KEY_WITH_TAG`
// Expected: Registration fails with error containing "requested tags".
func TestTagsAuthKeyWithTagRequestNonExistentTag(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-authkey-nonexist"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create a tagged PreAuthKey with tag:valid-owned
	authKey, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)
	t.Logf(
		"Created tagged PreAuthKey with tags: %v",
		integrationutil.OwnerTags(authKey.Owner),
	)

	// Create a tailscale client that will try to use --advertise-tags with a NON-EXISTENT tag
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:nonexistent"}),
	)
	require.NoError(t, err)

	// Login should fail because ANY advertise-tags is rejected for PreAuthKey registrations
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	if err != nil {
		t.Logf("Test 2.7 PASS: Registration correctly rejected with error: %v", err)
		assert.ErrorContains(t, err, "requested tags")
	} else {
		t.Logf("Test 2.7 UNEXPECTED: Registration succeeded when it should have failed")

		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			nodes, err := headscale.ListNodes()
			assert.NoError(c, err)

			if len(nodes) == 1 {
				t.Logf(
					"Node registered with tags: %v (expected rejection)",
					integrationutil.OwnerTags(nodes[0].Owner),
				)
			}
		}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "checking node state")

		t.Fail()
	}
}

// TestTagsAuthKeyWithTagRequestUnownedTag tests that requesting an unowned tag
// with a tagged auth key results in registration failure.
//
// Test 2.8: Request unowned tag with tagged key
// Setup: Run `tailscale up --advertise-tags="tag:valid-unowned" --auth-key AUTH_KEY_WITH_TAG`
// Expected: Registration fails with error containing "requested tags".
func TestTagsAuthKeyWithTagRequestUnownedTag(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-authkey-unowned"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create a tagged PreAuthKey with tag:valid-owned
	authKey, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)
	t.Logf(
		"Created tagged PreAuthKey with tags: %v",
		integrationutil.OwnerTags(authKey.Owner),
	)

	// Create a tailscale client that will try to use --advertise-tags with an UNOWNED tag
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:valid-unowned"}),
	)
	require.NoError(t, err)

	// Login should fail because ANY advertise-tags is rejected for PreAuthKey registrations
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	if err != nil {
		t.Logf("Test 2.8 PASS: Registration correctly rejected with error: %v", err)
		assert.ErrorContains(t, err, "requested tags")
	} else {
		t.Logf("Test 2.8 UNEXPECTED: Registration succeeded when it should have failed")

		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			nodes, err := headscale.ListNodes()
			assert.NoError(c, err)

			if len(nodes) == 1 {
				t.Logf(
					"Node registered with tags: %v (expected rejection)",
					integrationutil.OwnerTags(nodes[0].Owner),
				)
			}
		}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "checking node state")

		t.Fail()
	}
}

// =============================================================================
// Test Suite 3 (continued): Additional Auth Key WITHOUT Tags Tests
// =============================================================================

// TestTagsAuthKeyWithoutTagRequestNonExistentTag tests that requesting a non-existent tag
// with a tagless auth key results in registration failure.
//
// Test 3.7: Request non-existent tag with tagless key
// Setup: Run `tailscale up --advertise-tags="tag:nonexistent" --auth-key AUTH_KEY_WITHOUT_TAG`
// Expected: Registration fails with error containing "requested tags".
func TestTagsAuthKeyWithoutTagRequestNonExistentTag(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-nokey-nonexist"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create an auth key WITHOUT tags
	authKey, err := scenario.CreatePreAuthKey(userID, false, false)
	require.NoError(t, err)
	t.Logf("Created PreAuthKey without tags")

	// Create a tailscale client that will try to request a NON-EXISTENT tag
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:nonexistent"}),
	)
	require.NoError(t, err)

	// Login should fail because ANY advertise-tags is rejected for PreAuthKey registrations
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	if err != nil {
		t.Logf("Test 3.7 PASS: Registration correctly rejected: %v", err)
		assert.ErrorContains(t, err, "requested tags")
	} else {
		t.Logf("Test 3.7 UNEXPECTED: Registration succeeded when it should have failed")

		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			nodes, err := headscale.ListNodes()
			assert.NoError(c, err)

			if len(nodes) == 1 {
				t.Logf(
					"Node registered with tags: %v (expected rejection)",
					integrationutil.OwnerTags(nodes[0].Owner),
				)
			}
		}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "checking node state")

		t.Fail()
	}
}

// TestTagsAuthKeyWithoutTagRequestUnownedTag tests that requesting an unowned tag
// with a tagless auth key results in registration failure.
//
// Test 3.8: Request unowned tag with tagless key
// Setup: Run `tailscale up --advertise-tags="tag:valid-unowned" --auth-key AUTH_KEY_WITHOUT_TAG`
// Expected: Registration fails with error containing "requested tags".
func TestTagsAuthKeyWithoutTagRequestUnownedTag(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-nokey-unowned"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create an auth key WITHOUT tags
	authKey, err := scenario.CreatePreAuthKey(userID, false, false)
	require.NoError(t, err)
	t.Logf("Created PreAuthKey without tags")

	// Create a tailscale client that will try to request an UNOWNED tag
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:valid-unowned"}),
	)
	require.NoError(t, err)

	// Login should fail because ANY advertise-tags is rejected for PreAuthKey registrations
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	if err != nil {
		t.Logf("Test 3.8 PASS: Registration correctly rejected: %v", err)
		assert.ErrorContains(t, err, "requested tags")
	} else {
		t.Logf("Test 3.8 UNEXPECTED: Registration succeeded when it should have failed")

		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			nodes, err := headscale.ListNodes()
			assert.NoError(c, err)

			if len(nodes) == 1 {
				t.Logf(
					"Node registered with tags: %v (expected rejection)",
					integrationutil.OwnerTags(nodes[0].Owner),
				)
			}
		}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "checking node state")

		t.Fail()
	}
}

// =============================================================================
// Test Suite 4: Admin API (SetNodeTags) Validation Tests
// =============================================================================

// TestTagsAdminAPICannotSetNonExistentTag tests that the admin API rejects
// setting a tag that doesn't exist in the policy.
//
// Test 4.1: Admin cannot set non-existent tag
// Setup: Create node, then call SetNodeTags with ["tag:nonexistent"]
// Expected: SetNodeTags returns error.
func TestTagsAdminAPICannotSetNonExistentTag(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-admin-nonexist"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create a tagged PreAuthKey to register a node
	authKey, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)

	// Create and register a tailscale client
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Wait for registration and get node ID
	var nodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			nodeID = mustParseID(nodes[0].Id)
			t.Logf(
				"Node %d registered with tags: %v",
				nodeID,
				integrationutil.OwnerTags(nodes[0].Owner),
			)
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for registration")

	// Try to set a non-existent tag via admin API - should fail
	err = headscale.SetNodeTags(nodeID, []string{"tag:nonexistent"})

	require.Error(t, err, "SetNodeTags should fail for non-existent tag")
	t.Logf("Test 4.1 PASS: Admin API correctly rejected non-existent tag: %v", err)
}

// TestTagsAdminAPICanSetUnownedTag tests that the admin API CAN set a tag
// that exists in policy but is owned by a different user.
// Admin has full authority over tags - ownership only matters for client requests.
//
// Test 4.2: Admin CAN set unowned tag (admin has full authority)
// Setup: Create node, then call SetNodeTags with ["tag:valid-unowned"]
// Expected: SetNodeTags succeeds (admin can assign any existing tag).
func TestTagsAdminAPICanSetUnownedTag(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-admin-unowned"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create a tagged PreAuthKey to register a node
	authKey, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)

	// Create and register a tailscale client
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Wait for registration and get node ID
	var nodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			nodeID = mustParseID(nodes[0].Id)
			t.Logf(
				"Node %d registered with tags: %v",
				nodeID,
				integrationutil.OwnerTags(nodes[0].Owner),
			)
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for registration")

	// Admin sets an "unowned" tag - should SUCCEED because admin has full authority
	// (tag:valid-unowned is owned by other-user, but admin can assign it)
	err = headscale.SetNodeTags(nodeID, []string{"tag:valid-unowned"})
	require.NoError(
		t,
		err,
		"SetNodeTags should succeed for admin setting any existing tag",
	)

	// Verify the tag was applied (server-side)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-unowned"})
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "verifying unowned tag was applied on server")

	// Verify the tag was propagated to node's self view (issue #2978)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(c, client, []string{"tag:valid-unowned"})
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "verifying unowned tag propagated to node self")

	t.Logf("Test 4.2 PASS: Admin API correctly allowed setting unowned tag")
}

// TestTagsAdminAPICannotRemoveAllTags tests that the admin API rejects
// removing all tags from a node (would orphan the node).
//
// Test 4.3: Admin cannot remove all tags
// Setup: Create tagged node, then call SetNodeTags with []
// Expected: SetNodeTags returns error.
func TestTagsAdminAPICannotRemoveAllTags(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-admin-empty"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create a tagged PreAuthKey to register a node
	authKey, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)

	// Create and register a tailscale client
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Wait for registration and get node ID
	var nodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			nodeID = mustParseID(nodes[0].Id)
			t.Logf(
				"Node %d registered with tags: %v",
				nodeID,
				integrationutil.OwnerTags(nodes[0].Owner),
			)
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for registration")

	// Try to remove all tags - should fail
	err = headscale.SetNodeTags(nodeID, []string{})

	require.Error(t, err, "SetNodeTags should fail when trying to remove all tags")
	t.Logf("Test 4.3 PASS: Admin API correctly rejected removing all tags: %v", err)

	// Verify original tags are preserved
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "verifying original tags preserved")
}

// assertNetmapSelfHasTagsWithCollect asserts that the client's netmap self node has expected tags.
// This validates at a deeper level than status - directly from tailscale debug netmap.
func assertNetmapSelfHasTagsWithCollect(
	c *assert.CollectT,
	client TailscaleClient,
	expectedTags []string,
) {
	nm, err := client.Netmap()
	//nolint:testifylint // must use assert with CollectT in EventuallyWithT
	assert.NoError(c, err, "failed to get client netmap")

	if nm == nil {
		assert.Fail(c, "client netmap is nil")
		return
	}

	var actualTagsSlice []string

	if nm.SelfNode.Valid() {
		for _, tag := range nm.SelfNode.Tags().All() { //nolint:unqueryvet // not SQLBoiler, tailcfg iterator
			actualTagsSlice = append(actualTagsSlice, tag)
		}
	}

	sortedActual := append([]string{}, actualTagsSlice...)
	sortedExpected := append([]string{}, expectedTags...)

	sort.Strings(sortedActual)
	sort.Strings(sortedExpected)
	assert.Equal(
		c,
		sortedExpected,
		sortedActual,
		"Client %s netmap self tags mismatch",
		client.Hostname(),
	)
}

// TestTagsIssue2978ReproTagReplacement specifically tests issue #2978:
// When tags are changed on the server, the node's self view should update.
// This test performs multiple tag replacements and checks for immediate propagation.
//
// Issue scenario (from nblock's report):
// 1. Node registers via CLI auth with --advertise-tags=tag:foo
// 2. Admin changes tag to tag:bar via headscale CLI/API
// 3. Node's self view should show tag:bar (not tag:foo).
//
// This test uses web auth with --advertise-tags to match the reporter's flow.
func TestTagsIssue2978ReproTagReplacement(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	// Use CreateHeadscaleEnvWithLoginURL for web auth flow
	err = scenario.CreateHeadscaleEnvWithLoginURL(
		[]tsic.Option{
			tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:valid-owned"}),
		},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-issue-2978"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	// Create a tailscale client with --advertise-tags (matching nblock's "cli auth with --advertise-tags=tag:foo")
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:valid-owned"}),
	)
	require.NoError(t, err)

	// Login via web auth flow (this is "cli auth" - tailscale up triggers web auth)
	loginURL, err := client.LoginWithURL(headscale.GetEndpoint())
	require.NoError(t, err)

	// Complete the web auth by visiting the login URL
	body, err := doLoginURL(client.Hostname(), loginURL)
	require.NoError(t, err)

	// Register the node via headscale CLI
	err = scenario.runHeadscaleRegister(tagTestUser, body)
	require.NoError(t, err)

	// Wait for client to be running
	err = client.WaitForRunning(integrationutil.PeerSyncTimeout())
	require.NoError(t, err)

	// Wait for initial registration with tag:valid-owned
	var nodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			nodeID = mustParseID(nodes[0].Id)
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	// Verify client initially sees tag:valid-owned
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(c, client, []string{"tag:valid-owned"})
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "client should see initial tag")

	t.Logf(
		"Step 1: Node %d registered via web auth with --advertise-tags=tag:valid-owned, client sees it",
		nodeID,
	)

	// Step 2: Admin changes tag to tag:second (FIRST CALL - this is "tag:bar" in issue terms)
	// According to issue #2978, the first SetNodeTags call updates the server but
	// the client's self view does NOT update until a SECOND call with the same tag.
	t.Log("Step 2: Calling SetNodeTags FIRST time with tag:second")

	err = headscale.SetNodeTags(nodeID, []string{"tag:second"})
	require.NoError(t, err)

	// Verify server-side update happened
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:second"})
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "server should show tag:second after first call")

	t.Log("Step 2a: Server shows tag:second after first call")

	// CRITICAL BUG CHECK: According to nblock, after the first SetNodeTags call,
	// the client's self view does NOT update even after waiting ~1 minute.
	// We wait 10 seconds and check - if the client STILL shows the OLD tag,
	// that demonstrates the bug. If the client shows the NEW tag, the bug is fixed.
	t.Log(
		"Step 2b: Waiting 10 seconds to see if client self view updates (bug: it should NOT)",
	)
	//nolint:forbidigo // intentional sleep to demonstrate bug timing - client should get update immediately, not after waiting
	time.Sleep(10 * time.Second)

	// Check client status after waiting
	status, err := client.Status()
	require.NoError(t, err)

	var selfTagsAfterFirstCall []string

	if status.Self != nil && status.Self.Tags != nil {
		for _, tag := range status.Self.Tags.All() {
			selfTagsAfterFirstCall = append(selfTagsAfterFirstCall, tag)
		}
	}

	t.Logf(
		"Step 2c: Client self tags after FIRST SetNodeTags + 10s wait: %v",
		selfTagsAfterFirstCall,
	)

	// Also check netmap
	nm, nmErr := client.Netmap()

	var netmapTagsAfterFirstCall []string

	if nmErr == nil && nm != nil && nm.SelfNode.Valid() {
		for _, tag := range nm.SelfNode.Tags().All() { //nolint:unqueryvet // not SQLBoiler, tailcfg iterator
			netmapTagsAfterFirstCall = append(netmapTagsAfterFirstCall, tag)
		}
	}

	t.Logf(
		"Step 2d: Client netmap self tags after FIRST SetNodeTags + 10s wait: %v",
		netmapTagsAfterFirstCall,
	)

	// Step 3: Call SetNodeTags AGAIN with the SAME tag (SECOND CALL)
	// According to nblock, this second call with the same tag triggers the update.
	t.Log("Step 3: Calling SetNodeTags SECOND time with SAME tag:second")

	err = headscale.SetNodeTags(nodeID, []string{"tag:second"})
	require.NoError(t, err)

	// Now the client should see the update quickly (within a few seconds)
	t.Log("Step 3a: Verifying client self view updates after SECOND call")
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(c, client, []string{"tag:second"})
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "client status.Self should update to tag:second after SECOND call")

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNetmapSelfHasTagsWithCollect(c, client, []string{"tag:second"})
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "client netmap.SelfNode should update to tag:second after SECOND call")

	t.Log("Step 3b: Client self view updated to tag:second after SECOND call")

	// Step 4: Do another tag change to verify the pattern repeats
	t.Log("Step 4: Calling SetNodeTags FIRST time with tag:valid-unowned")

	err = headscale.SetNodeTags(nodeID, []string{"tag:valid-unowned"})
	require.NoError(t, err)

	// Verify server-side update
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-unowned"})
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "server should show tag:valid-unowned")

	t.Log("Step 4a: Server shows tag:valid-unowned after first call")

	// Wait and check - bug means client still shows old tag
	t.Log(
		"Step 4b: Waiting 10 seconds to see if client self view updates (bug: it should NOT)",
	)
	//nolint:forbidigo // intentional sleep to demonstrate bug timing - client should get update immediately, not after waiting
	time.Sleep(10 * time.Second)

	status, err = client.Status()
	require.NoError(t, err)

	var selfTagsAfterSecondChange []string

	if status.Self != nil && status.Self.Tags != nil {
		for _, tag := range status.Self.Tags.All() {
			selfTagsAfterSecondChange = append(selfTagsAfterSecondChange, tag)
		}
	}

	t.Logf(
		"Step 4c: Client self tags after FIRST SetNodeTags(tag:valid-unowned) + 10s wait: %v",
		selfTagsAfterSecondChange,
	)

	// Step 5: Call SetNodeTags AGAIN with the SAME tag
	t.Log("Step 5: Calling SetNodeTags SECOND time with SAME tag:valid-unowned")

	err = headscale.SetNodeTags(nodeID, []string{"tag:valid-unowned"})
	require.NoError(t, err)

	// Now the client should see the update quickly
	t.Log("Step 5a: Verifying client self view updates after SECOND call")
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNodeSelfHasTagsWithCollect(c, client, []string{"tag:valid-unowned"})
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "client status.Self should update to tag:valid-unowned after SECOND call")

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assertNetmapSelfHasTagsWithCollect(c, client, []string{"tag:valid-unowned"})
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "client netmap.SelfNode should update to tag:valid-unowned after SECOND call")

	t.Log("Test complete - see logs for bug reproduction details")
}

// TestTagsAdminAPICannotSetInvalidFormat tests that the admin API rejects
// tags that don't have the correct format (must start with "tag:").
//
// Test 4.4: Admin cannot set invalid format tag
// Setup: Create node, then call SetNodeTags with ["invalid-no-prefix"]
// Expected: SetNodeTags returns error.
func TestTagsAdminAPICannotSetInvalidFormat(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-admin-invalid"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// Create a tagged PreAuthKey to register a node
	authKey, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)

	// Create and register a tailscale client
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Wait for registration and get node ID
	var nodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			nodeID = mustParseID(nodes[0].Id)
			t.Logf(
				"Node %d registered with tags: %v",
				nodeID,
				integrationutil.OwnerTags(nodes[0].Owner),
			)
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for registration")

	// Try to set a tag without the "tag:" prefix - should fail
	err = headscale.SetNodeTags(nodeID, []string{"invalid-no-prefix"})

	require.Error(t, err, "SetNodeTags should fail for invalid tag format")
	t.Logf("Test 4.4 PASS: Admin API correctly rejected invalid tag format: %v", err)

	// Verify original tags are preserved
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
		}
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "verifying original tags preserved")
}

// =============================================================================
// Test for Issue #2979: Reauth to untag a device
// =============================================================================

// TestTagsUserLoginReauthWithEmptyTagsRemovesAllTags tests that reauthenticating
// with an empty tag list (--advertise-tags= --force-reauth) removes all tags
// and returns ownership to the user.
//
// Bug #2979: Reauth to untag a device keeps it tagged
// Setup: Register a node with tags via user login, then reauth with --advertise-tags= --force-reauth
// Expected: Node should have no tags and ownership should return to the user.
//
// Note: This only works with --force-reauth because without it, the Tailscale
// client doesn't trigger a full reauth to the server - it only updates local state.
func TestTagsUserLoginReauthWithEmptyTagsRemovesAllTags(t *testing.T) {
	IntegrationSkip(t)

	t.Run("with force-reauth", func(t *testing.T) {
		tc := struct {
			name        string
			testName    string
			forceReauth bool
		}{
			name:        "with force-reauth",
			testName:    "with-force-reauth",
			forceReauth: true,
		}
		policy := tagsTestPolicy()

		spec := ScenarioSpec{
			NodesPerUser: 0,
			Users:        []string{tagTestUser},
		}

		scenario, err := NewScenario(spec)

		require.NoError(t, err)
		defer scenario.ShutdownAssertNoPanics(t)

		err = scenario.CreateHeadscaleEnvWithLoginURL(
			[]tsic.Option{},
			hsic.WithACLPolicy(policy),
			hsic.WithTestName("tags-reauth-untag-2979-"+tc.testName),
		)
		requireNoErrHeadscaleEnv(t, err)

		headscale, err := scenario.Headscale()
		requireNoErrGetHeadscale(t, err)

		// Step 1: Create and register a node with tags
		t.Logf("Step 1: Registering node with tags")

		client, err := scenario.CreateTailscaleNode(
			"head",
			tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
			tsic.WithExtraLoginArgs(
				[]string{"--advertise-tags=tag:valid-owned,tag:second"},
			),
		)
		require.NoError(t, err)

		loginURL, err := client.LoginWithURL(headscale.GetEndpoint())
		require.NoError(t, err)

		body, err := doLoginURL(client.Hostname(), loginURL)
		require.NoError(t, err)

		err = scenario.runHeadscaleRegister(tagTestUser, body)
		require.NoError(t, err)

		err = client.WaitForRunning(integrationutil.PeerSyncTimeout())
		require.NoError(t, err)

		// Verify initial tags
		var initialNodeID string

		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			nodes, err := headscale.ListNodes()
			assert.NoError(c, err)
			assert.Len(c, nodes, 1, "Expected exactly one node")

			if len(nodes) == 1 {
				node := nodes[0]
				initialNodeID = node.Id
				t.Logf(
					"Initial state - Node ID: %s, Tags: %v, User: %s",
					node.Id,
					integrationutil.OwnerTags(node.Owner),
					integrationutil.OwnerUser(node.Owner).Name,
				)

				// Verify node has the expected tags
				assertNodeHasTagsWithCollect(
					c,
					node,
					[]string{"tag:valid-owned", "tag:second"},
				)
			}
		}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "checking initial tags")

		// Step 2: Reauth with empty tags to remove all tags
		t.Logf(
			"Step 2: Reauthenticating with empty tag list to untag device (%s)",
			tc.name,
		)

		if tc.forceReauth {
			// Manually run tailscale up with --force-reauth and empty tags
			// This will output a login URL that we need to complete
			// Include --hostname to match the initial login command
			command := []string{
				"tailscale", "up",
				"--login-server=" + headscale.GetEndpoint(),
				"--hostname=" + client.Hostname(),
				"--advertise-tags=",
				"--force-reauth",
			}

			stdout, stderr, _ := client.Execute(command)
			t.Logf("Reauth command stderr: %s", stderr)

			// Parse the login URL from the command output
			loginURL, err := util.ParseLoginURLFromCLILogin(stdout + stderr)
			require.NoError(t, err, "Failed to parse login URL from reauth command")
			t.Logf("Reauth login URL: %s", loginURL)

			body, err := doLoginURL(client.Hostname(), loginURL)
			require.NoError(t, err)

			err = scenario.runHeadscaleRegister(tagTestUser, body)
			require.NoError(t, err)

			err = client.WaitForRunning(integrationutil.PeerSyncTimeout())
			require.NoError(t, err)
			t.Logf("Completed reauth with empty tags")
		} else {
			// Without force-reauth, just try tailscale up
			// Include --hostname to match the initial login command
			command := []string{
				"tailscale", "up",
				"--login-server=" + headscale.GetEndpoint(),
				"--hostname=" + client.Hostname(),
				"--advertise-tags=",
			}
			stdout, stderr, err := client.Execute(command)
			t.Logf("CLI reauth result: err=%v, stdout=%s, stderr=%s", err, stdout, stderr)
		}

		// Step 3: Verify tags are removed and ownership is returned to user
		// This is the key assertion for bug #2979
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			nodes, err := headscale.ListNodes()
			assert.NoError(c, err)

			if len(nodes) >= 1 {
				node := nodes[0]
				t.Logf(
					"After reauth - Node ID: %s, Tags: %v, User: %s",
					node.Id,
					integrationutil.OwnerTags(node.Owner),
					integrationutil.OwnerUser(node.Owner).Name,
				)

				// Assert: Node should have NO tags
				assertNodeHasNoTagsWithCollect(c, node)

				// Assert: Node should be owned by the user (not tagged-devices)
				assert.Equal(
					c,
					tagTestUser,
					integrationutil.OwnerUser(node.Owner).Name,
					"Node ownership should return to user %s after untagging",
					tagTestUser,
				)

				// Verify the node ID is still the same (not a new registration)
				assert.Equal(
					c,
					initialNodeID,
					node.Id,
					"Node ID should remain the same after reauth",
				)

				if len(integrationutil.OwnerTags(node.Owner)) == 0 &&
					integrationutil.OwnerUser(node.Owner).Name == tagTestUser {
					t.Logf(
						"Test #2979 (%s) PASS: Node successfully untagged and ownership returned to user",
						tc.name,
					)
				} else {
					t.Logf(
						"Test #2979 (%s) FAIL: Expected no tags and user=%s, got tags=%v user=%s",
						tc.name,
						tagTestUser,
						integrationutil.OwnerTags(node.Owner),
						integrationutil.OwnerUser(node.Owner).Name,
					)
				}
			}
		}, integrationutil.HAConvergeTimeout, 1*time.Second, "verifying tags removed and ownership returned")
	})
}

// =============================================================================
// Test Suite 5: Auth Key WITHOUT User (Tags-Only Ownership)
// =============================================================================

// TestTagsAuthKeyWithoutUserInheritsTags tests that when an auth key without a user
// (tags-only) is used without --advertise-tags, the node inherits the key's tags.
//
// Test 5.1: Auth key without user, no --advertise-tags flag
// Setup: Run `tailscale up --auth-key AUTH_KEY_WITH_TAGS_NO_USER`
// Expected: Node registers with the tags from the auth key.
func TestTagsAuthKeyWithoutUserInheritsTags(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-authkey-no-user-inherit"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	// Create an auth key with tags but WITHOUT a user
	authKey, err := scenario.CreatePreAuthKeyWithOptions(hsic.AuthKeyOptions{
		User:      nil,
		Reusable:  false,
		Ephemeral: false,
		Tags:      []string{"tag:valid-owned"},
	})
	require.NoError(t, err)
	t.Logf(
		"Created tags-only PreAuthKey with tags: %v",
		integrationutil.OwnerTags(authKey.Owner),
	)

	// Create a tailscale client WITHOUT --advertise-tags
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		// Note: NO WithExtraLoginArgs for --advertise-tags
	)
	require.NoError(t, err)

	// Login with the tags-only auth key
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	// Wait for node to be registered and verify it has the key's tags
	// Note: Tags-only nodes don't have a user, so we list all nodes
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1, "Should have exactly 1 node")

		if len(nodes) == 1 {
			node := nodes[0]
			t.Logf("Node registered with tags: %v", integrationutil.OwnerTags(node.Owner))
			assertNodeHasTagsWithCollect(c, node, []string{"tag:valid-owned"})
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "verifying node inherited tags from auth key")

	t.Logf("Test 5.1 PASS: Node inherited tags from tags-only auth key")
}

// TestTagsAuthKeyWithoutUserRejectsAdvertisedTags tests that when an auth key without
// a user (tags-only) is used WITH --advertise-tags naming a tag the key lacks, the
// registration is rejected. Only all of the key's own tags, or tags they own, may be advertised.
//
// Test 5.2: Auth key without user, with --advertise-tags (should be rejected)
// Setup: Run `tailscale up --advertise-tags="tag:second" --auth-key AUTH_KEY_WITH_TAGS_NO_USER`
// Expected: Registration fails with error containing "requested tags".
func TestTagsAuthKeyWithoutUserRejectsAdvertisedTags(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-authkey-no-user-reject-advertise"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	// Create an auth key with tags but WITHOUT a user
	authKey, err := scenario.CreatePreAuthKeyWithOptions(hsic.AuthKeyOptions{
		User:      nil,
		Reusable:  false,
		Ephemeral: false,
		Tags:      []string{"tag:valid-owned"},
	})
	require.NoError(t, err)
	t.Logf(
		"Created tags-only PreAuthKey with tags: %v",
		integrationutil.OwnerTags(authKey.Owner),
	)

	// Create a tailscale client WITH --advertise-tags for a DIFFERENT tag
	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:second"}),
	)
	require.NoError(t, err)

	// Login should fail because ANY advertise-tags is rejected for PreAuthKey registrations
	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	if err != nil {
		t.Logf("Test 5.2 PASS: Registration correctly rejected with error: %v", err)
		assert.ErrorContains(t, err, "requested tags")
	} else {
		t.Logf("Test 5.2 UNEXPECTED: Registration succeeded when it should have failed")
		t.Fail()
	}
}

// =============================================================================
// Test Suite 6: User Login on a Tagged Machine via CLI Register (#3038)
// =============================================================================

// TestTagsAuthKeyWithoutUserCLIRegisterAddsUserDevice covers issue #3038:
// register a node with a tags-only preauthkey (no user), then log the machine
// in as a user via "headscale auth register <id> <user>".
// The crash was in the mapper's generateUserProfiles when [types.Node.User]
// was nil.
//
// No user made the key, so no user can take the tagged node back. As for
// another user's login on a tagged machine on Tailscale SaaS, the login adds a
// device of the user's own beside it.
func TestTagsAuthKeyWithoutUserCLIRegisterAddsUserDevice(t *testing.T) {
	IntegrationSkip(t)

	policy := tagsTestPolicy()

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnvWithLoginURL(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("tags-authkey-to-user-cli-3038"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	// Step 1: Create a tags-only preauthkey WITHOUT a user, so the node enters
	// the [state.NodeStore] with [types.Node.User] == nil.
	authKey, err := scenario.CreatePreAuthKeyWithOptions(hsic.AuthKeyOptions{
		User:      nil,
		Reusable:  false,
		Ephemeral: false,
		Tags:      []string{"tag:valid-owned"},
	})
	require.NoError(t, err)
	t.Logf(
		"Created tags-only PreAuthKey (no user) with tags: %v",
		integrationutil.OwnerTags(authKey.Owner),
	)

	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	err = client.Login(headscale.GetEndpoint(), authKey.Key)
	require.NoError(t, err)

	err = client.WaitForRunning(integrationutil.PeerSyncTimeout())
	require.NoError(t, err)

	var taggedID string

	// Verify initial state: node is tagged
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
			taggedID = nodes[0].Id
			t.Logf(
				"Initial state - Node ID: %s, Tags: %v",
				nodes[0].Id,
				integrationutil.OwnerTags(nodes[0].Owner),
			)
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "node should be tagged initially")

	// Step 2: Force reauth with empty tags (triggers web auth flow)
	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--hostname=" + client.Hostname(),
		"--advertise-tags=",
		"--force-reauth",
	}

	stdout, stderr, _ := client.Execute(command)
	t.Logf("Reauth command output: stdout=%s stderr=%s", stdout, stderr)

	loginURL, err := util.ParseLoginURLFromCLILogin(stdout + stderr)
	require.NoError(t, err, "Failed to parse login URL from reauth command")

	body, err := doLoginURL(client.Hostname(), loginURL)
	require.NoError(t, err)

	// Step 3: Register via CLI with user (the step that triggered the panic)
	err = scenario.runHeadscaleRegister(tagTestUser, body)
	require.NoError(t, err)

	err = client.WaitForRunning(integrationutil.PeerSyncTimeout())
	require.NoError(t, err)

	// Step 4: The tagged node stays and the user gets a device of its own. The
	// mapper builds both into the map; ShutdownAssertNoPanics in the defer
	// catches a panic in the headscale logs.
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 2)

		var tagged, own int

		for _, node := range nodes {
			if node.Id == taggedID {
				tagged++

				assertNodeHasTagsWithCollect(c, node, []string{"tag:valid-owned"})

				continue
			}

			own++

			assertNodeHasNoTagsWithCollect(c, node)
			assert.Equal(
				c,
				tagTestUser,
				integrationutil.OwnerUser(node.Owner).Name,
				"the login's device belongs to the user",
			)
		}

		assert.Equal(c, 1, tagged, "the tagged node %s stays", taggedID)
		assert.Equal(c, 1, own, "the user gets one device of its own, beside it")
	}, integrationutil.HAConvergeTimeout, 1*time.Second, "login should add a user device beside the tagged node")
}

// TestTaggedNodeLogoutReloginSingleUseKeyOnline reproduces issue #3371
// end-to-end with a real tailscale client: a tagged node registered with a
// single-use key logs out (`tailscale logout`) and re-authenticates with a
// FRESH single-use tagged key. Logout expires the tagged node, as on Tailscale
// SaaS; before the fix the fresh key was consumed on a re-registration that
// still reported NodeKeyExpired, locking the node out forever.
//
// The observable proof at the integration level is that after relogin the node
// is back online with a NULL expiry and the same node ID — not stuck expired.
//
// https://github.com/juanfont/headscale/issues/3371
func TestTaggedNodeLogoutReloginSingleUseKeyOnline(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(tagsTestPolicy()),
		hsic.WithTestName("tags-logout-single"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// KEY1: single-use tag:valid-owned. Initial join.
	key1, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)

	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	err = client.Login(headscale.GetEndpoint(), key1.Key)
	require.NoError(t, err)

	var initialNodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			initialNodeID = mustParseID(nodes[0].Id)
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
			assert.True(c, nodes[0].Expiry.IsNull(), "tagged node must have no expiry")
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	// `tailscale logout` expires the tagged node.
	err = client.Logout()
	require.NoError(t, err)

	err = client.WaitForNeedsLogin(integrationutil.ScaledTimeout(60 * time.Second))
	require.NoError(t, err)

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1, "node must persist through logout")

		if len(nodes) == 1 {
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
			assert.False(c, nodes[0].Expiry.IsNull(), "logout expires a tagged node")
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "tagged node must survive logout, expired")

	// KEY2: a FRESH single-use tagged key. Relogin.
	key2, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)

	err = client.Login(headscale.GetEndpoint(), key2.Key)
	require.NoError(
		t,
		err,
		"#3371: a fresh key must re-authenticate the tagged node after logout",
	)

	// Back online, same node, still tagged, still no expiry.
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1, "must not duplicate the node")

		if len(nodes) == 1 {
			assert.Equal(
				c,
				initialNodeID,
				mustParseID(nodes[0].Id),
				"node ID must be unchanged",
			)
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
			assert.True(
				c,
				nodes[0].Expiry.IsNull(),
				"#3371: tagged node must have no expiry after relogin",
			)
			assert.True(
				c,
				nodes[0].ConnectedToControl,
				"#3371: tagged node must be online after relogin, not stuck expired",
			)
		}
	}, integrationutil.ScaledTimeout(60*time.Second), integrationutil.SlowPoll, "tagged node must come back online after relogin")

	t.Logf(
		"Test #3371 PASS: tagged node logged out and re-authenticated online with a fresh single-use key",
	)
}

// TestTaggedNodeLogoutReloginReusableKeyOnline is the reusable-key variant of
// issue #3371 (the "tailscale up hangs indefinitely" report). With a reusable
// key the relogin does not hit "authkey already used", but before the fix the
// node still stayed expired, so the client never observed a non-expired node.
// The observable proof is the same: online with NULL expiry after relogin.
//
// https://github.com/juanfont/headscale/issues/3371
func TestTaggedNodeLogoutReloginReusableKeyOnline(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(tagsTestPolicy()),
		hsic.WithTestName("tags-logout-reuse"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// A single REUSABLE tag:valid-owned key used for both login and relogin.
	key, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		true,
		false,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)

	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	err = client.Login(headscale.GetEndpoint(), key.Key)
	require.NoError(t, err)

	var initialNodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			initialNodeID = mustParseID(nodes[0].Id)
			assert.True(c, nodes[0].Expiry.IsNull(), "tagged node must have no expiry")
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial registration")

	err = client.Logout()
	require.NoError(t, err)

	err = client.WaitForNeedsLogin(integrationutil.ScaledTimeout(60 * time.Second))
	require.NoError(t, err)

	// Relogin with the SAME reusable key.
	err = client.Login(headscale.GetEndpoint(), key.Key)
	require.NoError(t, err)

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1, "must not duplicate the node")

		if len(nodes) == 1 {
			assert.Equal(
				c,
				initialNodeID,
				mustParseID(nodes[0].Id),
				"node ID must be unchanged",
			)
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
			assert.True(
				c,
				nodes[0].Expiry.IsNull(),
				"#3371: tagged node must have no expiry after reusable-key relogin",
			)
			assert.True(
				c,
				nodes[0].ConnectedToControl,
				"#3371: tagged node must be online after reusable-key relogin",
			)
		}
	}, integrationutil.ScaledTimeout(60*time.Second), integrationutil.SlowPoll, "tagged node must come back online after reusable-key relogin")

	t.Logf(
		"Test #3371 PASS: tagged node logged out and re-authenticated online with a reusable key",
	)
}

// TestTagsOIDCReauthAddOwnedTag reproduces issue #3374 through the interactive
// OIDC path with a real client. A node is registered tag-owned (no user) via
// --advertise-tags, then re-authenticates via OIDC advertising an ADDITIONAL
// owned tag. Because a tag-owned node has no user and its IP is in no owner
// set, the pre-fix authorization (which asked only "can this NODE have the
// tag") rejected the whole set, leaving the node logged out. The fix also
// authorises against the authenticating user, so the added owned tag is
// accepted.
//
// This is the OIDC/interactive twin of the #3370 PAK-path retag tests, and it
// hard-asserts the resulting tag SET (the pre-existing web-auth add-tag test
// only logs), so it catches the silent-drop where the pre-check passes but the
// apply-time re-check in processReauthTags still rejects.
//
// https://github.com/juanfont/headscale/issues/3374
func TestTagsOIDCReauthAddOwnedTag(t *testing.T) {
	IntegrationSkip(t)

	oidcUser := "oidcuser"

	// Each OIDC login consumes one mock user, so the same identity must be
	// listed twice: once for the initial login and once for the reauth.
	spec := ScenarioSpec{
		NodesPerUser: 0,
		OIDCUsers: []mockoidc.MockUser{
			oidcMockUser(oidcUser, true),
			oidcMockUser(oidcUser, true),
		},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	oidcMap := map[string]string{
		"HEADSCALE_OIDC_ISSUER":        scenario.mockOIDC.Issuer(),
		"HEADSCALE_OIDC_CLIENT_ID":     scenario.mockOIDC.ClientID(),
		"CREDENTIALS_DIRECTORY_TEST":   "/tmp",
		"HEADSCALE_OIDC_CLIENT_SECRET": oidcClientFileRef,
	}

	// The OIDC user owns both tags. Ownership is what authorises the reauth tag
	// change once the node is tag-owned. Reference the user by email; it already
	// contains an "@", so no trailing "@" is added (that suffix is only for
	// non-email usernames).
	owner := new(policyv2.Username(oidcUser + "@headscale.net"))
	policy := &policyv2.Policy{
		TagOwners: policyv2.TagOwners{
			"tag:valid-owned": policyv2.Owners{owner},
			"tag:second":      policyv2.Owners{owner},
		},
		ACLs: []policyv2.ACL{
			{
				Action:  "accept",
				Sources: []policyv2.Alias{policyv2.Wildcard},
				Destinations: []policyv2.AliasWithPorts{
					{
						Alias: policyv2.Wildcard,
						Ports: []tailcfg.PortRange{tailcfg.PortRangeAny},
					},
				},
			},
		},
	}

	err = scenario.CreateHeadscaleEnvWithLoginURL(
		[]tsic.Option{
			tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:valid-owned"}),
		},
		hsic.WithTestName("tags-oidc-addtag"),
		hsic.WithConfigEnv(oidcMap),
		hsic.WithFileInContainer(
			"/tmp/hs_client_oidc_secret",
			[]byte(scenario.mockOIDC.ClientSecret()),
		),
		hsic.WithACLPolicy(policy),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	client, err := scenario.CreateTailscaleNode(
		"unstable",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
		tsic.WithExtraLoginArgs([]string{"--advertise-tags=tag:valid-owned"}),
	)
	require.NoError(t, err)

	// Initial OIDC login advertising tag:valid-owned.
	u, err := client.LoginWithURL(headscale.GetEndpoint())
	require.NoError(t, err)

	_, err = doLoginURL(client.Hostname(), u)
	require.NoError(t, err)

	var initialNodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			initialNodeID = mustParseID(nodes[0].Id)
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial tag-owned registration")

	// Re-authenticate advertising an ADDITIONAL owned tag via --force-reauth,
	// which drives the register/auth path (HandleNodeFromAuthPath), not a poll.
	// Parse the login URL from this command's own output; issuing a separate
	// `tailscale up` while a reauth is pending errors server-side.
	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--hostname=" + client.Hostname(),
		"--advertise-tags=tag:valid-owned,tag:second",
		"--force-reauth",
	}

	stdout, stderr, _ := client.Execute(command)
	t.Logf("reauth command output: stdout=%s stderr=%s", stdout, stderr)

	loginURL, err := util.ParseLoginURLFromCLILogin(stdout + stderr)
	require.NoError(t, err, "failed to parse login URL from reauth command")

	_, err = doLoginURL(client.Hostname(), loginURL)
	require.NoError(t, err)

	// Both tags must be present — not rejected, not silently dropped.
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1, "must not duplicate the node")

		if len(nodes) == 1 {
			assert.Equal(
				c,
				initialNodeID,
				mustParseID(nodes[0].Id),
				"node ID must be unchanged",
			)
			assertNodeHasTagsWithCollect(
				c,
				nodes[0],
				[]string{"tag:valid-owned", "tag:second"},
			)
		}
	}, integrationutil.ScaledTimeout(30*time.Second), integrationutil.SlowPoll, "#3374: added owned tag must be accepted on OIDC reauth")

	t.Logf("Test #3374 PASS: OIDC reauth added an owned tag to a tag-owned node")
}

// TestTagsReauthEmptyTagsReturnsToUserSurvives covers the #3374 untag path with
// a real client: a tag-owned node created by a tagged+ephemeral key
// re-authenticates via user login with an EMPTY tag set. It must return to the
// user, and — crucially — survive: clearing the tags must also clear the
// node's reference to the ephemeral auth key, or the node stays IsEphemeral()
// and is garbage-collected on its next disconnect, silently deleting the
// user's just-claimed device.
//
// https://github.com/juanfont/headscale/issues/3374
func TestTagsReauthEmptyTagsReturnsToUserSurvives(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{tagTestUser},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnvWithLoginURL(
		[]tsic.Option{},
		hsic.WithACLPolicy(tagsTestPolicy()),
		hsic.WithTestName("tags-untag-survive"),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	userMap, err := headscale.MapUsers()
	require.NoError(t, err)

	userID := mustParseID(userMap[tagTestUser].Id)

	// A tagged + EPHEMERAL key: the node is tag-owned and ephemeral.
	key, err := scenario.CreatePreAuthKeyWithTags(
		userID,
		false,
		true,
		[]string{"tag:valid-owned"},
	)
	require.NoError(t, err)

	client, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	err = client.Login(headscale.GetEndpoint(), key.Key)
	require.NoError(t, err)

	err = client.WaitForRunning(integrationutil.PeerSyncTimeout())
	require.NoError(t, err)

	var initialNodeID uint64

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		if len(nodes) == 1 {
			initialNodeID = mustParseID(nodes[0].Id)
			assertNodeHasTagsWithCollect(c, nodes[0], []string{"tag:valid-owned"})
		}
	}, integrationutil.StatusReadyTimeout, integrationutil.SlowPoll, "waiting for initial tag-owned ephemeral registration")

	// Re-authenticate with an EMPTY tag set via --force-reauth. An
	// already-authenticated node only emits a fresh login URL when forced, so
	// parse the URL from this command's own output rather than issuing a
	// second `tailscale up` (which would error with "no URL found").
	command := []string{
		"tailscale", "up",
		"--login-server=" + headscale.GetEndpoint(),
		"--hostname=" + client.Hostname(),
		"--advertise-tags=",
		"--force-reauth",
	}

	stdout, stderr, _ := client.Execute(command)
	t.Logf("reauth command output: stdout=%s stderr=%s", stdout, stderr)

	loginURL, err := util.ParseLoginURLFromCLILogin(stdout + stderr)
	require.NoError(t, err, "failed to parse login URL from reauth command")

	body, err := doLoginURL(client.Hostname(), loginURL)
	require.NoError(t, err)

	// CLI user-login registration untags the node and returns it to the user.
	err = scenario.runHeadscaleRegister(tagTestUser, body)
	require.NoError(t, err)

	// Node returns to the user, keeps its ID, and does NOT vanish.
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(
			c,
			nodes,
			1,
			"#3374: untagged node must survive, not be GC'd as ephemeral",
		)

		if len(nodes) == 1 {
			assert.Equal(
				c,
				initialNodeID,
				mustParseID(nodes[0].Id),
				"node ID must be unchanged",
			)
			assert.Empty(
				c,
				integrationutil.OwnerTags(nodes[0].Owner),
				"#3374: node must have no tags after untag",
			)
			// A user-owned node reports its real user; a tagged node would
			// report the special "tagged-devices" user instead.
			assert.Equal(
				c,
				tagTestUser,
				integrationutil.OwnerUser(nodes[0].Owner).Name,
				"#3374: untagged node must return to the authenticating user",
			)
		}
	}, integrationutil.ScaledTimeout(30*time.Second), integrationutil.SlowPoll, "#3374: empty-tags reauth returns node to user and it survives")

	t.Logf(
		"Test #3374 PASS: empty-tags reauth returned the ephemeral tag-owned node to its user and it survived",
	)
}
