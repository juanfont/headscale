package integration

import (
	"fmt"
	"log"
	"net/url"
	"strings"
	"testing"
	"time"

	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/integration/dockertestutil"
	"github.com/juanfont/headscale/integration/hsic"
	"github.com/juanfont/headscale/integration/integrationutil"
	"github.com/juanfont/headscale/integration/tsic"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

func isSSHNoAccessStdError(stderr string) bool {
	return strings.Contains(stderr, "Permission denied (tailscale)") ||
		// Since https://github.com/tailscale/tailscale/pull/14853
		strings.Contains(stderr, "failed to evaluate SSH policy") ||
		// Since https://github.com/tailscale/tailscale/pull/16127
		// Covers both "to this node" and "as user <name>" variants.
		strings.Contains(stderr, "tailnet policy does not permit you to SSH")
}

func sshScenario(
	t *testing.T,
	policy *policyv2.Policy,
	testName string,
	clientsPerUser int,
	hsOpts ...hsic.Option,
) *Scenario {
	t.Helper()

	spec := ScenarioSpec{
		NodesPerUser: clientsPerUser,
		Users:        []string{"user1", "user2"},
	}
	scenario, err := NewScenario(spec)
	require.NoError(t, err)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{
			tsic.WithSSH(),

			// Alpine containers dont have ip6tables set up, which causes
			// tailscaled to stop configuring the wgengine, causing it
			// to not configure DNS.
			tsic.WithNetfilter("off"),
			tsic.WithPackages("openssh"),
			tsic.WithExtraCommands("adduser ssh-it-user"),
			tsic.WithDockerWorkdir("/"),
		},
		append(
			[]hsic.Option{
				hsic.WithACLPolicy(policy),
				hsic.WithTestName(testName),
			},
			hsOpts...)...,
	)
	require.NoError(t, err)

	err = scenario.WaitForTailscaleSync()
	require.NoError(t, err)

	_, err = scenario.ListTailscaleClientsFQDNs()
	require.NoError(t, err)

	return scenario
}

func TestSSHOneUserToAll(t *testing.T) {
	IntegrationSkip(t)

	scenario := sshScenario(t,
		&policyv2.Policy{
			Groups: policyv2.Groups{
				policyv2.Group("group:integration-test"): []policyv2.Username{
					policyv2.Username("user1@"),
				},
			},
			ACLs: []policyv2.ACL{
				{
					Action:   "accept",
					Protocol: "tcp",
					Sources:  []policyv2.Alias{wildcard()},
					Destinations: []policyv2.AliasWithPorts{
						aliasWithPorts(wildcard(), tailcfg.PortRangeAny),
					},
				},
			},
			SSHs: []policyv2.SSH{
				{
					Action:  "accept",
					Sources: policyv2.SSHSrcAliases{groupp("group:integration-test")},
					// SSH dst refuses * and autogroup:member; self+tagged is the
					// widest reach a user source can get.
					Destinations: policyv2.SSHDstAliases{
						new(policyv2.AutoGroupSelf),
						new(policyv2.AutoGroupTagged),
					},
					Users:     []policyv2.SSHUser{policyv2.SSHUser("ssh-it-user")},
					AcceptEnv: []string{"HS_ACCEPTED"},
				},
			},
		},
		"ssh-onetoall",
		len(MustTestVersions),
	)
	defer scenario.ShutdownAssertNoPanics(t)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	user1Clients, err := scenario.ListTailscaleClients("user1")
	requireNoErrListClients(t, err)

	user2Clients, err := scenario.ListTailscaleClients("user2")
	requireNoErrListClients(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	_, err = scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	// Even the widest rule never lets user1 into user2's devices.
	for _, client := range user1Clients {
		for _, peer := range user1Clients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHHostname(t, client, peer)
			assertSSHAcceptEnv(t, client, peer)
		}

		for _, peer := range user2Clients {
			assertSSHPermissionDenied(t, client, peer)
		}
	}

	for _, client := range user2Clients {
		for _, peer := range allClients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHPermissionDenied(t, client, peer)
		}
	}
}

// TestSSHMultipleUsersAllToAll tests that users in a group can SSH to each other's devices
// using autogroup:self as the destination, which allows same-user SSH access.
func TestSSHMultipleUsersAllToAll(t *testing.T) {
	IntegrationSkip(t)

	scenario := sshScenario(t,
		&policyv2.Policy{
			Groups: policyv2.Groups{
				policyv2.Group("group:integration-test"): []policyv2.Username{
					policyv2.Username("user1@"),
					policyv2.Username("user2@"),
				},
			},
			ACLs: []policyv2.ACL{
				{
					Action:   "accept",
					Protocol: "tcp",
					Sources:  []policyv2.Alias{wildcard()},
					Destinations: []policyv2.AliasWithPorts{
						aliasWithPorts(wildcard(), tailcfg.PortRangeAny),
					},
				},
			},
			SSHs: []policyv2.SSH{
				{
					Action:  "accept",
					Sources: policyv2.SSHSrcAliases{groupp("group:integration-test")},
					// Use autogroup:self to allow users to SSH to their own devices.
					// Username destinations (e.g., "user1@") now require the source
					// to be that exact same user only. For group-to-group SSH access,
					// use autogroup:self instead.
					Destinations: policyv2.SSHDstAliases{new(policyv2.AutoGroupSelf)},
					Users:        []policyv2.SSHUser{policyv2.SSHUser("ssh-it-user")},
				},
			},
		},
		"ssh-multiall",
		len(MustTestVersions),
	)
	defer scenario.ShutdownAssertNoPanics(t)

	nsOneClients, err := scenario.ListTailscaleClients("user1")
	requireNoErrListClients(t, err)

	nsTwoClients, err := scenario.ListTailscaleClients("user2")
	requireNoErrListClients(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	_, err = scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	// With autogroup:self, users can SSH to their own devices, but not to other users' devices.
	// Test that user1's devices can SSH to each other
	for _, client := range nsOneClients {
		for _, peer := range nsOneClients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHHostname(t, client, peer)
		}
	}

	// Test that user2's devices can SSH to each other
	for _, client := range nsTwoClients {
		for _, peer := range nsTwoClients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHHostname(t, client, peer)
		}
	}

	// Test that user1 cannot SSH to user2's devices (autogroup:self only allows same-user)
	for _, client := range nsOneClients {
		for _, peer := range nsTwoClients {
			assertSSHPermissionDenied(t, client, peer)
		}
	}

	// Test that user2 cannot SSH to user1's devices (autogroup:self only allows same-user)
	for _, client := range nsTwoClients {
		for _, peer := range nsOneClients {
			assertSSHPermissionDenied(t, client, peer)
		}
	}
}

func TestSSHNoSSHConfigured(t *testing.T) {
	IntegrationSkip(t)

	scenario := sshScenario(
		t,
		&policyv2.Policy{
			Groups: policyv2.Groups{
				policyv2.Group("group:integration-test"): []policyv2.Username{
					policyv2.Username("user1@"),
				},
			},
			ACLs: []policyv2.ACL{
				{
					Action:   "accept",
					Protocol: "tcp",
					Sources:  []policyv2.Alias{wildcard()},
					Destinations: []policyv2.AliasWithPorts{
						aliasWithPorts(wildcard(), tailcfg.PortRangeAny),
					},
				},
			},
			SSHs: []policyv2.SSH{},
		},
		"ssh-nosshcfg",
		len(MustTestVersions),
	)
	defer scenario.ShutdownAssertNoPanics(t)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	_, err = scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	for _, client := range allClients {
		for _, peer := range allClients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHPermissionDenied(t, client, peer)
		}
	}
}

// TestSSHRulesRemovedDeniesAccess verifies that removing every SSH rule
// from the policy revokes SSH that worked before, on every client version.
// The ACL stays open so the deny can only come from the SSH policy.
// https://github.com/juanfont/headscale/issues/3508
func TestSSHRulesRemovedDeniesAccess(t *testing.T) {
	IntegrationSkip(t)

	pol := &policyv2.Policy{
		Groups: policyv2.Groups{
			policyv2.Group("group:integration-test"): []policyv2.Username{
				policyv2.Username("user1@"),
			},
		},
		ACLs: []policyv2.ACL{
			{
				Action:   "accept",
				Protocol: "tcp",
				Sources:  []policyv2.Alias{wildcard()},
				Destinations: []policyv2.AliasWithPorts{
					aliasWithPorts(wildcard(), tailcfg.PortRangeAny),
				},
			},
		},
		SSHs: []policyv2.SSH{
			{
				Action:  "accept",
				Sources: policyv2.SSHSrcAliases{groupp("group:integration-test")},
				Destinations: policyv2.SSHDstAliases{
					new(policyv2.AutoGroupSelf),
					new(policyv2.AutoGroupTagged),
				},
				Users: []policyv2.SSHUser{policyv2.SSHUser("ssh-it-user")},
			},
		},
	}

	scenario := sshScenario(
		t,
		pol,
		"ssh-rmrules",
		len(MustTestVersions),
		hsic.WithPolicyMode(types.PolicyModeDB),
	)
	defer scenario.ShutdownAssertNoPanics(t)

	// user1 holds one client per version, so its own devices cover every
	// version as a destination.
	user1Clients, err := scenario.ListTailscaleClients("user1")
	requireNoErrListClients(t, err)

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	for _, client := range user1Clients {
		for _, peer := range user1Clients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHHostname(t, client, peer)
		}
	}

	pol.SSHs = nil
	err = headscale.SetPolicy(pol)
	require.NoError(t, err)

	assert.EventuallyWithT(t, func(ct *assert.CollectT) {
		for _, client := range user1Clients {
			for _, peer := range user1Clients {
				if client.Hostname() == peer.Hostname() {
					continue
				}

				result, stderr, err := doSSHWithoutRetry(t, client, peer)
				assert.Error(ct, err, "%s -> %s", client.Hostname(), peer.Hostname())
				assert.Empty(ct, result, "%s -> %s", client.Hostname(), peer.Hostname())
				assert.True(
					ct,
					isSSHNoAccessStdError(stderr),
					"%s -> %s: want SSH policy deny, stderr: %s",
					client.Hostname(),
					peer.Hostname(),
					stderr,
				)
			}
		}
	}, integrationutil.PolicyPropagationTimeout, integrationutil.SlowPoll,
		"SSH must be denied once every SSH rule is removed")
}

func TestSSHIsBlockedInACL(t *testing.T) {
	IntegrationSkip(t)

	scenario := sshScenario(
		t,
		&policyv2.Policy{
			Groups: policyv2.Groups{
				policyv2.Group("group:integration-test"): []policyv2.Username{
					policyv2.Username("user1@"),
				},
			},
			ACLs: []policyv2.ACL{
				{
					Action:   "accept",
					Protocol: "tcp",
					Sources:  []policyv2.Alias{wildcard()},
					Destinations: []policyv2.AliasWithPorts{
						aliasWithPorts(
							wildcard(),
							tailcfg.PortRange{First: 80, Last: 80},
						),
					},
				},
			},
			SSHs: []policyv2.SSH{
				{
					Action: "accept",
					Sources: policyv2.SSHSrcAliases{
						groupp("group:integration-test"),
					},
					Destinations: policyv2.SSHDstAliases{new(policyv2.AutoGroupSelf)},
					Users:        []policyv2.SSHUser{policyv2.SSHUser("ssh-it-user")},
				},
			},
		},
		"ssh-blocked",
		len(MustTestVersions),
	)
	defer scenario.ShutdownAssertNoPanics(t)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	_, err = scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	for _, client := range allClients {
		for _, peer := range allClients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHTimeout(t, client, peer)
		}
	}
}

func TestSSHUserOnlyIsolation(t *testing.T) {
	IntegrationSkip(t)

	scenario := sshScenario(t,
		&policyv2.Policy{
			Groups: policyv2.Groups{
				policyv2.Group("group:ssh1"): []policyv2.Username{
					policyv2.Username("user1@"),
				},
				policyv2.Group("group:ssh2"): []policyv2.Username{
					policyv2.Username("user2@"),
				},
			},
			ACLs: []policyv2.ACL{
				{
					Action:   "accept",
					Protocol: "tcp",
					Sources:  []policyv2.Alias{wildcard()},
					Destinations: []policyv2.AliasWithPorts{
						aliasWithPorts(wildcard(), tailcfg.PortRangeAny),
					},
				},
			},
			SSHs: []policyv2.SSH{
				// Use autogroup:self to allow users in each group to SSH to their own devices.
				// Username destinations (e.g., "user1@") require the source to be that
				// exact same user only, not a group containing that user.
				{
					Action:       "accept",
					Sources:      policyv2.SSHSrcAliases{groupp("group:ssh1")},
					Destinations: policyv2.SSHDstAliases{new(policyv2.AutoGroupSelf)},
					Users:        []policyv2.SSHUser{policyv2.SSHUser("ssh-it-user")},
				},
				{
					Action:       "accept",
					Sources:      policyv2.SSHSrcAliases{groupp("group:ssh2")},
					Destinations: policyv2.SSHDstAliases{new(policyv2.AutoGroupSelf)},
					Users:        []policyv2.SSHUser{policyv2.SSHUser("ssh-it-user")},
				},
			},
		},
		"ssh-isolation",
		len(MustTestVersions),
	)
	defer scenario.ShutdownAssertNoPanics(t)

	ssh1Clients, err := scenario.ListTailscaleClients("user1")
	requireNoErrListClients(t, err)

	ssh2Clients, err := scenario.ListTailscaleClients("user2")
	requireNoErrListClients(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	_, err = scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	for _, client := range ssh1Clients {
		for _, peer := range ssh2Clients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHPermissionDenied(t, client, peer)
		}
	}

	for _, client := range ssh2Clients {
		for _, peer := range ssh1Clients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHPermissionDenied(t, client, peer)
		}
	}

	for _, client := range ssh1Clients {
		for _, peer := range ssh1Clients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHHostname(t, client, peer)
		}
	}

	for _, client := range ssh2Clients {
		for _, peer := range ssh2Clients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHHostname(t, client, peer)
		}
	}
}

func doSSH(
	t *testing.T,
	client TailscaleClient,
	peer TailscaleClient,
) (string, string, error) {
	t.Helper()
	return doSSHWithRetry(t, client, peer, true)
}

func doSSHWithoutRetry(
	t *testing.T,
	client TailscaleClient,
	peer TailscaleClient,
) (string, string, error) {
	t.Helper()
	return doSSHWithRetry(t, client, peer, false)
}

func doSSHWithRetry(
	t *testing.T,
	client TailscaleClient,
	peer TailscaleClient,
	retry bool,
) (string, string, error) {
	t.Helper()

	return doSSHWithRetryAsUser(t, client, peer, "ssh-it-user", retry)
}

func doSSHWithRetryAsUser(
	t *testing.T,
	client TailscaleClient,
	peer TailscaleClient,
	sshUser string,
	retry bool,
) (string, string, error) {
	t.Helper()

	peerFQDN, _ := peer.FQDN()

	command := []string{
		"/usr/bin/ssh", "-o StrictHostKeyChecking=no", "-o ConnectTimeout=1",
		fmt.Sprintf("%s@%s", sshUser, peerFQDN),
		"'hostname'",
	}

	log.Printf("Running from %s to %s as %s", client.Hostname(), peer.Hostname(), sshUser)
	log.Printf("Command: %s", strings.Join(command, " "))

	var (
		result, stderr string
		err            error
	)

	if retry {
		// Use [assert.EventuallyWithT] to retry SSH connections for success cases
		assert.EventuallyWithT(t, func(ct *assert.CollectT) {
			result, stderr, err = client.Execute(command)

			// If we get a permission denied error, we can fail immediately
			// since that is something we won't recover from by retrying.
			if err != nil && isSSHNoAccessStdError(stderr) {
				return // Don't retry permission denied errors
			}

			// For all other errors, assert no error to trigger retry
			assert.NoError(ct, err)
		}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.FastPoll)
	} else {
		// For failure cases, just execute once
		result, stderr, err = client.Execute(command)
	}

	return result, stderr, err
}

func assertSSHHostname(t *testing.T, client TailscaleClient, peer TailscaleClient) {
	t.Helper()

	result, _, err := doSSH(t, client, peer)
	require.NoError(t, err)

	require.Contains(t, peer.ContainerID(), strings.ReplaceAll(result, "\n", ""))
}

func assertSSHAcceptEnv(t *testing.T, client TailscaleClient, peer TailscaleClient) {
	t.Helper()

	peerFQDN, err := peer.FQDN()
	require.NoError(t, err)

	command := []string{
		"env", "HS_ACCEPTED=yes", "HS_REJECTED=yes",
		"/usr/bin/ssh", "-o StrictHostKeyChecking=no", "-o ConnectTimeout=1",
		"-o SendEnv=HS_ACCEPTED", "-o SendEnv=HS_REJECTED",
		"ssh-it-user@" + peerFQDN, "'env'",
	}

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		stdout, stderr, err := client.Execute(command)
		if !assert.NoError(c, err, "SSH stderr: %s", stderr) {
			return
		}

		vars := strings.Split(strings.TrimSpace(stdout), "\n")
		assert.Contains(c, vars, "HS_ACCEPTED=yes")
		assert.NotContains(c, vars, "HS_REJECTED=yes")
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.FastPoll,
		"SSH from %s to %s should forward only acceptEnv variables",
		client.Hostname(), peer.Hostname())
}

func assertSSHPermissionDenied(
	t *testing.T,
	client TailscaleClient,
	peer TailscaleClient,
) {
	t.Helper()

	result, stderr, err := doSSHWithoutRetry(t, client, peer)

	assert.Empty(t, result)

	assertSSHNoAccessStdError(t, err, stderr)
}

func assertSSHTimeout(t *testing.T, client TailscaleClient, peer TailscaleClient) {
	t.Helper()

	result, stderr, _ := doSSHWithoutRetry(t, client, peer)

	assert.Empty(t, result)

	if !strings.Contains(stderr, "Connection timed out") &&
		!strings.Contains(stderr, "Operation timed out") {
		t.Fatalf("connection did not time out")
	}
}

func assertSSHNoAccessStdError(t *testing.T, err error, stderr string) {
	t.Helper()
	require.Error(t, err)

	if !isSSHNoAccessStdError(stderr) {
		t.Errorf("expected stderr output suggesting access denied, got: %s", stderr)
	}
}

func doSSHAsUser(
	t *testing.T,
	client TailscaleClient,
	peer TailscaleClient,
	sshUser string,
) (string, string, error) {
	t.Helper()

	return doSSHWithRetryAsUser(t, client, peer, sshUser, true)
}

func assertSSHHostnameAsUser(
	t *testing.T,
	client TailscaleClient,
	peer TailscaleClient,
	sshUser string,
) {
	t.Helper()

	result, _, err := doSSHAsUser(t, client, peer, sshUser)
	require.NoError(t, err)

	require.Contains(t, peer.ContainerID(), strings.ReplaceAll(result, "\n", ""))
}

func assertSSHPermissionDeniedAsUser(
	t *testing.T,
	client TailscaleClient,
	peer TailscaleClient,
	sshUser string,
) {
	t.Helper()

	result, stderr, err := doSSHWithRetryAsUser(t, client, peer, sshUser, false)

	assert.Empty(t, result)

	assertSSHNoAccessStdError(t, err, stderr)
}

// TestSSHAutogroupSelf tests that SSH with autogroup:self works correctly:
// - Users can SSH to their own devices
// - Users cannot SSH to other users' devices.
func TestSSHAutogroupSelf(t *testing.T) {
	IntegrationSkip(t)

	scenario := sshScenario(t,
		&policyv2.Policy{
			ACLs: []policyv2.ACL{
				{
					Action:   "accept",
					Protocol: "tcp",
					Sources:  []policyv2.Alias{wildcard()},
					Destinations: []policyv2.AliasWithPorts{
						aliasWithPorts(wildcard(), tailcfg.PortRangeAny),
					},
				},
			},
			SSHs: []policyv2.SSH{
				{
					Action: "accept",
					Sources: policyv2.SSHSrcAliases{
						new(policyv2.AutoGroupMember),
					},
					Destinations: policyv2.SSHDstAliases{
						new(policyv2.AutoGroupSelf),
					},
					Users: []policyv2.SSHUser{policyv2.SSHUser("ssh-it-user")},
				},
			},
		},
		"ssh-agself",
		2, // 2 clients per user
	)
	defer scenario.ShutdownAssertNoPanics(t)

	user1Clients, err := scenario.ListTailscaleClients("user1")
	requireNoErrListClients(t, err)

	user2Clients, err := scenario.ListTailscaleClients("user2")
	requireNoErrListClients(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	// Test that user1's devices can SSH to each other
	for _, client := range user1Clients {
		for _, peer := range user1Clients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHHostname(t, client, peer)
		}
	}

	// Test that user2's devices can SSH to each other
	for _, client := range user2Clients {
		for _, peer := range user2Clients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHHostname(t, client, peer)
		}
	}

	// Test that user1 cannot SSH to user2's devices
	for _, client := range user1Clients {
		for _, peer := range user2Clients {
			assertSSHPermissionDenied(t, client, peer)
		}
	}

	// Test that user2 cannot SSH to user1's devices
	for _, client := range user2Clients {
		for _, peer := range user1Clients {
			assertSSHPermissionDenied(t, client, peer)
		}
	}
}

type sshCheckResult struct {
	stdout string
	stderr string
	err    error
}

// doSSHCheck runs SSH in a goroutine with a longer timeout, returning a channel
// for the result. The SSH command will block while waiting for auth approval in
// check mode.
func doSSHCheck(
	t *testing.T,
	client TailscaleClient,
	peer TailscaleClient,
) chan sshCheckResult {
	t.Helper()

	return doSSHCheckWithTimeout(t, client, peer, 60*time.Second)
}

// doSSHCheckWithTimeout is like doSSHCheck but lets the caller extend how long
// the blocking SSH command may run, for flows that hold the check open longer
// (e.g. while the control plane restarts).
func doSSHCheckWithTimeout(
	t *testing.T,
	client TailscaleClient,
	peer TailscaleClient,
	timeout time.Duration,
) chan sshCheckResult {
	t.Helper()

	peerFQDN, _ := peer.FQDN()

	// stderr also goes to a file while ssh runs: the check's banner names
	// the auth URL, which findSSHCheckAuthID reads from there.
	command := []string{
		"sh",
		"-c",
		fmt.Sprintf(
			"/usr/bin/ssh -o StrictHostKeyChecking=no -o ConnectTimeout=30 %s@%s hostname 2>%s; rc=$?; cat %s >&2; exit $rc",
			"ssh-it-user",
			peerFQDN,
			sshCheckStderr,
			sshCheckStderr,
		),
	}

	log.Printf(
		"[SSH check] Running from %s to %s",
		client.Hostname(),
		peer.Hostname(),
	)

	ch := make(chan sshCheckResult, 1)

	go func() {
		stdout, stderr, err := client.Execute(
			command,
			dockertestutil.ExecuteCommandTimeout(timeout),
		)
		ch <- sshCheckResult{stdout, stderr, err}
	}()

	return ch
}

// sshCheckStderr is where doSSHCheck keeps the stderr of ssh as it runs.
const sshCheckStderr = "/tmp/ssh-check.stderr"

// sshCheckAuthIDs is every auth ID in the banners client's running SSH
// check printed, oldest first. The server writes the ID nowhere else a test
// can read: it is a secret, and its log names the kind only.
func sshCheckAuthIDs(client TailscaleClient) ([]string, error) {
	stdout, _, err := client.Execute([]string{"cat", sshCheckStderr})

	return authIDPattern.FindAllString(stdout, -1), err
}

// findSSHCheckAuthID polls the stderr of client's SSH check for the auth
// ID the check's banner names.
func findSSHCheckAuthID(t *testing.T, client TailscaleClient) string {
	t.Helper()

	var authID string

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		ids, err := sshCheckAuthIDs(client)
		assert.NoError(c, err)

		if len(ids) > 0 {
			authID = ids[len(ids)-1]
		}

		assert.NotEmpty(c, authID, "auth-id not found in the SSH check banner")
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "waiting for SSH check auth-id in the banner")

	return authID
}

// sshCheckPolicy returns a [policyv2.Policy] with SSH "check" mode for group:integration-test
// targeting autogroup:self and autogroup:tagged destinations. With no tagged
// nodes, user1 can only target its own devices, so callers need two per user.
func sshCheckPolicy() *policyv2.Policy {
	return &policyv2.Policy{
		Groups: policyv2.Groups{
			policyv2.Group("group:integration-test"): []policyv2.Username{
				policyv2.Username("user1@"),
			},
		},
		ACLs: []policyv2.ACL{
			{
				Action:   "accept",
				Protocol: "tcp",
				Sources:  []policyv2.Alias{wildcard()},
				Destinations: []policyv2.AliasWithPorts{
					aliasWithPorts(wildcard(), tailcfg.PortRangeAny),
				},
			},
		},
		SSHs: []policyv2.SSH{
			{
				Action:  "check",
				Sources: policyv2.SSHSrcAliases{groupp("group:integration-test")},
				Destinations: policyv2.SSHDstAliases{
					new(policyv2.AutoGroupSelf),
					new(policyv2.AutoGroupTagged),
				},
				Users: []policyv2.SSHUser{policyv2.SSHUser("ssh-it-user")},
			},
		},
	}
}

// sshCheckPolicyWithPeriod returns a [policyv2.Policy] with SSH "check" mode and a
// specified checkPeriod for session duration.
func sshCheckPolicyWithPeriod(period time.Duration) *policyv2.Policy {
	return &policyv2.Policy{
		Groups: policyv2.Groups{
			policyv2.Group("group:integration-test"): []policyv2.Username{
				policyv2.Username("user1@"),
			},
		},
		ACLs: []policyv2.ACL{
			{
				Action:   "accept",
				Protocol: "tcp",
				Sources:  []policyv2.Alias{wildcard()},
				Destinations: []policyv2.AliasWithPorts{
					aliasWithPorts(wildcard(), tailcfg.PortRangeAny),
				},
			},
		},
		SSHs: []policyv2.SSH{
			{
				Action:  "check",
				Sources: policyv2.SSHSrcAliases{groupp("group:integration-test")},
				Destinations: policyv2.SSHDstAliases{
					new(policyv2.AutoGroupSelf),
					new(policyv2.AutoGroupTagged),
				},
				Users:       []policyv2.SSHUser{policyv2.SSHUser("ssh-it-user")},
				CheckPeriod: &policyv2.SSHCheckPeriod{Duration: period},
			},
		},
	}
}

// findNewSSHCheckAuthID polls the stderr of client's SSH check for an
// auth ID that differs from excludeID. Used to verify re-authentication.
func findNewSSHCheckAuthID(
	t *testing.T,
	client TailscaleClient,
	excludeID string,
) string {
	t.Helper()

	var authID string

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		ids, err := sshCheckAuthIDs(client)
		assert.NoError(c, err)

		for _, id := range ids {
			if id != excludeID {
				authID = id
			}
		}

		assert.NotEmpty(c, authID, "new auth-id not found in the SSH check banner")
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.SlowPoll, "waiting for new SSH check auth-id")

	return authID
}

func TestSSHOneUserToOneCheckModeCLI(t *testing.T) {
	IntegrationSkip(t)

	scenario := sshScenario(t, sshCheckPolicy(), "ssh-checkcli", 2)
	// defer scenario.ShutdownAssertNoPanics(t)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	user1Clients, err := scenario.ListTailscaleClients("user1")
	requireNoErrListClients(t, err)

	user2Clients, err := scenario.ListTailscaleClients("user2")
	requireNoErrListClients(t, err)

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	_, err = scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	// One pair only: findSSHCheckAuthID returns the newest auth-id in the
	// log, so a second check in the same run would pick up a stale one.
	require.Len(t, user1Clients, 2)
	client, peer := user1Clients[0], user1Clients[1]

	// Start SSH — will block waiting for check auth
	sshResult := doSSHCheck(t, client, peer)

	// Find the auth-id from headscale logs
	authID := findSSHCheckAuthID(t, client)

	// Approve via CLI
	_, err = headscale.Execute(
		[]string{
			"headscale", "auth", "approve", authID,
		},
	)
	require.NoError(t, err)

	// Wait for SSH to complete
	select {
	case result := <-sshResult:
		require.NoError(t, result.err)
		require.Contains(
			t,
			peer.ContainerID(),
			strings.ReplaceAll(result.stdout, "\n", ""),
		)
	case <-time.After(30 * time.Second):
		t.Fatal("SSH did not complete after auth approval")
	}

	// autogroup:self never reaches another user's devices.
	for _, client := range user1Clients {
		for _, peer := range user2Clients {
			assertSSHPermissionDenied(t, client, peer)
		}
	}

	// user2 cannot SSH — not in the check policy group
	for _, client := range user2Clients {
		for _, peer := range allClients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHPermissionDenied(t, client, peer)
		}
	}
}

func TestSSHOneUserToOneCheckModeOIDC(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser:         2,
		Users:                []string{"user1", "user2"},
		OIDCSkipUserCreation: true,
		OIDCUsers: []mockoidc.MockUser{
			// First 4: consumed during node registration, user by user
			oidcMockUser("user1", true),
			oidcMockUser("user1", true),
			oidcMockUser("user2", true),
			oidcMockUser("user2", true),
			// Extra: consumed during SSH check auth flows.
			// Each SSH check pops one user from the queue.
			oidcMockUser("user1", true),
		},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)
	// defer scenario.ShutdownAssertNoPanics(t)

	oidcMap := map[string]string{
		"HEADSCALE_OIDC_ISSUER":        scenario.mockOIDC.Issuer(),
		"HEADSCALE_OIDC_CLIENT_ID":     scenario.mockOIDC.ClientID(),
		"CREDENTIALS_DIRECTORY_TEST":   "/tmp",
		"HEADSCALE_OIDC_CLIENT_SECRET": oidcClientFileRef,
	}

	err = scenario.CreateHeadscaleEnvWithLoginURL(
		[]tsic.Option{
			tsic.WithSSH(),
			tsic.WithNetfilter("off"),
			tsic.WithPackages("openssh"),
			tsic.WithExtraCommands("adduser ssh-it-user"),
			tsic.WithDockerWorkdir("/"),
		},
		hsic.WithACLPolicy(sshCheckPolicy()),
		hsic.WithTestName("sshcheckoidc"),
		hsic.WithConfigEnv(oidcMap),
		hsic.WithFileInContainer(
			"/tmp/hs_client_oidc_secret",
			[]byte(scenario.mockOIDC.ClientSecret()),
		),
	)
	require.NoError(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	user1Clients, err := scenario.ListTailscaleClients("user1")
	requireNoErrListClients(t, err)

	user2Clients, err := scenario.ListTailscaleClients("user2")
	requireNoErrListClients(t, err)

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	_, err = scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	// One pair only: findSSHCheckAuthID returns the newest auth-id in the
	// log, and the OIDC queue holds a single extra login.
	require.Len(t, user1Clients, 2)
	client, peer := user1Clients[0], user1Clients[1]

	// Start SSH — will block waiting for check auth
	sshResult := doSSHCheck(t, client, peer)

	// Find the auth-id from headscale logs
	authID := findSSHCheckAuthID(t, client)

	// Build auth URL and visit it to trigger OIDC flow.
	// The mock OIDC server auto-authenticates from the user queue.
	authURL := headscale.GetEndpoint() + "/auth/" + authID
	parsedURL, err := url.Parse(authURL)
	require.NoError(t, err)

	_, err = doLoginURL("ssh-check-oidc", parsedURL)
	require.NoError(t, err)

	// Wait for SSH to complete
	select {
	case result := <-sshResult:
		require.NoError(t, result.err)
		require.Contains(
			t,
			peer.ContainerID(),
			strings.ReplaceAll(result.stdout, "\n", ""),
		)
	case <-time.After(30 * time.Second):
		t.Fatal("SSH did not complete after OIDC auth")
	}

	// autogroup:self never reaches another user's devices.
	for _, client := range user1Clients {
		for _, peer := range user2Clients {
			assertSSHPermissionDenied(t, client, peer)
		}
	}

	// user2 cannot SSH — not in the check policy group
	for _, client := range user2Clients {
		for _, peer := range allClients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHPermissionDenied(t, client, peer)
		}
	}
}

// TestSSHCheckModeUnapprovedTimeout verifies that SSH in check mode is rejected
// when nobody approves the auth request and the registration cache entry expires.
func TestSSHCheckModeUnapprovedTimeout(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: 2,
		Users:        []string{"user1", "user2"},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{
			tsic.WithSSH(),
			tsic.WithNetfilter("off"),
			tsic.WithPackages("openssh"),
			tsic.WithExtraCommands("adduser ssh-it-user"),
			tsic.WithDockerWorkdir("/"),
		},
		hsic.WithACLPolicy(sshCheckPolicy()),
		hsic.WithTestName("sshchecktimeout"),
		hsic.WithConfigEnv(map[string]string{
			"HEADSCALE_TUNING_REGISTER_CACHE_EXPIRATION": "15s",
		}),
	)
	require.NoError(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)

	user1Clients, err := scenario.ListTailscaleClients("user1")
	requireNoErrListClients(t, err)

	user2Clients, err := scenario.ListTailscaleClients("user2")
	requireNoErrListClients(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	_, err = scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	// user1 attempts SSH to its other device — enters check flow, but
	// nobody approves
	require.Len(t, user1Clients, 2)
	client, peer := user1Clients[0], user1Clients[1]

	sshResult := doSSHCheck(t, client, peer)

	// Confirm the check flow was entered
	_ = findSSHCheckAuthID(t, client)

	// Do NOT approve — wait for cache expiry and SSH rejection
	select {
	case result := <-sshResult:
		require.Error(t, result.err, "SSH should be rejected when unapproved")
		assert.Empty(t, result.stdout, "no command output expected on rejection")
	case <-time.After(60 * time.Second):
		t.Fatal("SSH did not complete after cache expiry timeout")
	}

	// user2 still gets immediate Permission Denied
	for _, client := range user2Clients {
		for _, peer := range allClients {
			if client.Hostname() == peer.Hostname() {
				continue
			}

			assertSSHPermissionDenied(t, client, peer)
		}
	}
}

// TestSSHCheckModeCheckPeriodCLI verifies that after approval with a short
// checkPeriod, the session expires and the next SSH connection requires
// re-authentication via a new check flow.
func TestSSHCheckModeCheckPeriodCLI(t *testing.T) {
	IntegrationSkip(t)

	// 1 minute is the documented minimum checkPeriod
	scenario := sshScenario(
		t,
		sshCheckPolicyWithPeriod(time.Minute),
		"ssh-checkperiod",
		2,
	)
	defer scenario.ShutdownAssertNoPanics(t)

	user1Clients, err := scenario.ListTailscaleClients("user1")
	requireNoErrListClients(t, err)

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	_, err = scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	require.Len(t, user1Clients, 2)
	client, peer := user1Clients[0], user1Clients[1]

	// === Phase 1: First SSH check — approve, verify success ===
	sshResult := doSSHCheck(t, client, peer)
	firstAuthID := findSSHCheckAuthID(t, client)

	_, err = headscale.Execute(
		[]string{
			"headscale", "auth", "approve", firstAuthID,
		},
	)
	require.NoError(t, err)

	select {
	case result := <-sshResult:
		require.NoError(t, result.err, "first SSH should succeed after approval")
		require.Contains(
			t,
			peer.ContainerID(),
			strings.ReplaceAll(result.stdout, "\n", ""),
		)
	case <-time.After(30 * time.Second):
		t.Fatal("first SSH did not complete after auth approval")
	}

	// === Phase 2: Wait for checkPeriod to expire ===
	//nolint:forbidigo // Intentional sleep: waiting for the check period session
	// to expire. This is a time-based expiry, not a pollable condition — the
	// Tailscale client caches the approval for SessionDuration and only
	// re-triggers the check flow after it elapses.
	time.Sleep(70 * time.Second)

	// === Phase 3: Second SSH — must re-authenticate ===
	sshResult2 := doSSHCheck(t, client, peer)
	secondAuthID := findNewSSHCheckAuthID(t, client, firstAuthID)

	// NotEqual would print the auth ID, which answers the check.
	require.True(t, firstAuthID != secondAuthID, //nolint:testifylint // see above
		"second SSH should trigger a new auth flow after checkPeriod expiry",
	)

	_, err = headscale.Execute(
		[]string{
			"headscale", "auth", "approve", secondAuthID,
		},
	)
	require.NoError(t, err)

	select {
	case result := <-sshResult2:
		require.NoError(t, result.err, "second SSH should succeed after re-approval")
		require.Contains(
			t,
			peer.ContainerID(),
			strings.ReplaceAll(result.stdout, "\n", ""),
		)
	case <-time.After(30 * time.Second):
		t.Fatal("second SSH did not complete after re-auth approval")
	}
}

// TestSSHCheckModeAutoApprove verifies that after SSH check approval, a second
// SSH within the checkPeriod is auto-approved without requiring manual approval.
func TestSSHCheckModeAutoApprove(t *testing.T) {
	IntegrationSkip(t)

	// 5 minute checkPeriod — long enough not to expire during test
	scenario := sshScenario(
		t,
		sshCheckPolicyWithPeriod(5*time.Minute),
		"ssh-autoapprove",
		2,
	)
	defer scenario.ShutdownAssertNoPanics(t)

	user1Clients, err := scenario.ListTailscaleClients("user1")
	requireNoErrListClients(t, err)

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	_, err = scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	require.Len(t, user1Clients, 2)
	client, peer := user1Clients[0], user1Clients[1]

	// === Phase 1: First SSH check — approve, verify success ===
	sshResult := doSSHCheck(t, client, peer)
	firstAuthID := findSSHCheckAuthID(t, client)

	_, err = headscale.Execute(
		[]string{
			"headscale", "auth", "approve", firstAuthID,
		},
	)
	require.NoError(t, err)

	select {
	case result := <-sshResult:
		require.NoError(t, result.err, "first SSH should succeed after approval")
		require.Contains(
			t,
			peer.ContainerID(),
			strings.ReplaceAll(result.stdout, "\n", ""),
		)
	case <-time.After(30 * time.Second):
		t.Fatal("first SSH did not complete after auth approval")
	}

	// === Phase 2: Immediate retry — should auto-approve ===
	result, _, err := doSSH(t, client, peer)
	require.NoError(t, err, "second SSH should auto-approve without manual auth")
	require.Contains(
		t,
		peer.ContainerID(),
		strings.ReplaceAll(result, "\n", ""),
	)
}

// TestSSHCheckModeSessionLossReDelegates reproduces the failure in
// https://github.com/juanfont/headscale/issues/3305 with a real client: an SSH
// connection in check mode is pending a verdict when the control plane
// restarts, which drops the in-memory auth cache so the session the client is
// still polling for is gone. The client must recover — the server re-delegates
// a fresh check rather than dead-ending the now-defunct auth_id — and once that
// fresh check is approved the SSH connection completes.
func TestSSHCheckModeSessionLossReDelegates(t *testing.T) {
	IntegrationSkip(t)

	scenario := sshScenario(t, sshCheckPolicy(), "ssh-sessionloss", 2)
	defer scenario.ShutdownAssertNoPanics(t)

	user1Clients, err := scenario.ListTailscaleClients("user1")
	requireNoErrListClients(t, err)

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	_, err = scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	require.Len(t, user1Clients, 2)
	client, peer := user1Clients[0], user1Clients[1]

	// Start SSH — blocks waiting for the check verdict while the
	// pending auth session sits in the control plane's cache. Allow a
	// generous window: the flow spans a full control-plane restart.
	sshResult := doSSHCheckWithTimeout(t, client, peer, 120*time.Second)

	firstAuthID := findSSHCheckAuthID(t, client)

	// Restart the control plane: the in-memory auth cache is dropped
	// (the on-disk database and keys persist), so the auth_id the
	// client is still polling for no longer exists.
	err = headscale.Restart()
	require.NoError(t, err, "restarting headscale should succeed")

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	// The client keeps polling the now-missing auth_id; with the fix the
	// server re-delegates a fresh session instead of returning an error
	// the client cannot recover from. A new auth_id only appears if the
	// re-delegation happened.
	secondAuthID := findNewSSHCheckAuthID(t, client, firstAuthID)
	// NotEqual would print the auth ID, which answers the check.
	require.True(t, firstAuthID != secondAuthID, //nolint:testifylint // see above
		"a lost session under an active check must re-delegate with a new auth_id")

	// Approve the re-delegated session; the SSH connection must now
	// complete instead of hanging until it times out.
	_, err = headscale.Execute(
		[]string{
			"headscale", "auth", "approve", secondAuthID,
		},
	)
	require.NoError(t, err)

	select {
	case result := <-sshResult:
		require.NoError(
			t,
			result.err,
			"SSH should succeed after re-delegation recovers the lost session",
		)
		require.Contains(
			t,
			peer.ContainerID(),
			strings.ReplaceAll(result.stdout, "\n", ""),
		)
	case <-time.After(90 * time.Second):
		t.Fatal("SSH did not complete after session-loss re-delegation")
	}
}

// TestSSHCheckModeNegativeCLI verifies that `headscale auth reject`
// properly denies an SSH check.
func TestSSHCheckModeNegativeCLI(t *testing.T) {
	IntegrationSkip(t)

	scenario := sshScenario(t, sshCheckPolicy(), "ssh-negcli", 2)
	defer scenario.ShutdownAssertNoPanics(t)

	user1Clients, err := scenario.ListTailscaleClients("user1")
	requireNoErrListClients(t, err)

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	_, err = scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	require.Len(t, user1Clients, 2)
	client, peer := user1Clients[0], user1Clients[1]

	sshResult := doSSHCheck(t, client, peer)
	authID := findSSHCheckAuthID(t, client)

	// Reject via CLI
	_, err = headscale.Execute(
		[]string{
			"headscale", "auth", "reject", authID, "--force",
		},
	)
	require.NoError(t, err)

	select {
	case result := <-sshResult:
		require.Error(t, result.err, "SSH should be rejected")
		assert.Empty(t, result.stdout, "no command output expected on rejection")
	case <-time.After(30 * time.Second):
		t.Fatal("SSH did not complete after auth rejection")
	}
}

// TestSSHCheckPageCommand approves an SSH check with the command its page
// prints, as an admin who opens the link of the banner and copies it does.
func TestSSHCheckPageCommand(t *testing.T) {
	IntegrationSkip(t)

	scenario := sshScenario(t, sshCheckPolicy(), "ssh-checkpage", 2)
	defer scenario.ShutdownAssertNoPanics(t)

	user1Clients, err := scenario.ListTailscaleClients("user1")
	requireNoErrListClients(t, err)

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	_, err = scenario.ListTailscaleClientsFQDNs()
	requireNoErrListFQDN(t, err)

	require.Len(t, user1Clients, 2)
	client, peer := user1Clients[0], user1Clients[1]

	sshResult := doSSHCheck(t, client, peer)
	authID := findSSHCheckAuthID(t, client)

	pageURL, err := url.Parse(headscale.GetEndpoint() + "/auth/" + authID)
	require.NoError(t, err)

	body, err := doLoginURL(client.Hostname(), pageURL)
	require.NoError(t, err)

	runPageCommand(t, headscale, body, "user1")

	select {
	case result := <-sshResult:
		require.NoError(t, result.err)
		require.Contains(
			t,
			peer.ContainerID(),
			strings.ReplaceAll(result.stdout, "\n", ""),
		)
	case <-time.After(30 * time.Second):
		t.Fatal("SSH did not complete after the page's command approved it")
	}
}

// TestSSHLocalpart tests that SSH with localpart:*@<domain> works correctly.
// localpart maps the local-part of each user's OIDC email to an OS user,
// so user1@headscale.net can SSH as local user "user1".
// This requires OIDC login so that users have real email addresses.
func TestSSHLocalpart(t *testing.T) {
	IntegrationSkip(t)

	baseACLs := []policyv2.ACL{
		{
			Action:   "accept",
			Protocol: "tcp",
			Sources:  []policyv2.Alias{wildcard()},
			Destinations: []policyv2.AliasWithPorts{
				aliasWithPorts(wildcard(), tailcfg.PortRangeAny),
			},
		},
	}

	tests := []struct {
		name   string
		policy *policyv2.Policy
		testFn func(t *testing.T, scenario *Scenario)
	}{
		{
			name: "SelfAndTagged",
			policy: &policyv2.Policy{
				ACLs: baseACLs,
				SSHs: []policyv2.SSH{
					{
						Action:  "accept",
						Sources: policyv2.SSHSrcAliases{new(policyv2.AutoGroupMember)},
						Destinations: policyv2.SSHDstAliases{
							new(policyv2.AutoGroupSelf),
							new(policyv2.AutoGroupTagged),
						},
						Users: []policyv2.SSHUser{"localpart:*@headscale.net"},
					},
				},
			},
			testFn: func(t *testing.T, scenario *Scenario) {
				t.Helper()

				// On its own devices each user logs in as its own localpart and
				// not as the other user's: localpart maps the source, not the
				// destination.
				for user, other := range map[string]string{"user1": "user2", "user2": "user1"} {
					clients, err := scenario.ListTailscaleClients(user)
					requireNoErrListClients(t, err)

					for _, client := range clients {
						for _, peer := range clients {
							if client.Hostname() == peer.Hostname() {
								continue
							}

							assertSSHHostnameAsUser(t, client, peer, user)
							assertSSHPermissionDeniedAsUser(t, client, peer, other)
						}
					}
				}
			},
		},
		{
			name: "AutogroupSelf",
			policy: &policyv2.Policy{
				ACLs: baseACLs,
				SSHs: []policyv2.SSH{
					{
						Action: "accept",
						Sources: policyv2.SSHSrcAliases{
							new(policyv2.AutoGroupMember),
						},
						Destinations: policyv2.SSHDstAliases{new(policyv2.AutoGroupSelf)},
						Users:        []policyv2.SSHUser{"localpart:*@headscale.net"},
					},
				},
			},
			testFn: func(t *testing.T, scenario *Scenario) {
				t.Helper()

				user1Clients, err := scenario.ListTailscaleClients("user1")
				requireNoErrListClients(t, err)

				user2Clients, err := scenario.ListTailscaleClients("user2")
				requireNoErrListClients(t, err)

				// With autogroup:self, cross-user SSH should be denied regardless of localpart.
				// user1 cannot SSH to user2's nodes as "user1"
				for _, client := range user1Clients {
					for _, peer := range user2Clients {
						assertSSHPermissionDeniedAsUser(t, client, peer, "user1")
					}
				}

				// user2 cannot SSH to user1's nodes as "user2"
				for _, client := range user2Clients {
					for _, peer := range user1Clients {
						assertSSHPermissionDeniedAsUser(t, client, peer, "user2")
					}
				}

				// user1 also cannot SSH to user2's nodes as "user2"
				for _, client := range user1Clients {
					for _, peer := range user2Clients {
						assertSSHPermissionDeniedAsUser(t, client, peer, "user2")
					}
				}
			},
		},
		{
			name: "LocalpartPlusRoot",
			policy: &policyv2.Policy{
				ACLs: baseACLs,
				SSHs: []policyv2.SSH{
					{
						Action:  "accept",
						Sources: policyv2.SSHSrcAliases{new(policyv2.AutoGroupMember)},
						Destinations: policyv2.SSHDstAliases{
							new(policyv2.AutoGroupSelf),
							new(policyv2.AutoGroupTagged),
						},
						Users: []policyv2.SSHUser{
							"localpart:*@headscale.net",
							"root",
						},
					},
				},
			},
			testFn: func(t *testing.T, scenario *Scenario) {
				t.Helper()

				// A localpart entry does not crowd out a literal user in the
				// same rule.
				for _, user := range []string{"user1", "user2"} {
					clients, err := scenario.ListTailscaleClients(user)
					requireNoErrListClients(t, err)

					for _, client := range clients {
						for _, peer := range clients {
							if client.Hostname() == peer.Hostname() {
								continue
							}

							assertSSHHostnameAsUser(t, client, peer, user)
							assertSSHHostnameAsUser(t, client, peer, "root")
						}
					}
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Two nodes per user: autogroup:self gives each user only its own
			// devices to SSH into.
			spec := ScenarioSpec{
				NodesPerUser: 2,
				Users:        []string{"user1", "user2"},
				// Registration logs in user by user, popping one per node.
				OIDCUsers: []mockoidc.MockUser{
					oidcMockUser("user1", true),
					oidcMockUser("user1", true),
					oidcMockUser("user2", true),
					oidcMockUser("user2", true),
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

			err = scenario.CreateHeadscaleEnvWithLoginURL(
				[]tsic.Option{
					tsic.WithSSH(),
					tsic.WithNetfilter("off"),
					tsic.WithPackages("openssh"),
					tsic.WithExtraCommands("adduser user1", "adduser user2"),
					tsic.WithDockerWorkdir("/"),
				},
				hsic.WithTestName("sshlocalpart"),
				hsic.WithACLPolicy(tt.policy),
				hsic.WithConfigEnv(oidcMap),
				hsic.WithFileInContainer(
					"/tmp/hs_client_oidc_secret",
					[]byte(scenario.mockOIDC.ClientSecret()),
				),
			)
			requireNoErrHeadscaleEnv(t, err)

			err = scenario.WaitForTailscaleSync()
			requireNoErrSync(t, err)

			_, err = scenario.ListTailscaleClientsFQDNs()
			requireNoErrListFQDN(t, err)

			tt.testFn(t, scenario)
		})
	}
}
