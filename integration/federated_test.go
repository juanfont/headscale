package integration

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/integration/hsic"
	"github.com/juanfont/headscale/integration/integrationutil"
	"github.com/juanfont/headscale/integration/tsic"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

// workloadToken asks the mock OIDC server for an ID token with claims, as
// a workload asks its platform (GitHub Actions, a cloud) for one.
func workloadToken(t *testing.T, issuer string, claims map[string]any) string {
	t.Helper()

	body, err := json.Marshal(claims)
	require.NoError(t, err)

	req, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		issuer+"/workload-token",
		bytes.NewReader(body),
	)
	require.NoError(t, err)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	token, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(token))

	return string(token)
}

// TestFederatedIdentityLogin registers nodes with workload identity
// federation, as the Tailscale GitHub Action does: the stock client
// exchanges an OIDC ID token for an access token of a federated identity
// (`tailscale up --client-id --id-token`), makes an auth key with it, and
// joins tagged with the identity's tags. An ID token is exchanged once, and
// one whose claims do not match the identity is refused.
func TestFederatedIdentityLogin(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: 0,
		Users:        []string{"user1"},
		// Starts the mock OIDC server, the issuer of the ID tokens.
		OIDCUsers: []mockoidc.MockUser{oidcMockUser("user1", true)},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)

	defer scenario.ShutdownAssertNoPanics(t)

	policy := &policyv2.Policy{
		TagOwners: policyv2.TagOwners{"tag:ci": policyv2.Owners{}},
		ACLs: []policyv2.ACL{{
			Action:  "accept",
			Sources: []policyv2.Alias{policyv2.Wildcard},
			Destinations: []policyv2.AliasWithPorts{{
				Alias: policyv2.Wildcard,
				Ports: []tailcfg.PortRange{tailcfg.PortRangeAny},
			}},
		}},
	}

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
		hsic.WithACLPolicy(policy),
		hsic.WithTestName("federated"),
		// The mock issuer serves http.
		hsic.WithConfigEnv(map[string]string{
			"HEADSCALE_DEBUG_FEDERATION_INSECURE_ISSUERS": "true",
		}),
	)
	requireNoErrHeadscaleEnv(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	issuer := scenario.mockOIDC.Issuer()

	clientID, audience, err := headscale.CreateFederatedIdentity(
		t.Context(),
		issuer,
		"repo:org/repo:*",
		map[string]string{"repository_id": "123"},
		[]string{"auth_keys"},
		[]string{"tag:ci"},
	)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(clientID, "fed-"), clientID)

	claims := func(repositoryID string) map[string]any {
		return map[string]any{
			"aud":           audience,
			"sub":           "repo:org/repo:ref:refs/heads/main",
			"repository_id": repositoryID,
		}
	}

	up := func(client TailscaleClient, idToken string) error {
		_, _, err := client.Execute([]string{
			"tailscale", "up",
			"--login-server=" + headscale.GetEndpoint(),
			"--hostname=" + client.Hostname(),
			"--client-id=" + clientID,
			"--id-token=" + idToken,
			"--advertise-tags=tag:ci",
			"--timeout=60s",
		})

		return err
	}

	idToken := workloadToken(t, issuer, claims("123"))

	first, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)
	require.NoError(t, up(first, idToken))

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 1)

		for _, node := range nodes {
			assertNodeHasTagsWithCollect(c, node, []string{"tag:ci"})
		}
	}, integrationutil.ScaledTimeout(30*time.Second), integrationutil.SlowPoll,
		"the node that exchanged an ID token joins tagged tag:ci")

	// The same ID token is refused the second time, and so is one for
	// another repository.
	second, err := scenario.CreateTailscaleNode(
		"head",
		tsic.WithNetwork(scenario.networks[scenario.testDefaultNetwork]),
	)
	require.NoError(t, err)

	err = up(second, idToken)
	require.Error(t, err, "an ID token is exchanged once")

	err = up(second, workloadToken(t, issuer, claims("999")))
	require.Error(t, err, "an ID token for another repository is refused")

	// A fresh, matching ID token joins.
	require.NoError(t, up(second, workloadToken(t, issuer, claims("123"))))

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		nodes, err := headscale.ListNodes()
		assert.NoError(c, err)
		assert.Len(c, nodes, 2)

		for _, node := range nodes {
			assertNodeHasTagsWithCollect(c, node, []string{"tag:ci"})
		}
	}, integrationutil.ScaledTimeout(30*time.Second), integrationutil.SlowPoll,
		"a node with a fresh ID token joins tagged tag:ci")
}
