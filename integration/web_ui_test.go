package integration

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/juanfont/headscale/integration/hsic"
	"github.com/juanfont/headscale/integration/integrationutil"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var webUICSRFTokenRe = regexp.MustCompile(`name="csrf-token" content="([0-9a-f]+)"`)

// TestWebUIAdminRenamesNode signs an admin in to the panel with the OIDC
// provider the nodes use, renames a node there and waits for the client to see
// the new name. A user who may join nodes but is not an admin gets no session.
func TestWebUIAdminRenamesNode(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: 1,
		Users:        []string{"user1"},
		// The mock provider serves logins in this order: the node, the admin's
		// panel login, the refused panel login.
		OIDCUsers: []mockoidc.MockUser{
			oidcMockUser("user1", true),
			oidcMockUser("admin", true),
			oidcMockUser("user1", true),
		},
	}

	scenario, err := NewScenario(spec)

	require.NoError(t, err)
	defer scenario.ShutdownAssertNoPanics(t)

	err = scenario.CreateHeadscaleEnvWithLoginURL(
		nil,
		hsic.WithTestName("webui"),
		hsic.WithConfigEnv(map[string]string{
			"HEADSCALE_OIDC_ISSUER":         scenario.mockOIDC.Issuer(),
			"HEADSCALE_OIDC_CLIENT_ID":      scenario.mockOIDC.ClientID(),
			"HEADSCALE_OIDC_CLIENT_SECRET":  oidcClientFileRef,
			"CREDENTIALS_DIRECTORY_TEST":    "/tmp",
			"HEADSCALE_WEB_UI_ENABLED":      "true",
			"HEADSCALE_WEB_UI_ADMIN_EMAILS": "admin@headscale.net",
		}),
		hsic.WithFileInContainer(
			"/tmp/hs_client_oidc_secret",
			[]byte(scenario.mockOIDC.ClientSecret()),
		),
	)
	requireNoErrHeadscaleEnv(t, err)

	allClients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)
	require.Len(t, allClients, 1)

	err = scenario.WaitForTailscaleSync()
	requireNoErrSync(t, err)

	headscale, err := scenario.Headscale()
	requireNoErrGetHeadscale(t, err)

	endpoint := headscale.GetEndpoint()
	loginURL, err := url.Parse(endpoint + "/admin/login")
	require.NoError(t, err)

	admin, err := newLoginHTTPClient("admin")
	require.NoError(t, err)

	page, _, err := doLoginURLWithClient("admin", loginURL, admin, true)
	require.NoError(t, err)

	csrf := webUICSRFTokenRe.FindStringSubmatch(page)
	require.NotNil(t, csrf, "the login should end on the console")

	panel := func(hc *http.Client, method, path, body string) (int, []byte) {
		t.Helper()

		req, err := http.NewRequestWithContext(
			t.Context(),
			method,
			endpoint+"/admin/api"+path,
			strings.NewReader(body),
		)
		require.NoError(t, err)
		req.Header.Set("Origin", endpoint)
		req.Header.Set("X-Csrf-Token", csrf[1])
		req.Header.Set("Content-Type", "application/merge-patch+json")

		resp, err := hc.Do(req)
		require.NoError(t, err)

		defer resp.Body.Close()

		out, err := io.ReadAll(resp.Body)
		require.NoError(t, err)

		return resp.StatusCode, out
	}

	status, body := panel(admin, http.MethodGet, "/nodes", "")
	require.Equal(t, http.StatusOK, status, string(body))

	var list struct {
		Nodes []clientv0.Node `json:"nodes"`
	}
	require.NoError(t, json.Unmarshal(body, &list))
	require.Len(t, list.Nodes, 1)

	status, body = panel(
		admin,
		http.MethodPatch,
		"/nodes/"+list.Nodes[0].Id,
		`{"name":"renamed-in-panel"}`,
	)
	require.Equal(t, http.StatusOK, status, string(body))

	assert.EventuallyWithT(t, func(ct *assert.CollectT) {
		status, err := allClients[0].Status()
		if assert.NoError(ct, err) {
			assert.Equal(ct, "renamed-in-panel.headscale.net.", status.Self.DNSName)
		}
	}, integrationutil.ScaledTimeout(20*time.Second), 1*time.Second, "client should see the name set in the panel")

	user, err := newLoginHTTPClient("user1")
	require.NoError(t, err)

	page, _, err = doLoginURLWithClient("user1", loginURL, user, true)
	require.NoError(t, err)
	require.NotRegexp(
		t,
		webUICSRFTokenRe,
		page,
		"a user who is not an admin should not reach the console",
	)

	status, _ = panel(user, http.MethodGet, "/nodes", "")
	require.Equal(t, http.StatusUnauthorized, status)
}
