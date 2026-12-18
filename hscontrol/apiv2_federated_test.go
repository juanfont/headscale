package hscontrol

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	apiv2 "github.com/juanfont/headscale/hscontrol/api/v2"
	"github.com/juanfont/headscale/hscontrol/federation"
	"github.com/juanfont/headscale/hscontrol/federation/federationtest"
	"github.com/juanfont/headscale/hscontrol/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newFederatedTestServer is [newOAuthTestServer] whose token exchange
// trusts iss's certificate.
func newFederatedTestServer(
	t *testing.T,
	iss *federationtest.Issuer,
) (*Headscale, string, string) {
	t.Helper()

	app, _, admin := newOAuthTestServer(t)

	mux, _ := apiv2.Handler(apiv2.Backend{
		State:      app.state,
		Change:     app.Change,
		Cfg:        app.cfg,
		Federation: federation.NewVerifierWithClient(iss.Client()),
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return app, srv.URL, admin
}

// createFederated creates a federated identity through the v2 keys API as
// bearer, returning the status and the key.
func createFederated(
	t *testing.T,
	baseURL, bearer string,
	body apiv2.CreateKeyRequest,
) (int, apiv2.Key) {
	t.Helper()

	body.KeyType = "federated"
	status, data := apiPost(t, baseURL+"/api/v2/tailnet/-/keys", bearer, body)

	var key apiv2.Key
	if status == http.StatusOK {
		require.NoError(t, json.Unmarshal(data, &key))
	}

	return status, key
}

// exchange posts a token exchange, returning the status and decoded body.
func exchange(t *testing.T, baseURL, clientID, jwt string) (int, map[string]any) {
	t.Helper()

	form := url.Values{}
	if clientID != "" {
		form.Set("client_id", clientID)
	}

	if jwt != "" {
		form.Set("jwt", jwt)
	}

	req, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		baseURL+"/api/v2/oauth/token-exchange",
		strings.NewReader(form.Encode()),
	)
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	data, _ := io.ReadAll(resp.Body)

	var m map[string]any

	_ = json.Unmarshal(data, &m)

	return resp.StatusCode, m
}

func ciIdentity(iss *federationtest.Issuer) apiv2.CreateKeyRequest {
	return apiv2.CreateKeyRequest{
		Issuer:           iss.URL(),
		Subject:          "repo:org/repo:*",
		CustomClaimRules: map[string]string{"repository_id": "123"},
		Scopes:           []string{"auth_keys"},
		Tags:             []string{"tag:ci"},
		Description:      "ci",
	}
}

func ciClaims(audience string) map[string]any {
	return map[string]any{
		"aud":           audience,
		"sub":           "repo:org/repo:ref:refs/heads/main",
		"repository_id": "123",
	}
}

func TestAPIv2Federated_Exchange(t *testing.T) {
	iss := federationtest.NewIssuer(t)
	app, baseURL, admin := newFederatedTestServer(t, iss)

	status, fi := createFederated(t, baseURL, admin, ciIdentity(iss))
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "federated", fi.KeyType)
	assert.True(t, strings.HasPrefix(fi.ID, "fed-"), fi.ID)
	assert.Empty(t, fi.Key, "a federated identity has no secret")
	assert.Equal(t, iss.URL(), fi.Issuer)
	assert.Equal(t, map[string]string{"repository_id": "123"}, fi.CustomClaimRules)

	// Without an audience, it is the server's host and the client ID.
	serverURL, err := url.Parse(app.cfg.ServerURL)
	require.NoError(t, err)
	assert.Equal(t, serverURL.Host+"/"+fi.ID, fi.Audience)

	idToken := iss.Token(ciClaims(fi.Audience))

	status, m := exchange(t, baseURL, fi.ID, idToken)
	require.Equalf(t, http.StatusOK, status, "%v", m)
	assert.Equal(t, "Bearer", m["token_type"])
	assert.Equal(t, "auth_keys", m["scope"])
	assert.Equal(t, "tag:ci", m["tags"])

	token, _ := m["access_token"].(string)
	require.NotEmpty(t, token)

	// The access token makes the identity's tagged keys, and no others.
	assert.Equal(t, http.StatusOK, createTaggedKey(t, baseURL, token, []string{"tag:ci"}))
	assert.NotEqual(
		t,
		http.StatusOK,
		createTaggedKey(t, baseURL, token, []string{"tag:other"}),
	)

	// The ID token is exchanged once.
	status, m = exchange(t, baseURL, fi.ID, idToken)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", m["error"])

	// So is one without a jti, as Google's and Microsoft's are.
	noJTI := ciClaims(fi.Audience)
	noJTI["jti"] = nil
	idTokenNoJTI := iss.Token(noJTI)

	status, m = exchange(t, baseURL, fi.ID, idTokenNoJTI)
	assert.Equalf(t, http.StatusOK, status, "%v", m)

	status, m = exchange(t, baseURL, fi.ID, idTokenNoJTI)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", m["error"])

	// The Tailscale client's ?attributes on the client ID are ignored.
	status, m = exchange(
		t,
		baseURL,
		fi.ID+"?ephemeral=true&preauthorized=true",
		iss.Token(ciClaims(fi.Audience)),
	)
	assert.Equalf(t, http.StatusOK, status, "%v", m)

	for name, tc := range map[string]struct {
		clientID, jwt string
		status        int
		errCode       string
	}{
		"no client_id": {
			"",
			idToken,
			http.StatusBadRequest,
			"invalid_request",
		},
		"no jwt": {
			fi.ID,
			"",
			http.StatusBadRequest,
			"invalid_request",
		},
		"unknown": {
			"fed-000000000000",
			idToken,
			http.StatusUnauthorized,
			"invalid_client",
		},
		"oauth-like id": {
			"0123456789ab",
			idToken,
			http.StatusUnauthorized,
			"invalid_client",
		},
		"wrong audience": {
			fi.ID,
			iss.Token(ciClaims("other")),
			http.StatusBadRequest,
			"invalid_grant",
		},
		"wrong repository": {
			fi.ID,
			iss.Token(map[string]any{
				"aud": fi.Audience, "sub": "repo:org/repo:x", "repository_id": "999",
			}),
			http.StatusBadRequest,
			"invalid_grant",
		},
		"expired": {
			fi.ID,
			iss.Token(map[string]any{
				"aud": fi.Audience, "sub": "repo:org/repo:x", "repository_id": "123",
				"exp": time.Now().Add(-time.Minute).Unix(),
			}),
			http.StatusBadRequest,
			"invalid_grant",
		},
	} {
		t.Run(name, func(t *testing.T) {
			status, m := exchange(t, baseURL, tc.clientID, tc.jwt)
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.errCode, m["error"])
		})
	}
}

func TestAPIv2Federated_Revoke(t *testing.T) {
	iss := federationtest.NewIssuer(t)
	_, baseURL, admin := newFederatedTestServer(t, iss)

	status, fi := createFederated(t, baseURL, admin, ciIdentity(iss))
	require.Equal(t, http.StatusOK, status)

	status, m := exchange(t, baseURL, fi.ID, iss.Token(ciClaims(fi.Audience)))
	require.Equal(t, http.StatusOK, status)

	token, _ := m["access_token"].(string)

	// Get and list (as Tailscale, an admin key lists it with all=true).
	assert.Equal(
		t,
		http.StatusOK,
		apiGet(t, baseURL+"/api/v2/tailnet/-/keys/"+fi.ID, admin),
	)
	assert.Contains(
		t,
		listKeyIDs(t, baseURL+"/api/v2/tailnet/-/keys?all=true", admin),
		fi.ID,
	)
	assert.NotContains(t, listKeyIDs(t, baseURL+"/api/v2/tailnet/-/keys", admin), fi.ID)

	require.Equal(
		t,
		http.StatusOK,
		apiDelete(t, baseURL+"/api/v2/tailnet/-/keys/"+fi.ID, admin),
	)

	// Its access tokens end with it, it exchanges nothing more, and it is
	// listed no more.
	assert.Equal(
		t,
		http.StatusUnauthorized,
		createTaggedKey(t, baseURL, token, []string{"tag:ci"}),
	)

	status, m = exchange(t, baseURL, fi.ID, iss.Token(ciClaims(fi.Audience)))
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Equal(t, "invalid_client", m["error"])

	assert.NotContains(
		t,
		listKeyIDs(t, baseURL+"/api/v2/tailnet/-/keys?all=true", admin),
		fi.ID,
	)
}

func TestAPIv2Federated_CreateValidation(t *testing.T) {
	iss := federationtest.NewIssuer(t)
	_, baseURL, admin := newFederatedTestServer(t, iss)

	for name, mutate := range map[string]func(*apiv2.CreateKeyRequest){
		"http issuer":       func(r *apiv2.CreateKeyRequest) { r.Issuer = "http://issuer.example.com" },
		"no issuer":         func(r *apiv2.CreateKeyRequest) { r.Issuer = "" },
		"no subject":        func(r *apiv2.CreateKeyRequest) { r.Subject = "" },
		"bad claim name":    func(r *apiv2.CreateKeyRequest) { r.CustomClaimRules = map[string]string{"a..b": "x"} },
		"no scopes":         func(r *apiv2.CreateKeyRequest) { r.Scopes = nil },
		"unknown scope":     func(r *apiv2.CreateKeyRequest) { r.Scopes = []string{"nope"} },
		"auth_keys no tags": func(r *apiv2.CreateKeyRequest) { r.Tags = nil },
		"undefined tag":     func(r *apiv2.CreateKeyRequest) { r.Tags = []string{"tag:undefined"} },
	} {
		t.Run(name, func(t *testing.T) {
			req := ciIdentity(iss)
			mutate(&req)

			status, _ := createFederated(t, baseURL, admin, req)
			assert.Equal(t, http.StatusBadRequest, status)
		})
	}
}

// Managing federated identities takes federated_keys, and a token may not
// make an identity that grants more than it holds.
func TestAPIv2Federated_ManagementScopes(t *testing.T) {
	iss := federationtest.NewIssuer(t)
	_, baseURL, admin := newFederatedTestServer(t, iss)

	_, oauthSecret := createClient(t, baseURL, admin, []string{"oauth_keys"}, nil)
	oauthOnly := tokenFor(t, baseURL, oauthSecret)

	status, _ := createFederated(t, baseURL, oauthOnly, ciIdentity(iss))
	// As Tailscale: a token with neither federated_keys nor its read scope
	// is told not found.
	assert.Equal(
		t,
		http.StatusNotFound,
		status,
		"oauth_keys does not manage federated identities",
	)

	_, managerSecret := createClient(
		t,
		baseURL,
		admin,
		[]string{"federated_keys", "auth_keys"},
		[]string{"tag:ci"},
	)
	manager := tokenFor(t, baseURL, managerSecret)

	status, fi := createFederated(t, baseURL, manager, ciIdentity(iss))
	require.Equal(t, http.StatusOK, status)

	escalate := ciIdentity(iss)
	escalate.Scopes = []string{"all"}
	escalate.Tags = nil
	status, _ = createFederated(t, baseURL, manager, escalate)
	assert.Equal(t, http.StatusForbidden, status, "a token grants no scope it lacks")

	otherTag := ciIdentity(iss)
	otherTag.Tags = []string{"tag:other"}
	status, _ = createFederated(t, baseURL, manager, otherTag)
	assert.Equal(t, http.StatusBadRequest, status, "a token grants no tag it lacks")

	_, readerSecret := createClient(
		t,
		baseURL,
		admin,
		[]string{"federated_keys:read"},
		nil,
	)
	reader := tokenFor(t, baseURL, readerSecret)

	assert.Equal(
		t,
		http.StatusOK,
		apiGet(t, baseURL+"/api/v2/tailnet/-/keys/"+fi.ID, reader),
	)
	assert.Contains(t, listKeyIDs(t, baseURL+"/api/v2/tailnet/-/keys", reader), fi.ID)
	assert.Equal(
		t,
		http.StatusForbidden,
		apiDelete(t, baseURL+"/api/v2/tailnet/-/keys/"+fi.ID, reader),
	)

	// A token that cannot read federated identities cannot tell one from
	// an unknown key.
	assert.Equal(
		t,
		http.StatusNotFound,
		apiGet(t, baseURL+"/api/v2/tailnet/-/keys/"+fi.ID, oauthOnly),
	)
}

// listKeyIDs lists the keys at target as bearer and returns their IDs.
func listKeyIDs(t *testing.T, target, bearer string) []string {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+bearer)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)

	var body struct {
		Keys []apiv2.Key `json:"keys"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))

	ids := make([]string, 0, len(body.Keys))
	for _, k := range body.Keys {
		ids = append(ids, k.ID)
	}

	return ids
}

// apiDelete DELETEs target as bearer and returns the status.
func apiDelete(t *testing.T, target, bearer string) int {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, target, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+bearer)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	_, _ = io.Copy(io.Discard, resp.Body)

	return resp.StatusCode
}

// A token whose client is revoked while its request runs, between the tag
// check and the write, makes no credential: the revoke answered first, and
// what the token made after would outlive it.
func TestAPIv2_CreateKeyMakerRevoked(t *testing.T) {
	iss := federationtest.NewIssuer(t)

	federated := ciIdentity(iss)
	federated.KeyType = "federated"

	for name, body := range map[string]any{
		"auth key": map[string]any{
			"capabilities": map[string]any{"devices": map[string]any{
				"create": map[string]any{
					"reusable":  false,
					"ephemeral": false,
					"tags":      []string{"tag:ci"},
				},
			}},
		},
		"oauth client": map[string]any{
			"keyType": "client",
			"scopes":  []string{"auth_keys"},
			"tags":    []string{"tag:ci"},
		},
		"federated identity": federated,
	} {
		t.Run(name, func(t *testing.T) {
			app, baseURL, admin := newFederatedTestServer(t, iss)
			keysURL := baseURL + "/api/v2/tailnet/-/keys"

			clientID, secret := createClient(
				t,
				baseURL,
				admin,
				[]string{"auth_keys", "oauth_keys", "federated_keys"},
				[]string{"tag:ci"},
			)
			tok := tokenFor(t, baseURL, secret)

			authKeys, err := app.state.ListPreAuthKeys()
			require.NoError(t, err)

			app.state.WrapPolicyManagerForTest(
				func(pm policy.PolicyManager) policy.PolicyManager {
					return &changeOnFirstAsk{
						PolicyManager: pm,
						between: func() {
							status := apiDelete(t, keysURL+"/"+clientID, admin)
							assert.Equal(t, http.StatusOK, status)
						},
					}
				},
			)

			status, data := apiPost(t, keysURL, tok, body)
			assert.Equalf(t, http.StatusUnauthorized, status, "%s", data)

			after, err := app.state.ListPreAuthKeys()
			require.NoError(t, err)
			assert.Len(t, after, len(authKeys), "an auth key was made")

			clients, err := app.state.ListOAuthClients()
			require.NoError(t, err)
			assert.Len(t, clients, 1, "an OAuth client was made")

			identities, err := app.state.ListFederatedIdentities(t.Context())
			require.NoError(t, err)
			assert.Empty(t, identities, "a federated identity was made")
		})
	}
}

// A lookup that fails is not an identity that is gone: GET and DELETE
// answer 500, where 404 would tell a caller that deletes it that its
// access tokens had ended.
func TestAPIv2Federated_LookupFails(t *testing.T) {
	iss := federationtest.NewIssuer(t)
	app, baseURL, admin := newFederatedTestServer(t, iss)

	status, fi := createFederated(t, baseURL, admin, ciIdentity(iss))
	require.Equal(t, http.StatusOK, status)

	keyURL := baseURL + "/api/v2/tailnet/-/keys/" + fi.ID

	assert.Equal(t, http.StatusNotFound, apiGet(t, keyURL+"0", admin), "no such identity")
	assert.Equal(t, http.StatusNotFound, apiDelete(t, keyURL+"0", admin))

	rename := func(from, to string) {
		t.Helper()

		err := app.state.DB().DB.Exec("ALTER TABLE " + from + " RENAME TO " + to).Error
		require.NoError(t, err)
	}

	rename("federated_identities", "federated_identities_away")
	assert.Equal(t, http.StatusInternalServerError, apiGet(t, keyURL, admin))
	assert.Equal(t, http.StatusInternalServerError, apiDelete(t, keyURL, admin))
	rename("federated_identities_away", "federated_identities")

	assert.Equal(t, http.StatusOK, apiGet(t, keyURL, admin), "it is still there")
	assert.Equal(t, http.StatusOK, apiDelete(t, keyURL, admin))
}
