package hscontrol

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// webUIBrowser is a cookie-keeping client against a server with the admin
// panel on, signing in through a mock OIDC provider whose default user is
// jane.doe@example.com in the groups engineering and design.
type webUIBrowser struct {
	app    *Headscale
	idp    *mockoidc.MockOIDC
	url    string
	client *http.Client
	csrf   string
}

func newWebUIBrowser(t *testing.T, webCfg types.WebUIConfig) *webUIBrowser {
	t.Helper()

	idp, err := mockoidc.Run()
	require.NoError(t, err)
	t.Cleanup(func() { _ = idp.Shutdown() })

	app := createTestApp(t)

	var router http.Handler

	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			router.ServeHTTP(w, r)
		}),
	)
	t.Cleanup(srv.Close)

	app.cfg.ServerURL = srv.URL
	app.cfg.WebUI = webCfg
	app.cfg.WebUI.Enabled = true

	provider, err := NewAuthProviderOIDC(
		context.Background(),
		app,
		srv.URL,
		&types.OIDCConfig{
			Issuer:   types.HTTPURL(idp.Issuer()),
			ClientID: idp.ClientID,
			Scope:    []string{"openid", "profile", "email", "groups"},
		},
		idp.ClientSecret,
	)
	require.NoError(t, err)
	t.Cleanup(provider.authCache.Close)

	app.authProvider = provider
	router = app.createRouter(app.apiHandlers())

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)

	return &webUIBrowser{app: app, idp: idp, url: srv.URL, client: &http.Client{Jar: jar}}
}

var csrfMetaRe = regexp.MustCompile(`name="csrf-token" content="([0-9a-f]+)"`)

// login runs the whole sign-in and returns the status and body of the page
// it ends on.
func (b *webUIBrowser) login(t *testing.T) (int, string) {
	t.Helper()

	resp, err := b.client.Get(b.url + "/admin/login") //nolint:noctx
	require.NoError(t, err)

	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if m := csrfMetaRe.FindSubmatch(body); m != nil {
		b.csrf = string(m[1])
	}

	return resp.StatusCode, string(body)
}

func (b *webUIBrowser) do(
	t *testing.T,
	method, path, body string,
	hdr map[string]string,
) (int, string) {
	t.Helper()

	req, err := http.NewRequestWithContext(
		t.Context(),
		method,
		b.url+path,
		strings.NewReader(body),
	)
	require.NoError(t, err)

	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}

	for k, v := range hdr {
		req.Header.Set(k, v)
	}

	resp, err := b.client.Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	out, _ := io.ReadAll(resp.Body)

	return resp.StatusCode, string(out)
}

func (b *webUIBrowser) panel(t *testing.T, method, path, body string) (int, string) {
	t.Helper()

	return b.do(
		t,
		method,
		path,
		body,
		map[string]string{webCSRFHeader: b.csrf, "Origin": b.url},
	)
}

func TestWebUILoginAndAPI(t *testing.T) {
	b := newWebUIBrowser(
		t,
		types.WebUIConfig{AdminEmails: []string{"Jane.Doe@example.com"}},
	)

	status, body := b.do(t, http.MethodGet, "/admin", "", nil)
	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, body, "Log in with SSO", "no session shows the login page")

	status, _ = b.do(t, http.MethodGet, "/admin/api/nodes", "", nil)
	assert.Equal(t, http.StatusUnauthorized, status, "the API needs a session")

	status, body = b.login(t)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, body, `id="main"`, "the flow ends on the console")
	require.NotEmpty(t, b.csrf)

	status, body = b.panel(t, http.MethodGet, "/admin/api/nodes", "")
	require.Equal(t, http.StatusOK, status, body)
	assert.Contains(t, body, `"nodes"`)

	t.Run("csrf token required", func(t *testing.T) {
		status, _ := b.do(t, http.MethodGet, "/admin/api/nodes", "", nil)
		assert.Equal(t, http.StatusForbidden, status)

		status, _ = b.do(
			t,
			http.MethodGet,
			"/admin/api/nodes",
			"",
			map[string]string{webCSRFHeader: "00" + b.csrf[2:]},
		)
		assert.Equal(t, http.StatusForbidden, status)
	})

	t.Run("writes need same origin", func(t *testing.T) {
		status, _ := b.do(
			t,
			http.MethodPost,
			"/admin/api/users",
			`{"name":"x"}`,
			map[string]string{webCSRFHeader: b.csrf},
		)
		assert.Equal(t, http.StatusForbidden, status, "no Origin")

		status, _ = b.do(
			t,
			http.MethodPost,
			"/admin/api/users",
			`{"name":"x"}`,
			map[string]string{webCSRFHeader: b.csrf, "Origin": "https://evil.example"},
		)
		assert.Equal(t, http.StatusForbidden, status, "foreign Origin")

		status, _ = b.do(
			t,
			http.MethodGet,
			"/admin/api/nodes",
			"",
			map[string]string{webCSRFHeader: b.csrf, "Sec-Fetch-Site": "cross-site"},
		)
		assert.Equal(t, http.StatusForbidden, status, "cross-site fetch")
	})

	t.Run("write goes through", func(t *testing.T) {
		status, body := b.panel(t, http.MethodPost, "/admin/api/users", `{"name":"bob"}`)
		require.Equal(t, http.StatusCreated, status, body)
		assert.Contains(t, body, `"bob"`)
	})

	t.Run("only listed API paths", func(t *testing.T) {
		for _, p := range []string{"/admin/api/debug/nodes", "/admin/api/oauth-clients", "/admin/api/nodes/../debug/nodes", "/admin/api/nodes/..%2Fdebug%2Fnodes", "/admin/api"} {
			status, _ := b.panel(t, http.MethodPost, p, `{}`)
			assert.Contains(
				t,
				[]int{http.StatusNotFound, http.StatusMethodNotAllowed},
				status,
				p,
			)
		}
	})

	t.Run("logout ends the session", func(t *testing.T) {
		status, _ := b.panel(t, http.MethodPost, "/admin/logout", "")
		require.Equal(t, http.StatusNoContent, status)

		status, _ = b.panel(t, http.MethodGet, "/admin/api/nodes", "")
		assert.Equal(t, http.StatusUnauthorized, status)
	})
}

func TestWebUIRefusesNonAdmin(t *testing.T) {
	b := newWebUIBrowser(
		t,
		types.WebUIConfig{
			AdminEmails: []string{"someone@example.com"},
			AdminGroups: []string{"admins"},
		},
	)

	status, body := b.login(t)
	assert.Equal(t, http.StatusOK, status)
	assert.Contains(t, body, "not allowed")
	assert.Empty(t, b.csrf)

	status, _ = b.do(t, http.MethodGet, "/admin/api/nodes", "", nil)
	assert.Equal(t, http.StatusUnauthorized, status)
}

func TestWebUIAdminGroup(t *testing.T) {
	b := newWebUIBrowser(t, types.WebUIConfig{AdminGroups: []string{"engineering"}})

	status, _ := b.login(t)
	require.Equal(t, http.StatusOK, status)

	status, _ = b.panel(t, http.MethodGet, "/admin/api/users", "")
	assert.Equal(t, http.StatusOK, status)
}

func TestWebUICallbackNeedsBrowserState(t *testing.T) {
	b := newWebUIBrowser(
		t,
		types.WebUIConfig{AdminEmails: []string{"jane.doe@example.com"}},
	)

	status, body := b.do(
		t,
		http.MethodGet,
		"/admin/oidc/callback?state=abcdef&code=x",
		"",
		nil,
	)
	assert.Equal(t, http.StatusOK, status)
	assert.Contains(t, body, "did not start in this browser")

	_, body = b.do(t, http.MethodGet, "/admin?e=<script>", "", nil)
	assert.NotContains(t, body, "<script>", "only known codes show a message")
}

func TestWebUISessionExpiry(t *testing.T) {
	b := newWebUIBrowser(
		t,
		types.WebUIConfig{AdminEmails: []string{"jane.doe@example.com"}},
	)

	status, _ := b.login(t)
	require.Equal(t, http.StatusOK, status)

	ui := b.app.webUI

	ui.mu.Lock()
	for _, s := range ui.sessions {
		s.seen = time.Now().Add(-webSessionIdle - time.Minute)
	}
	ui.mu.Unlock()

	status, _ = b.panel(t, http.MethodGet, "/admin/api/nodes", "")
	assert.Equal(t, http.StatusUnauthorized, status, "an idle session expires")
}

func TestWebAPIAllowed(t *testing.T) {
	for p, want := range map[string]bool{
		"/nodes":            true,
		"/nodes/1/routes":   true,
		"/policy":           true,
		"/api-keys/3":       true,
		"":                  false,
		"/":                 false,
		"/debug/nodes":      false,
		"/oauth-clients":    false,
		"/auth-requests/x":  false,
		"/nodes/../debug":   false,
		"/nodes//1":         false,
		"/nodesx":           false,
		"/nodes/1/":         false,
		"/users/../../etc/": false,
	} {
		assert.Equal(t, want, webAPIAllowed(p), p)
	}
}

func TestWebUIIsAdmin(t *testing.T) {
	ui := &webUI{
		oidc: &AuthProviderOIDC{cfg: &types.OIDCConfig{RequireVerifiedEmail: true}},
		cfg: &types.WebUIConfig{
			AdminEmails: []string{"Alice@Example.com"},
			AdminGroups: []string{"ops"},
		},
	}

	assert.True(
		t,
		ui.isAdmin(&types.OIDCClaims{Email: "alice@example.com", EmailVerified: true}),
	)
	assert.False(
		t,
		ui.isAdmin(&types.OIDCClaims{Email: "alice@example.com"}),
		"unverified email",
	)
	assert.True(t, ui.isAdmin(&types.OIDCClaims{Groups: []string{"dev", "ops"}}))
	assert.False(
		t,
		ui.isAdmin(
			&types.OIDCClaims{
				Email:         "bob@example.com",
				EmailVerified: true,
				Groups:        []string{"dev"},
			},
		),
	)
	assert.False(
		t,
		ui.isAdmin(&types.OIDCClaims{}),
	)
}

// TestWebUILoginApprovalHelp holds the login page to what it owes a person
// whose device waits: the Tailscale client sends them to /admin.
func TestWebUILoginApprovalHelp(t *testing.T) {
	b := newWebUIBrowser(
		t,
		types.WebUIConfig{AdminEmails: []string{"jane.doe@example.com"}},
	)

	_, body := b.do(t, http.MethodGet, "/admin", "", nil)
	assert.NotContains(t, body, "Waiting for your device")

	b.app.webUI.approvalHelp = true
	_, body = b.do(t, http.MethodGet, "/admin", "", nil)
	assert.Contains(t, body, "Waiting for your device")
}
