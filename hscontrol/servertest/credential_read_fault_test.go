package servertest_test

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

var errNoAnswer = errors.New("no answer")

// TestCredentialReadFault: while the database cannot read credentials, every API
// answers its server fault, not 401, so a client does not take an outage for a bad
// key; nobody gets in, and a malformed key is still 401.
func TestCredentialReadFault(t *testing.T) {
	t.Parallel()

	srv := servertest.NewServer(t)
	key := srv.CreateAPIKey(t, nil)

	secret, client, err := srv.State().CreateOAuthClient([]string{"all"}, nil, "", nil)
	require.NoError(t, err)

	token, _, err := srv.State().
		MintAccessToken(client.ClientID, []string{"all"}, nil, nil)
	require.NoError(t, err)

	var fails atomic.Bool

	require.NoError(t, srv.State().DB().DB.Callback().Query().Before("gorm:query").
		Register("credential-read-fault", func(tx *gorm.DB) {
			if fails.Load() && tx.Statement.Table == "credentials" {
				_ = tx.AddError(errNoAnswer)
			}
		}))

	hc := &http.Client{Transport: &http.Transport{DialContext: srv.MemNet().Dial}}
	do := func(req *http.Request) (int, string) {
		t.Helper()

		res, err := hc.Do(req)
		require.NoError(t, err)

		defer res.Body.Close()

		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)

		return res.StatusCode, string(body)
	}
	get := func(path, bearer string) (int, string) {
		t.Helper()

		req, err := http.NewRequestWithContext(
			t.Context(),
			http.MethodGet,
			srv.URL+path,
			nil,
		)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+bearer)

		return do(req)
	}
	mint := func() (int, string) {
		t.Helper()

		req, err := http.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			srv.URL+"/api/v2/oauth/token",
			strings.NewReader(url.Values{"client_secret": {secret}}.Encode()),
		)
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		return do(req)
	}

	paths := map[string]int{
		"/api/v1/node":              http.StatusInternalServerError,
		"/api/v1/no-such-route":     http.StatusInternalServerError,
		"/api/v2/tailnet/-/devices": http.StatusInternalServerError,
		"/api/headscale/v0/nodes":   http.StatusServiceUnavailable,
	}

	for path := range paths {
		status, body := get(path, key)
		require.NotEqual(t, http.StatusInternalServerError, status, "%s: %s", path, body)
	}

	fails.Store(true)

	for path, want := range paths {
		status, body := get(path, key)
		assert.Equal(t, want, status, "%s: %s", path, body)
		assert.NotContains(t, body, "no answer", path)

		status, body = get(path, "not-a-key")
		assert.Equal(t, http.StatusUnauthorized, status, "%s malformed: %s", path, body)
	}

	status, body := get("/api/v2/tailnet/-/devices", token)
	assert.Equal(t, http.StatusInternalServerError, status, "token: %s", body)
	assert.NotContains(t, body, "no answer")

	status, body = mint()
	assert.Equal(t, http.StatusInternalServerError, status, "mint: %s", body)
	assert.Contains(t, body, "server_error")
	assert.NotContains(t, body, "no answer")

	fails.Store(false)

	status, body = mint()
	assert.Equal(t, http.StatusOK, status, "mint: %s", body)
}
