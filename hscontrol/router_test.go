package hscontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5/middleware"
	apiv0 "github.com/juanfont/headscale/hscontrol/api/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecurityHeaders(t *testing.T) {
	handler := securityHeaders(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	)

	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	handler.ServeHTTP(rec, req)

	h := rec.Result().Header
	assert.Equal(t, "DENY", h.Get("X-Frame-Options"))
	assert.Equal(t, "frame-ancestors 'none'", h.Get("Content-Security-Policy"))
	assert.Equal(t, "nosniff", h.Get("X-Content-Type-Options"))
	assert.Equal(t, "no-referrer", h.Get("Referrer-Policy"))
}

// TestRequestID: the server makes the ID; a client cannot set it. Every
// router of the request log uses requestID, never chi's, which takes the
// client's header.
func TestRequestID(t *testing.T) {
	for _, f := range []string{"router.go", "noise.go"} {
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		require.NotContains(t, string(src), "middleware.RequestID)", f)
	}

	seen := map[string]bool{}

	var id string

	h := requestID(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		id = middleware.GetReqID(r.Context())
	}))

	for range 10 {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.Header.Set("X-Request-Id", "mine")
		h.ServeHTTP(httptest.NewRecorder(), req)

		require.Regexp(t, `^[A-Z2-7]{12}$`, id)
		require.False(t, seen[id])
		seen[id] = true
	}
}

// TestAPIv0Paths: /api/headscale/v0 with and without a slash is v0's, on
// the router and on the socket, never the legacy API's; each request has a
// line in the request log under the requestId of its problem.
func TestAPIv0Paths(t *testing.T) {
	var logged bytes.Buffer

	old, oldLevel := log.Logger, zerolog.GlobalLevel()
	log.Logger = zerolog.New(&logged)

	zerolog.SetGlobalLevel(zerolog.InfoLevel)

	t.Cleanup(func() {
		log.Logger = old

		zerolog.SetGlobalLevel(oldLevel)
	})

	// Stands in for the legacy and the Tailscale API.
	teapot := http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) },
	)
	headscaleAPI := apiv0.Handler(apiv0.Backend{})

	app := &Headscale{cfg: &types.Config{}, authProvider: NewAuthProviderWeb("")}

	for name, h := range map[string]http.Handler{
		"router": app.createRouter(teapot, teapot, headscaleAPI),
		"socket": socketHandler(teapot, teapot, headscaleAPI),
	} {
		for _, path := range []string{apiv0.Prefix, apiv0.Prefix + "/"} {
			logged.Reset()

			rec := httptest.NewRecorder()
			h.ServeHTTP(
				rec,
				httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil),
			)

			require.Equal(
				t,
				http.StatusNotFound,
				rec.Code,
				"%s %s",
				name,
				path,
			)
			require.Equal(
				t,
				"application/problem+json",
				rec.Header().Get("Content-Type"),
				"%s %s",
				name,
				path,
			)
			require.NotEmpty(
				t,
				rec.Header().Get("Headscale-Version"),
				"%s %s",
				name,
				path,
			)
			require.Regexp(
				t,
				`"requestId":"[A-Z2-7]{12}"`,
				rec.Body.String(),
				"%s %s",
				name,
				path,
			)

			var p struct{ RequestID string }
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &p))
			require.Contains(
				t,
				logged.String(),
				`"request_id":"`+p.RequestID+`"`,
				"%s %s: no request log line",
				name,
				path,
			)
		}
	}
}

// TestAccessLogHidesSecrets: a secret sent as a path segment, in any case,
// through the real router, reaches the request log as its kind only.
func TestAccessLogHidesSecrets(t *testing.T) {
	var logged bytes.Buffer

	old, oldLevel := log.Logger, zerolog.GlobalLevel()
	log.Logger = zerolog.New(&logged)

	zerolog.SetGlobalLevel(zerolog.InfoLevel)

	t.Cleanup(func() {
		log.Logger = old

		zerolog.SetGlobalLevel(oldLevel)
	})

	// Stands in for the legacy and the Tailscale API.
	teapot := http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) },
	)
	app := &Headscale{cfg: &types.Config{}, authProvider: NewAuthProviderWeb("")}
	router := app.createRouter(teapot, teapot, apiv0.Handler(apiv0.Backend{}))

	const secret = "0123456789ab-SECRETSECRETSECRETSECRETSECRETSECRETSECRET"

	spellings := types.CredentialPrefixes()
	paths := make([]string, 0, 4+2*len(spellings))
	paths = append(
		paths,
		apiv0.Prefix+"/auth-keys/hskey-auth-"+secret,
		"/register/hskey-authreq-"+secret,
		"/api/v1/x/hskey-api-"+secret+"/y",
		apiv0.Prefix+"/auth-keys/HSKey-Auth-"+secret,
	)

	// Every spelling authentication accepts, the Tailscale one of an OAuth
	// client secret too.
	for _, p := range spellings {
		paths = append(
			paths,
			apiv0.Prefix+"/oauth-clients/"+p+secret,
			apiv0.Prefix+"/oauth-clients/"+strings.ToUpper(p)+secret,
		)
	}

	for _, path := range paths {
		logged.Reset()
		router.ServeHTTP(
			httptest.NewRecorder(),
			httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil),
		)

		require.NotContains(t, logged.String(), "SECRET", path)
		require.Contains(t, logged.String(), "http request", path)
	}

	// The socket logs v0 with the router's logger.
	logged.Reset()
	socketHandler(
		teapot,
		teapot,
		apiv0.Handler(apiv0.Backend{}),
	).ServeHTTP(
		httptest.NewRecorder(),
		httptest.NewRequestWithContext(t.Context(), http.MethodGet, apiv0.Prefix+"/auth-keys/hskey-auth-"+secret, nil),
	)
	require.NotContains(t, logged.String(), "SECRET")
	require.Contains(t, logged.String(), "http request")

	require.Equal(
		t,
		"/api/v1/x/hskey-api-***/y",
		types.HideSecrets("/api/v1/x/hskey-api-"+secret+"/y"),
	)
	require.Equal(
		t,
		"/a/b",
		types.HideSecrets("/a/b"),
	)
	require.Equal(
		t,
		"/x/tskey-client-***",
		types.HideSecrets("/x/tskey-client-"+secret),
	)
}

func TestDeviceApprovalRoute(t *testing.T) {
	const page = "/admin/device-approval"

	for _, tt := range []struct {
		name    string
		enabled bool
		admin   int
		page    int
	}{
		{"disabled", false, http.StatusNotFound, http.StatusNotFound},
		{"enabled", true, http.StatusFound, http.StatusOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			app := &Headscale{cfg: &types.Config{}, authProvider: NewAuthProviderWeb("")}
			app.cfg.Node.DeviceApproval = tt.enabled
			router := app.createRouter(nil, nil, nil)

			get := func(path string) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				req := httptest.NewRequestWithContext(
					t.Context(),
					http.MethodGet,
					path,
					nil,
				)
				router.ServeHTTP(rec, req)

				return rec
			}

			admin := get("/admin")
			instructions := get(page)

			assert.Equal(t, tt.admin, admin.Code)
			assert.Equal(t, tt.page, instructions.Code)

			if tt.enabled {
				assert.Equal(t, page, admin.Header().Get("Location"))
				assert.Contains(t, instructions.Body.String(), "headscale nodes approve")
			}
		})
	}
}
