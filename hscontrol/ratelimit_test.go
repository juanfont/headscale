package hscontrol

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/types/key"
)

func TestAPIRateLimit(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// newRouter serves the three APIs behind a proxy at 10.0.0.1, allowing
	// requests per address a minute.
	newRouter := func(t *testing.T, requests int) http.Handler {
		t.Helper()

		realIP, err := trustedProxyRealIP(
			[]netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")},
		)
		require.NoError(t, err)

		noise := key.NewMachine()
		app := &Headscale{
			cfg: &types.Config{API: types.APIConfig{
				CORS: types.CORSConfig{
					AllowedOrigins: []string{"https://admin.example.com"},
				},
				RateLimit: types.APIRateLimit{Requests: requests, Window: time.Minute},
			}},
			authProvider:     NewAuthProviderWeb(""),
			noisePrivateKey:  &noise,
			realIPMiddleware: realIP,
		}

		return app.createRouter(ok, ok, ok)
	}

	get := func(t *testing.T, h http.Handler, path, remote, xff string) *httptest.ResponseRecorder {
		t.Helper()

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.RemoteAddr = remote

		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		return rec
	}

	const v0, v1, v2 = "/api/headscale/v0/user", "/api/v1/user", "/api/v2/tailnet/-/devices"

	t.Run("one limit across the APIs", func(t *testing.T) {
		h := newRouter(t, 2)

		assert.Equal(t, http.StatusOK, get(t, h, v0, "203.0.113.1:1", "").Code)
		assert.Equal(t, http.StatusOK, get(t, h, v2, "203.0.113.1:2", "").Code)

		rec := get(t, h, v1, "203.0.113.1:3", "")
		assert.Equal(t, http.StatusTooManyRequests, rec.Code)
		assert.Equal(t, "60", rec.Header().Get("Retry-After"))

		assert.Equal(
			t,
			http.StatusOK,
			get(t, h, v0, "203.0.113.2:1", "").Code,
			"another address",
		)
	})

	t.Run("each API answers in its own shape", func(t *testing.T) {
		h := newRouter(t, 1)
		get(t, h, v0, "203.0.113.1:1", "")

		var problem struct{ Code string }

		rec := get(t, h, v0, "203.0.113.1:1", "")
		require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &problem))
		assert.Equal(t, "rate_limited", problem.Code)

		var v2Err struct{ Status int }

		require.NoError(
			t,
			json.Unmarshal(get(t, h, v2, "203.0.113.1:1", "").Body.Bytes(), &v2Err),
		)
		assert.Equal(t, http.StatusTooManyRequests, v2Err.Status)

		var status struct{ Code int }

		require.NoError(
			t,
			json.Unmarshal(get(t, h, v1, "203.0.113.1:1", "").Body.Bytes(), &status),
		)
		assert.Equal(t, 8, status.Code, "ResourceExhausted")
	})

	t.Run("browser and OAuth retries", func(t *testing.T) {
		h := newRouter(t, 1)
		get(t, h, v0, "203.0.113.1:1", "")

		for _, path := range []string{v0, v2, "/api/v2/oauth/token"} {
			req := httptest.NewRequestWithContext(
				t.Context(),
				http.MethodPost,
				path,
				nil,
			)
			req.RemoteAddr = "203.0.113.1:1"
			req.Header.Set("Origin", "https://admin.example.com")

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			require.Equal(t, http.StatusTooManyRequests, rec.Code)
			assert.Contains(
				t,
				rec.Header().Get("Access-Control-Expose-Headers"),
				"Retry-After",
			)
			assert.Equal(t, "60", rec.Header().Get("Retry-After"))

			if path == "/api/v2/oauth/token" {
				assert.JSONEq(
					t,
					`{"error":"temporarily_unavailable","error_description":"too many requests; wait and try again"}`,
					rec.Body.String(),
				)
			}
		}
	})

	t.Run("clients behind the trusted proxy count apart", func(t *testing.T) {
		h := newRouter(t, 1)

		assert.Equal(
			t,
			http.StatusOK,
			get(t, h, v0, "10.0.0.1:1", "198.51.100.1").Code,
		)
		assert.Equal(
			t,
			http.StatusOK,
			get(t, h, v0, "10.0.0.1:1", "198.51.100.2").Code,
		)
		assert.Equal(
			t,
			http.StatusTooManyRequests,
			get(t, h, v0, "10.0.0.1:1", "198.51.100.1").Code,
		)
		// What a client prepends does not move it to another count.
		assert.Equal(
			t,
			http.StatusTooManyRequests,
			get(t, h, v0, "10.0.0.1:1", "192.0.2.9, 198.51.100.1").Code,
		)
	})

	t.Run("an untrusted peer cannot pick its address", func(t *testing.T) {
		h := newRouter(t, 1)

		assert.Equal(
			t,
			http.StatusOK,
			get(t, h, v0, "203.0.113.1:1", "198.51.100.1").Code,
		)
		assert.Equal(
			t,
			http.StatusTooManyRequests,
			get(t, h, v0, "203.0.113.1:1", "198.51.100.2").Code,
		)
	})

	t.Run("an IPv6 /64 counts once", func(t *testing.T) {
		h := newRouter(t, 1)

		assert.Equal(
			t,
			http.StatusOK,
			get(t, h, v0, "[2001:db8::1]:1", "").Code,
		)
		assert.Equal(
			t,
			http.StatusTooManyRequests,
			get(t, h, v0, "[2001:db8::2]:1", "").Code,
		)
		assert.Equal(
			t,
			http.StatusOK,
			get(t, h, v0, "[2001:db8:0:1::1]:1", "").Code,
		)
	})

	t.Run("0 turns it off", func(t *testing.T) {
		h := newRouter(t, 0)

		for range 5 {
			assert.Equal(t, http.StatusOK, get(t, h, v0, "203.0.113.1:1", "").Code)
		}
	})
}
