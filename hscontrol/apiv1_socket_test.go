// TODO(0.33): remove with /api/v1.

package hscontrol

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	apiv1 "github.com/juanfont/headscale/hscontrol/api/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAPIV1SocketClient proves the CLI's local transport: the Huma handler over
// a unix socket reached by an http.Client that dials it, the same wiring as the
// server's socket listener and the CLI's newSocketClient, on local trust.
func TestAPIV1SocketClient(t *testing.T) {
	app := createTestApp(t)

	socketPath := filepath.Join(t.TempDir(), "headscale.sock")

	lis, err := new(net.ListenConfig).Listen(context.Background(), "unix", socketPath)
	require.NoError(t, err)

	srv := &http.Server{Handler: newHumaTestHandler(app)} //nolint:gosec
	go func() { _ = srv.Serve(lis) }()

	t.Cleanup(func() { _ = srv.Close() })

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer

				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}

	call := func(method, path, body string, out any) {
		t.Helper()

		req, err := http.NewRequestWithContext(
			t.Context(),
			method,
			"http://local"+path,
			strings.NewReader(body),
		)
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")

		resp, err := httpClient.Do(req)
		require.NoError(t, err)

		defer resp.Body.Close()

		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.NoError(t, json.NewDecoder(resp.Body).Decode(out))
	}

	var health apiv1.HealthResponseBody

	call(http.MethodGet, "/api/v1/health", "", &health)
	assert.True(t, health.DatabaseConnectivity)

	var created struct {
		User apiv1.User `json:"user"`
	}

	call(http.MethodPost, "/api/v1/user", `{"name": "socket-user"}`, &created)
	assert.Equal(t, "socket-user", created.User.Name)
}
