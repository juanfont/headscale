package mockoidc

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/federation"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/envknob"
)

// A workload token from the mock verifies as the ID token of a federated
// identity for its issuer, as the integration tests use it.
func TestWorkloadToken(t *testing.T) {
	envknob.SetenvForTest(t, "HEADSCALE_DEBUG_FEDERATION_INSECURE_ISSUERS", "true")

	mock, err := getMockOIDC("client", "secret", time.Minute, nil)
	require.NoError(t, err)

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	serve(mock, listener)
	t.Cleanup(func() { _ = mock.Shutdown() })

	claims, err := json.Marshal(map[string]any{
		"aud":           "headscale/fed-x",
		"sub":           "repo:org/repo:ref:refs/heads/main",
		"repository_id": "123",
	})
	require.NoError(t, err)

	req, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		"http://"+listener.Addr().String()+workloadTokenPath,
		bytes.NewReader(claims),
	)
	require.NoError(t, err)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	token, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(token))

	verified, err := federation.NewVerifierWithClient(http.DefaultClient).Verify(
		t.Context(),
		&types.FederatedIdentity{
			Issuer:           mock.Issuer(),
			Audience:         "headscale/fed-x",
			Subject:          "repo:org/repo:*",
			CustomClaimRules: map[string]string{"repository_id": "123"},
		},
		string(token),
	)
	require.NoError(t, err)
	require.NotEmpty(t, verified.JTI)
}
