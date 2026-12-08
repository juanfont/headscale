package servertest_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
)

// TestAPIv2ACLPrecondition replays testdata/saas-acl-preconditions.json.
// The SaaS setter returns the stale ETag error even for a rejected document.
// The validation endpoint reports the document error under either ETag.
//
//nolint:tparallel // Check all requests against one server before rereading its policy.
func TestAPIv2ACLPrecondition(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("testdata/saas-acl-preconditions.json")
	require.NoError(t, err)

	var capture struct {
		Policies  map[string]string
		Exchanges []struct {
			Document, Precondition, Path string
			Status                       int
			Response                     struct{ Message string }
		}
	}
	require.NoError(t, json.Unmarshal(data, &capture))
	require.Len(t, capture.Exchanges, 8)

	srv := servertest.NewServer(t)
	owner, _, err := srv.State().
		CreateUser(types.User{Name: "owner", Email: "owner@example.com"})
	require.NoError(t, err)
	srv.CreateRegisteredNode(t, owner)
	key := srv.CreateAPIKey(t, owner)
	handler := srv.App.HTTPHandler()
	stale := livePolicy(t, srv, handler, key).ETag
	setBaselinePolicy(t, srv)
	before := livePolicy(t, srv, handler, key)
	require.NotEqual(t, stale, before.ETag)

	etags := map[string]string{"current": before.ETag, "stale": stale}

	for _, tc := range capture.Exchanges {
		t.Run(tc.Document+"/"+tc.Precondition+tc.Path, func(t *testing.T) {
			policy, ok := capture.Policies[tc.Document]
			require.True(t, ok)
			etag, ok := etags[tc.Precondition]
			require.True(t, ok)

			req := httptest.NewRequestWithContext(
				t.Context(),
				http.MethodPost,
				"/api/v2/tailnet/-"+tc.Path,
				strings.NewReader(policy),
			)
			req.Header.Set("Authorization", "Bearer "+key)
			req.Header.Set("Content-Type", "application/hujson")
			req.Header.Set("If-Match", etag)

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			require.Equal(t, tc.Status, rec.Code, rec.Body.String())
			want := tc.Response.Message
			require.NotEmpty(t, want)

			if tc.Status == http.StatusPreconditionFailed {
				require.Contains(t, rec.Body.String(), want)

				return
			}

			var diagnostics struct{ Message string }
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &diagnostics))

			// The parser may wrap the diagnostic and report its own location.
			if strings.HasPrefix(want, "line ") {
				_, want, _ = strings.Cut(want, ": ")
			}

			require.Contains(t, diagnostics.Message, want)
		})
	}

	require.Equal(t, before, livePolicy(t, srv, handler, key))
}
