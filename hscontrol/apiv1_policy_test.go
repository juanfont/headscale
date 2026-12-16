// TODO(0.33): remove with /api/v1.

package hscontrol

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// validPolicy is a minimal policy that passes validation without nodes or users.
const validPolicy = `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`

// invalidPolicy is not valid HuJSON, so policy manager construction fails.
const invalidPolicy = `{"acls": [`

// seedPolicy stores a policy in the database so reads return it.
func seedPolicy(policy string) func(t *testing.T, app *Headscale) {
	return func(t *testing.T, app *Headscale) {
		t.Helper()

		_, err := app.state.SetPolicyInDB(policy)
		require.NoError(t, err)
	}
}

func TestAPIV1PolicyGet(t *testing.T) {
	t.Run("empty parity", func(t *testing.T) {
		// With no policy stored, the DB load fails; this is treated as a server
		// fault (500), matching the legacy contract.
		h := newAPIV1Harness(t)
		res := h.assertParity(t, http.MethodGet, "/api/v1/policy", nil)
		assertStatus(t, res, http.StatusInternalServerError)
	})

	t.Run("set parity", func(t *testing.T) {
		h := newAPIV1Harness(t)
		seedPolicy(validPolicy)(t, h.app)
		h.assertParity(t, http.MethodGet, "/api/v1/policy", nil)
	})

	t.Run("huma response shape", func(t *testing.T) {
		h := newAPIV1Harness(t)
		seedPolicy(validPolicy)(t, h.app)

		res := h.callHuma(http.MethodGet, "/api/v1/policy", nil)
		require.Equal(t, http.StatusOK, res.status)

		var got struct {
			Policy    string `json:"policy"`
			UpdatedAt string `json:"updatedAt"`
		}
		require.NoError(t, json.Unmarshal(res.body, &got))

		assert.JSONEq(t, validPolicy, got.Policy)
		// updatedAt is emitted even though no omitempty is set.
		assert.NotEmpty(t, got.UpdatedAt)
	})

	// 0.29 answered file mode with GetPolicyResponse{Policy} (grpcv1.go at
	// v0.29.7); the gateway's protojson has EmitUnpopulated, which writes an
	// unset message field as null. Headplane reads null as "not editable".
	t.Run("file mode updatedAt is null", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "policy.hujson")
		require.NoError(t, os.WriteFile(path, []byte(validPolicy), 0o600))

		app := createFilePolicyApp(t)
		app.cfg.Policy.Path = path

		res := callHandler(newHumaTestHandler(app), http.MethodGet, "/api/v1/policy", nil)
		require.Equal(t, http.StatusOK, res.status, "body: %s", res.body)
		assert.JSONEq(
			t,
			`{"policy":`+strconv.Quote(validPolicy)+`,"updatedAt":null}`,
			string(res.body),
		)
	})
}

func TestAPIV1PolicySet(t *testing.T) {
	t.Run("valid parity", func(t *testing.T) {
		body, err := json.Marshal(map[string]string{"policy": validPolicy})
		require.NoError(t, err)

		assertParityIsolated(t, nil, http.MethodPut, "/api/v1/policy", body)
	})

	t.Run("invalid parity", func(t *testing.T) {
		body, err := json.Marshal(map[string]string{"policy": invalidPolicy})
		require.NoError(t, err)

		res := assertParityIsolated(t, nil, http.MethodPut, "/api/v1/policy", body)
		assertStatus(t, res, http.StatusBadRequest)
	})

	t.Run("huma response shape", func(t *testing.T) {
		h := newAPIV1Harness(t)

		body, err := json.Marshal(map[string]string{"policy": validPolicy})
		require.NoError(t, err)

		res := h.callHuma(http.MethodPut, "/api/v1/policy", body)
		require.Equal(t, http.StatusOK, res.status)

		var got struct {
			Policy    string `json:"policy"`
			UpdatedAt string `json:"updatedAt"`
		}
		require.NoError(t, json.Unmarshal(res.body, &got))

		assert.JSONEq(t, validPolicy, got.Policy)
		assert.NotEmpty(t, got.UpdatedAt)
	})

	t.Run("persist failure keeps live policy", func(t *testing.T) {
		h := newAPIV1Harness(t)

		body, err := json.Marshal(map[string]string{"policy": `{"acls":[]}`})
		require.NoError(t, err)
		require.Equal(
			t,
			http.StatusOK,
			h.callHuma(http.MethodPut, "/api/v1/policy", body).status,
		)

		before, _ := h.app.state.Filter()

		require.NoError(t, h.app.state.DB().DB.
			Exec("ALTER TABLE policies RENAME TO policies_away").Error)

		body, err = json.Marshal(map[string]string{"policy": validPolicy})
		require.NoError(t, err)

		res := h.callHuma(http.MethodPut, "/api/v1/policy", body)
		assertStatus(t, res, http.StatusInternalServerError)

		after, _ := h.app.state.Filter()
		assert.Equal(t, before, after, "an unstored policy must not be enforced")
	})

	t.Run("empty rejected", func(t *testing.T) {
		h := newAPIV1Harness(t)

		body, err := json.Marshal(map[string]string{"policy": validPolicy})
		require.NoError(t, err)
		require.Equal(
			t,
			http.StatusOK,
			h.callHuma(http.MethodPut, "/api/v1/policy", body).status,
		)

		for _, body := range []string{`{"policy":""}`, `{}`} {
			res := h.callHuma(http.MethodPut, "/api/v1/policy", []byte(body))
			assertStatus(t, res, http.StatusBadRequest)
		}

		stored, err := h.app.state.GetPolicy()
		require.NoError(t, err)
		assert.JSONEq(t, validPolicy, stored.Data)
	})

	t.Run("not-db mode rejected", func(t *testing.T) {
		// Policy updates are only valid in DB mode; file mode rejects with 400.
		// createTestApp is DB mode, so build a file-mode app here.
		humaApp := createFilePolicyApp(t)

		body, err := json.Marshal(map[string]string{"policy": validPolicy})
		require.NoError(t, err)

		hum := callHandler(
			newHumaTestHandler(humaApp),
			http.MethodPut,
			"/api/v1/policy",
			body,
		)

		assert.Equal(t, http.StatusBadRequest, hum.status, "huma body: %s", hum.body)
	})
}

func TestAPIV1PolicyCheck(t *testing.T) {
	t.Run("valid parity", func(t *testing.T) {
		h := newAPIV1Harness(t)

		body, err := json.Marshal(map[string]string{"policy": validPolicy})
		require.NoError(t, err)

		h.assertParity(t, http.MethodPost, "/api/v1/policy/check", body)
	})

	t.Run("invalid parity", func(t *testing.T) {
		h := newAPIV1Harness(t)

		body, err := json.Marshal(map[string]string{"policy": invalidPolicy})
		require.NoError(t, err)

		res := h.assertParity(t, http.MethodPost, "/api/v1/policy/check", body)
		assertStatus(t, res, http.StatusBadRequest)
	})

	// 0.29 answered an empty check with 200 {} (CheckPolicy in grpcv1.go at
	// v0.29.7); a write of one stays refused (TestAPIV1PolicySet/empty_rejected).
	t.Run("empty passes", func(t *testing.T) {
		h := newAPIV1Harness(t)

		// "" is a request with no body at all.
		for _, body := range []string{`{"policy":""}`, `{}`, `{"policy":null}`, ""} {
			res := h.callHuma(http.MethodPost, "/api/v1/policy/check", []byte(body))
			assertStatus(t, res, http.StatusOK)
			assert.JSONEq(t, `{}`, string(res.body))

			res = h.callHuma(http.MethodPut, "/api/v1/policy", []byte(body))
			assertStatus(t, res, http.StatusBadRequest)
		}
	})

	t.Run("valid returns empty object", func(t *testing.T) {
		h := newAPIV1Harness(t)

		body, err := json.Marshal(map[string]string{"policy": validPolicy})
		require.NoError(t, err)

		res := h.callHuma(http.MethodPost, "/api/v1/policy/check", body)
		require.Equal(t, http.StatusOK, res.status)
		assert.JSONEq(t, `{}`, string(res.body))
	})
}

// createFilePolicyApp mirrors createTestApp but with file-based policy mode so
// the policy-update-disabled path can be exercised.
func createFilePolicyApp(t *testing.T) *Headscale {
	t.Helper()

	return createTestApp(
		t,
		func(cfg *types.Config) { cfg.Policy.Mode = types.PolicyModeFile },
	)
}

// TestAPIV1PolicySetNull: /api/v1 keeps taking the text null, which installs
// no policy, as the legacy API did; API v0 refuses it.
// TestAPIV1PolicySetNUL pins what /api/v1 answers for a text with a NUL
// byte: on SQLite it stores it, as always. PostgreSQL cannot store it, so
// there the write fails and the policy before stays (state's
// TestPolicyNULByte).
func TestAPIV1PolicySetNUL(t *testing.T) {
	text := "{}\n// \x00\n"

	body, err := json.Marshal(map[string]string{"policy": text})
	require.NoError(t, err)

	h := newAPIV1Harness(t)

	res := h.callHuma(http.MethodPut, "/api/v1/policy", body)
	require.Equal(t, http.StatusOK, res.status, string(res.body))

	var got struct {
		Policy string `json:"policy"`
	}
	require.NoError(t, json.Unmarshal(res.body, &got))
	assert.Equal(t, text, got.Policy)
}

func TestAPIV1PolicySetNull(t *testing.T) {
	body, err := json.Marshal(map[string]string{"policy": "null"})
	require.NoError(t, err)

	h := newAPIV1Harness(t)

	res := h.callHuma(http.MethodPut, "/api/v1/policy", body)
	require.Equal(t, http.StatusOK, res.status, string(res.body))

	var got struct {
		Policy string `json:"policy"`
	}
	require.NoError(t, json.Unmarshal(res.body, &got))
	assert.Equal(t, "null", got.Policy)
}
