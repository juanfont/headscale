package hscontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2/humatest"
	clientv2 "github.com/juanfont/headscale/gen/client/v2"
	apiv2 "github.com/juanfont/headscale/hscontrol/api/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const allowAllPolicy = `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`

// storedPolicy returns the HuJSON actually persisted in the DB (server-side
// ground truth), or "" when none is set.
func storedPolicy(t *testing.T, app *Headscale) string {
	t.Helper()

	p, err := app.state.GetPolicy()
	if errors.Is(err, types.ErrPolicyNotFound) {
		return ""
	}

	require.NoError(t, err)

	return p.Data
}

// policyETagOf recomputes the expected ETag independently of the handler, so a
// handler that hashed the wrong buffer is caught.
func policyETagOf(data string) string {
	sum := sha256.Sum256([]byte(data))

	return `"` + hex.EncodeToString(sum[:]) + `"`
}

// setACL POSTs a raw policy body with the given content type and optional
// headers (e.g. "If-Match: ...").
func setACL(
	t *testing.T,
	api humatest.TestAPI,
	body, contentType string,
	headers ...string,
) *httptest.ResponseRecorder {
	t.Helper()

	args := make([]any, 0, 2+len(headers))
	args = append(args, bytes.NewReader([]byte(body)), "Content-Type: "+contentType)

	for _, h := range headers {
		args = append(args, h)
	}

	return api.Post("/api/v2/tailnet/-/acl", args...)
}

func TestAPIv2ACLDefaultWhenUnset(t *testing.T) {
	app := createTestApp(t)
	api := registerAPIV2(t, app)

	resp := api.Get("/api/v2/tailnet/-/acl")
	require.Equalf(t, http.StatusOK, resp.Code, "body: %s", resp.Body)
	assert.NotEmpty(t, resp.Header().Get("Etag"))
	assert.Contains(t, resp.Body.String(), `"acls"`)

	// GET did not materialize a stored policy.
	assert.Empty(t, storedPolicy(t, app))

	// Content-addressed: a second GET returns the same ETag.
	assert.Equal(
		t,
		resp.Header().Get("Etag"),
		api.Get("/api/v2/tailnet/-/acl").Header().Get("Etag"),
	)
}

func TestAPIv2ACLContentNegotiation(t *testing.T) {
	api := registerAPIV2(t, createTestApp(t))

	jsonResp := api.Get("/api/v2/tailnet/-/acl")
	huResp := api.Get("/api/v2/tailnet/-/acl", "Accept: application/hujson")

	assert.Equal(t, "application/json", jsonResp.Header().Get("Content-Type"))
	assert.Equal(t, "application/hujson", huResp.Header().Get("Content-Type"))
	// The default policy has comments: a JSON read must still parse. The ETag is
	// over the stored bytes, not the type.
	assert.True(t, json.Valid(jsonResp.Body.Bytes()), jsonResp.Body.String())
	assert.Contains(t, huResp.Body.String(), "//")
	assert.Equal(t, jsonResp.Header().Get("Etag"), huResp.Header().Get("Etag"))
}

func TestAPIv2ACLSetCanonicalJSON(t *testing.T) {
	app := createTestApp(t)
	api := registerAPIV2(t, app)

	set := setACL(t, api, allowAllPolicy, "application/json")
	require.Equalf(t, http.StatusOK, set.Code, "body: %s", set.Body)
	setETag := set.Header().Get("Etag")
	assert.NotEmpty(t, setETag)

	// (a) tool's own get reflects it, same ETag.
	get := api.Get("/api/v2/tailnet/-/acl")
	assert.Contains(t, get.Body.String(), `"action":"accept"`)
	assert.Equal(t, setETag, get.Header().Get("Etag"))

	// (b) server-side: exact stored bytes.
	assert.JSONEq(t, allowAllPolicy, storedPolicy(t, app))

	// (c) ETag is the sha256 of those bytes.
	assert.Equal(t, policyETagOf(allowAllPolicy), setETag)
}

func TestAPIv2ACLSetHuJSONWithComments(t *testing.T) {
	app := createTestApp(t)
	api := registerAPIV2(t, app)

	// Line comment + trailing comma: valid HuJSON, invalid strict JSON. The
	// server accepts it (the SDK sends the policy file this way) and stores it
	// as written, so a client re-reading it sees no diff.
	policy := "{\n  // allow all\n  \"acls\": [{\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"*:*\"]}],\n}"

	set := setACL(t, api, policy, "application/hujson")
	require.Equalf(t, http.StatusOK, set.Code, "body: %s", set.Body)
	assert.Equal(t, policy, storedPolicy(t, app))

	// GET round-trips the stored form and its content-addressed ETag.
	raw := api.Get("/api/v2/tailnet/-/acl", "Accept: application/hujson")
	assert.Equal(t, policy, raw.Body.String())
	assert.Equal(t, policyETagOf(policy), raw.Header().Get("Etag"))
}

// TestAPIv2ACLSetBodyLimited: huma gives a RawBody input no size limit of its
// own, so setACL must declare one.
func TestAPIv2ACLSetBodyLimited(t *testing.T) {
	app := createTestApp(t)
	api := registerAPIV2(t, app)

	set := setACL(t, api, allowAllPolicy+strings.Repeat(" ", 1<<20), "application/json")
	assert.Equal(t, http.StatusRequestEntityTooLarge, set.Code)
	assert.Empty(t, storedPolicy(t, app))
}

func TestAPIv2ACLETagChangesOnChangeStableOnNoop(t *testing.T) {
	app := createTestApp(t)
	api := registerAPIV2(t, app)

	etag1 := setACL(t, api, allowAllPolicy, "application/json").Header().Get("Etag")
	stored1 := storedPolicy(t, app)

	p2 := `{"hosts":{"h":"100.64.0.1"},"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`
	etag2 := setACL(t, api, p2, "application/json").Header().Get("Etag")
	assert.NotEqual(t, etag1, etag2, "etag changes when policy changes")
	assert.NotEqual(t, stored1, storedPolicy(t, app))

	// No-op re-set keeps the ETag stable.
	etag3 := setACL(t, api, p2, "application/json").Header().Get("Etag")
	assert.Equal(t, etag2, etag3)
	assert.Equal(t, p2, storedPolicy(t, app))
}

func TestAPIv2ACLIfMatchPreconditions(t *testing.T) {
	app := createTestApp(t)
	api := registerAPIV2(t, app)

	etag := setACL(t, api, allowAllPolicy, "application/json").Header().Get("Etag")

	p2 := `{"hosts":{"h":"100.64.0.1"},"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`

	// Match -> 200, applies.
	require.Equal(
		t,
		http.StatusOK,
		setACL(t, api, p2, "application/json", "If-Match: "+etag).Code,
	)
	assert.Equal(t, p2, storedPolicy(t, app))

	// Mismatch -> 412, server unchanged.
	before := storedPolicy(t, app)
	assert.Equal(
		t,
		http.StatusPreconditionFailed,
		setACL(t, api, allowAllPolicy, "application/json", `If-Match: "deadbeef"`).Code,
	)
	assert.Equal(
		t,
		before,
		storedPolicy(t, app),
		"rejected write left the policy untouched",
	)

	// Absent -> unconditional 200.
	require.Equal(
		t,
		http.StatusOK,
		setACL(t, api, allowAllPolicy, "application/json").Code,
	)
	assert.JSONEq(t, allowAllPolicy, storedPolicy(t, app))
}

// TestAPIv2ACLIfMatchComparesWithGET: If-Match is compared with what GET
// hands out, the stored policy, also when the policy in force is another,
// as after a write to the database round the server.
func TestAPIv2ACLIfMatchComparesWithGET(t *testing.T) {
	app := createTestApp(t)
	api := registerAPIV2(t, app)

	inForce := setACL(t, api, allowAllPolicy, "application/json").Header().Get("Etag")

	p2 := `{"hosts":{"h":"100.64.0.1"},"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`
	_, err := app.state.SetPolicyInDB(p2)
	require.NoError(t, err)

	etag := api.Get("/api/v2/tailnet/-/acl", "Accept: application/hujson").
		Header().
		Get("Etag")
	require.Equal(t, policyETagOf(p2), etag)

	assert.Equal(
		t,
		http.StatusPreconditionFailed,
		setACL(t, api, allowAllPolicy, "application/json", "If-Match: "+inForce).Code,
	)
	require.Equal(
		t,
		http.StatusOK,
		setACL(t, api, allowAllPolicy, "application/json", "If-Match: "+etag).Code,
	)
}

// TestAPIv2ACLSetNull: /api/v2 keeps taking the text null, stored as sent;
// API v0 refuses it.
// TestAPIv2ACLSetNUL pins what /api/v2 answers for a text with a NUL byte:
// on SQLite it stores it, as always. PostgreSQL cannot store it, so there
// the write fails and the policy before stays (state's TestPolicyNULByte).
func TestAPIv2ACLSetNUL(t *testing.T) {
	app := createTestApp(t)
	api := registerAPIV2(t, app)

	text := "{}\n// \x00\n"

	res := setACL(t, api, text, "application/hujson")
	require.Equal(t, http.StatusOK, res.Code, res.Body.String())
	assert.Equal(t, text, storedPolicy(t, app))
}

func TestAPIv2ACLSetNull(t *testing.T) {
	app := createTestApp(t)
	api := registerAPIV2(t, app)

	res := setACL(t, api, "null", "application/hujson")
	require.Equal(t, http.StatusOK, res.Code, res.Body.String())
	assert.Equal(t, "null", res.Body.String())
	assert.Equal(t, "null", storedPolicy(t, app))

	v := api.Post(
		"/api/v2/tailnet/-/acl/validate",
		bytes.NewReader([]byte("null")),
		"Content-Type: application/json",
	)
	require.Equal(t, http.StatusOK, v.Code)
	assert.JSONEq(t, `{}`, v.Body.String())
}

func TestAPIv2ACLIfMatchTsDefault(t *testing.T) {
	// No policy set: ts-default matches the allow-all default -> 200.
	app := createTestApp(t)
	api := registerAPIV2(t, app)
	require.Equal(
		t,
		http.StatusOK,
		setACL(t, api, allowAllPolicy, "application/json", `If-Match: "ts-default"`).Code,
	)
	assert.JSONEq(t, allowAllPolicy, storedPolicy(t, app))

	// A non-default policy is set: ts-default no longer matches -> 412.
	assert.Equal(
		t,
		http.StatusPreconditionFailed,
		setACL(
			t,
			api,
			`{"hosts":{"h":"100.64.0.1"},"acls":[]}`,
			"application/json",
			`If-Match: "ts-default"`,
		).Code,
	)
}

func TestAPIv2ACLInvalidPolicyAtomicity(t *testing.T) {
	app := createTestApp(t)
	api := registerAPIV2(t, app)

	good := setACL(t, api, allowAllPolicy, "application/json")
	require.Equal(t, http.StatusOK, good.Code)
	goodETag := good.Header().Get("Etag")

	// Malformed body -> 400, and the stored policy is unchanged (atomicity).
	const malformed = `{ this is not valid`

	bad := setACL(t, api, malformed, "application/json")
	assert.Equal(t, http.StatusBadRequest, bad.Code)

	var answer struct {
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(bad.Body.Bytes(), &answer))

	reason := app.state.ValidatePolicy(t.Context(), []byte(malformed))
	require.Error(t, reason)
	assert.Equal(
		t,
		reason.Error(),
		answer.Message,
		"the answer gives the parser's reason as it is",
	)
	assert.NotContains(t, answer.Message, "invalid policy")
	assert.JSONEq(t, allowAllPolicy, storedPolicy(t, app))

	// Wire-level: GET still serves the good policy + its ETag (no drift).
	get := api.Get("/api/v2/tailnet/-/acl")
	assert.Equal(t, goodETag, get.Header().Get("Etag"))
	assert.JSONEq(t, allowAllPolicy, storedPolicy(t, app))
}

func TestAPIv2ACLPersistFailureKeepsLivePolicy(t *testing.T) {
	app := createTestApp(t)
	api := registerAPIV2(t, app)

	require.Equal(
		t,
		http.StatusOK,
		setACL(t, api, `{"acls":[]}`, "application/json").Code,
	)

	before, _ := app.state.Filter()

	require.NoError(
		t,
		app.state.DB().DB.Exec("ALTER TABLE policies RENAME TO policies_away").Error,
	)

	assert.Equal(
		t,
		http.StatusInternalServerError,
		setACL(t, api, allowAllPolicy, "application/json").Code,
	)

	after, _ := app.state.Filter()
	assert.Equal(t, before, after, "an unstored policy must not be enforced")
}

// TestAPIv2ACLRefusalEnvelope: a refused policy answers with the reason in
// message and, when tests fail, one data entry per failing test naming its
// src.
func TestAPIv2ACLRefusalEnvelope(t *testing.T) {
	app := createTestApp(t)
	app.state.CreateUserForTest("alice")
	api := registerAPIV2(t, app)

	type refusal struct {
		Message string `json:"message"`
		Data    []struct {
			User   string   `json:"user"`
			Errors []string `json:"errors"`
		} `json:"data"`
	}

	decode := func(resp *httptest.ResponseRecorder) refusal {
		t.Helper()
		require.Equalf(t, http.StatusBadRequest, resp.Code, "body: %s", resp.Body)

		var r refusal
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &r))

		return r
	}

	parse := decode(setACL(t, api, `{ this is not valid`, "application/json"))
	assert.NotEmpty(t, parse.Message)
	assert.NotEqual(t, "setting policy", parse.Message, "the reason is the message")
	assert.Empty(t, parse.Data)

	tests := decode(setACL(
		t,
		api,
		`{
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
		"tests": [
			{"src": "alice@", "deny": ["100.64.0.2:22"]},
			{"src": "100.64.0.1", "accept": ["100.64.0.2:22"]},
			{"src": "100.64.0.3", "deny": ["100.64.0.2:22", "100.64.0.4:22"]}
		]
	}`,
		"application/json",
	))
	assert.Equal(t, "test(s) failed", tests.Message)
	require.Len(t, tests.Data, 2)
	assert.Equal(t, "alice", tests.Data[0].User)
	assert.Len(t, tests.Data[0].Errors, 1)
	assert.Equal(t, "100.64.0.3", tests.Data[1].User)
	assert.Len(t, tests.Data[1].Errors, 2)
}

// TestAPIv2ACLValidate: validate stores nothing and answers a refused policy
// with 200, its reason as message and one data entry per failing test; only
// a body with no policy at all is a 400.
func TestAPIv2ACLValidate(t *testing.T) {
	app := createTestApp(t)
	app.state.CreateUserForTest("alice")
	api := registerAPIV2(t, app)

	type verdict struct {
		Message string `json:"message"`
		Data    []struct {
			User   string   `json:"user"`
			Errors []string `json:"errors"`
		} `json:"data"`
	}

	validate := func(body string, wantStatus int) verdict {
		t.Helper()

		resp := api.Post(
			"/api/v2/tailnet/-/acl/validate",
			bytes.NewReader([]byte(body)),
			"Content-Type: application/hujson",
		)
		require.Equalf(t, wantStatus, resp.Code, "body: %s", resp.Body)

		var v verdict
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &v))

		return v
	}

	for _, empty := range []string{"", " \n\t"} {
		assert.Equal(
			t,
			"unexpected end of JSON input",
			validate(empty, http.StatusBadRequest).Message,
		)
	}

	assert.Equal(t, verdict{}, validate(allowAllPolicy, http.StatusOK))
	assert.NotEmpty(t, validate(`{"acls": [`, http.StatusOK).Message)

	failed := validate(
		`{
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
		"tests": [{"src": "alice@", "deny": ["100.64.0.2:22"]}]
	}`,
		http.StatusOK,
	)
	assert.Equal(t, "test(s) failed", failed.Message)
	require.Len(t, failed.Data, 1)
	assert.Equal(t, "alice", failed.Data[0].User)
	assert.NotEmpty(t, failed.Data[0].Errors)

	_, err := app.state.GetPolicy()
	require.ErrorIs(t, err, types.ErrPolicyNotFound, "validate stores nothing")
}

func TestAPIv2ACLNonDefaultTailnet404(t *testing.T) {
	api := registerAPIV2(t, createTestApp(t))

	assert.Equal(
		t,
		http.StatusNotFound,
		api.Get("/api/v2/tailnet/example.com/acl").Code,
	)
	assert.Equal(
		t,
		http.StatusNotFound,
		api.Post(
			"/api/v2/tailnet/example.com/acl",
			bytes.NewReader([]byte(allowAllPolicy)),
		).Code,
	)
}

// TestAPIv2ACLUnknownPolicyMode: the handler's 500 carries a nil error detail,
// which the error transformer must not dereference.
func TestAPIv2ACLUnknownPolicyMode(t *testing.T) {
	cfg := &types.Config{Policy: types.PolicyConfig{Mode: "unknown"}}
	_, api := humatest.New(t, apiv2.Config())
	apiv2.Register(api, apiv2.Backend{Cfg: cfg})

	get := api.Get("/api/v2/tailnet/-/acl")
	assert.Equal(t, http.StatusInternalServerError, get.Code)
	assert.Contains(t, get.Body.String(), "unsupported policy mode")
}

func TestAPIv2ACLFileModeReadOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "acl.hujson")
	fileBytes := "{\n  // file-managed\n  \"acls\": [{\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"*:*\"]}],\n}"
	require.NoError(t, os.WriteFile(path, []byte(fileBytes), 0o600))

	cfg := &types.Config{
		Policy: types.PolicyConfig{Mode: types.PolicyModeFile, Path: path},
	}
	_, api := humatest.New(t, apiv2.Config())
	apiv2.Register(api, apiv2.Backend{Cfg: cfg})

	// GET serves the file bytes + their ETag.
	get := api.Get("/api/v2/tailnet/-/acl", "Accept: application/hujson")
	require.Equalf(t, http.StatusOK, get.Code, "body: %s", get.Body)
	assert.Equal(t, fileBytes, get.Body.String())
	assert.Equal(t, policyETagOf(fileBytes), get.Header().Get("Etag"))

	// POST is rejected in file mode; the file is unchanged.
	set := setACL(t, api, allowAllPolicy, "application/json")
	assert.Equal(t, http.StatusBadRequest, set.Code)
	assert.Contains(t, set.Body.String(), "database")

	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, fileBytes, string(after))
}

func TestAPIv2ACLBusy(t *testing.T) {
	app := createTestApp(t)
	api := registerAPIV2(t, app)
	entered, release := make(chan struct{}), make(chan struct{})

	app.state.SetPreparePolicyHookForTesting(func() {
		close(entered)
		<-release
	})

	done := make(chan error, 1)
	go func() { done <- app.state.ValidatePolicy(t.Context(), []byte(allowAllPolicy)) }()

	<-entered
	app.state.SetPreparePolicyHookForTesting(nil)

	defer func() {
		close(release)
		require.NoError(t, <-done)
	}()

	rec := setACL(t, api, allowAllPolicy, "application/json")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "10", rec.Header().Get("Retry-After"))
	resp, err := clientv2.ParseSetACLResponse(rec.Result())
	require.NoError(t, err)
	require.NotNil(t, resp.JSON503)
	assert.Contains(t, resp.JSON503.Message, "another policy check")
	assert.NotNil(t, resp.JSON503.Data)
}
