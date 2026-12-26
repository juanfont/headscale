package hscontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/juanfont/headscale/hscontrol/capver"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

var errTestUnexpected = errors.New("unexpected failure")

// TestHandleVerifyRequest_OversizedBodyRejected verifies that the
// /verify handler refuses POST bodies larger than [verifyBodyLimit].
// The [http.MaxBytesReader] is applied in [Headscale.VerifyHandler], so we simulate
// the same wrapping here.
func TestHandleVerifyRequest_OversizedBodyRejected(t *testing.T) {
	t.Parallel()

	body := strings.Repeat("x", int(verifyBodyLimit)+128)
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		"/verify",
		bytes.NewReader([]byte(body)),
	)
	req.Body = http.MaxBytesReader(rec, req.Body, verifyBodyLimit)

	h := &Headscale{}

	err := h.handleVerifyRequest(req, &bytes.Buffer{})
	if err == nil {
		t.Fatal("oversized verify body must be rejected")
	}

	httpErr, ok := errorAsHTTPError(err)
	if !ok {
		t.Fatalf("error must be an HTTPError, got: %T (%v)", err, err)
	}

	assert.Equal(
		t,
		http.StatusRequestEntityTooLarge,
		httpErr.Code,
		"oversized body must surface 413",
	)
}

// TestVerifyHandler_SuccessSetsJSONContentType verifies that a successful
// POST to /verify advertises Content-Type: application/json. The header
// must be set before the JSON body is written, otherwise the implicit
// WriteHeader on first Write locks in a sniffed content type and the
// later Header().Set becomes a no-op.
func TestVerifyHandler_SuccessSetsJSONContentType(t *testing.T) {
	cfg := validConfig(t)

	h, err := NewHeadscale(t.Context(), &cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.state.Close() })

	reqBody, err := json.Marshal(tailcfg.DERPAdmitClientRequest{
		NodePublic: key.NewNode().Public(),
	})
	require.NoError(t, err)

	// A real HTTP server is required to observe the bug: the first body
	// Write triggers an implicit WriteHeader that snapshots the header
	// map, so a Content-Type set afterwards never reaches the wire.
	// An httptest.ResponseRecorder does not snapshot, so it would hide
	// the defect.
	srv := httptest.NewServer(http.HandlerFunc(h.VerifyHandler))
	defer srv.Close()

	httpReq, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		srv.URL+"/verify",
		bytes.NewReader(reqBody),
	)
	require.NoError(t, err)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(httpReq)
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Equal(
		t,
		http.StatusOK,
		resp.StatusCode,
	)
	assert.Equal(
		t,
		"application/json",
		resp.Header.Get("Content-Type"),
		"successful /verify response must advertise application/json",
	)
}

// TestHandleVerifyRequest_AdmitsByNodeKey pins DERP admission to NodeKey
// membership. The oracle is the full-list scan the handler used to run, so
// the indexed lookup must agree with it on every row: expiry, tags and
// ephemerality never gate admission, and a rotated-away or deleted key, or
// one of a device that waits for approval, is refused.
func TestHandleVerifyRequest_AdmitsByNodeKey(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	user := app.state.CreateUserForTest("derp-admit")

	owned := putTestNodeInStore(t, app, user, "owned")

	tagged := app.state.CreateNodeForTest(user, "tagged")
	tagged.Tags = []string{"tag:derp"}
	app.state.PutNodeInStoreForTest(*tagged)

	ephemeral := app.state.CreateNodeForTest(user, "ephemeral")
	ephemeral.Ephemeral = true
	app.state.PutNodeInStoreForTest(*ephemeral)

	expired := app.state.CreateNodeForTest(user, "expired")
	expired.Expiry = new(time.Now().Add(-time.Hour))
	app.state.PutNodeInStoreForTest(*expired)

	waiting := app.state.CreateNodeForTest(user, "waiting")
	waiting.Approved = false
	app.state.PutNodeInStoreForTest(*waiting)

	rotated := putTestNodeInStore(t, app, user, "rotated")
	rotatedFrom := rotated.NodeKey
	rotated.NodeKey = key.NewNode().Public()
	app.state.PutNodeInStoreForTest(*rotated)

	deleted := putTestNodeInStore(t, app, user, "deleted")
	deletedView, ok := app.state.GetNodeByID(deleted.ID)
	require.True(t, ok)

	_, err := app.state.DeleteNode(deletedView)
	require.NoError(t, err)

	nv, ok := app.state.GetNodeByID(tagged.ID)
	require.True(t, ok)
	require.True(t, nv.IsTagged(), "test sanity: tagged row must be tagged")
	nv, ok = app.state.GetNodeByID(ephemeral.ID)
	require.True(t, ok)
	require.True(t, nv.IsEphemeral(), "test sanity: ephemeral row must be ephemeral")
	nv, ok = app.state.GetNodeByID(expired.ID)
	require.True(t, ok)
	require.True(t, nv.IsExpired(), "test sanity: expired row must be expired")

	tests := []struct {
		name string
		key  key.NodePublic
		want bool
	}{
		{name: "user", key: owned.NodeKey, want: true},
		{name: "tagged", key: tagged.NodeKey, want: true},
		{name: "ephemeral", key: ephemeral.NodeKey, want: true},
		{name: "rotated/old", key: rotatedFrom, want: false},
		{name: "rotated/new", key: rotated.NodeKey, want: true},
		{name: "expired", key: expired.NodeKey, want: true},
		{name: "waiting for approval", key: waiting.NodeKey, want: false},
		{name: "deleted", key: deleted.NodeKey, want: false},
		{name: "unknown", key: key.NewNode().Public(), want: false},
		{name: "zero", key: key.NodePublic{}, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			body, err := json.Marshal(tailcfg.DERPAdmitClientRequest{NodePublic: tt.key})
			require.NoError(t, err)

			req := httptest.NewRequestWithContext(
				context.Background(),
				http.MethodPost,
				"/verify",
				bytes.NewReader(body),
			)

			var out bytes.Buffer
			require.NoError(t, app.handleVerifyRequest(req, &out))

			var resp tailcfg.DERPAdmitClientResponse
			require.NoError(t, json.Unmarshal(out.Bytes(), &resp))

			oracle := app.state.ListNodes().ContainsFunc(func(n types.NodeView) bool {
				return n.NodeKey() == tt.key && n.Approved()
			})

			assert.Equal(
				t,
				tt.want,
				resp.Allow,
			)
			assert.Equal(
				t,
				oracle,
				resp.Allow,
				"indexed admission must match the full-list membership scan",
			)
		})
	}
}

// TestKeyHandler_UnsupportedCapVerDoesNotLeakKey reproduces
// https://github.com/juanfont/headscale/issues/3380. The /key handler
// must gate key disclosure on the same floor the Noise handshake
// enforces (capver.MinSupportedCapabilityVersion). A capability version
// below that floor can never complete a handshake, so it must be
// rejected rather than handed the server's Noise public key, which would
// otherwise serve only as a fingerprint / version-boundary oracle.
func TestKeyHandler_UnsupportedCapVerDoesNotLeakKey(t *testing.T) {
	t.Parallel()

	noise := key.NewMachine()
	h := &Headscale{noisePrivateKey: &noise}

	unsupported := capver.MinSupportedCapabilityVersion - 1

	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		fmt.Sprintf("/key?v=%d", unsupported),
		nil,
	)

	h.KeyHandler(rec, req)

	assert.Equal(
		t,
		http.StatusBadRequest,
		rec.Code,
		"a client below the supported floor must be rejected",
	)
	assert.NotContains(
		t,
		rec.Body.String(),
		noise.Public().String(),
		"must not disclose Noise public key to a client below the supported floor",
	)

	// A supported client still receives the key.
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		fmt.Sprintf("/key?v=%d", capver.MinSupportedCapabilityVersion),
		nil,
	)

	h.KeyHandler(recOK, reqOK)

	assert.Equal(t, http.StatusOK, recOK.Code)
	assert.Contains(
		t,
		recOK.Body.String(),
		noise.Public().String(),
		"a supported client must receive the Noise public key",
	)
}

// errorAsHTTPError is a small local helper that unwraps an [HTTPError]
// from an error chain.
func errorAsHTTPError(err error) (HTTPError, bool) {
	if h, ok := errors.AsType[HTTPError](err); ok {
		return h, true
	}

	return HTTPError{}, false
}

func TestHttpUserError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		err            error
		wantCode       int
		wantContains   string
		wantNotContain string
	}{
		{
			name: "forbidden_renders_authorization_message",
			err: NewHTTPError(
				http.StatusForbidden,
				"csrf token mismatch",
				nil,
			),
			wantCode:       http.StatusForbidden,
			wantContains:   "You are not authorized. Please contact your administrator.",
			wantNotContain: "csrf token mismatch",
		},
		{
			name: "unauthorized_renders_authorization_message",
			err: NewHTTPError(
				http.StatusUnauthorized,
				"unauthorised domain",
				nil,
			),
			wantCode:       http.StatusUnauthorized,
			wantContains:   "You are not authorized. Please contact your administrator.",
			wantNotContain: "unauthorised domain",
		},
		{
			name: "gone_renders_session_expired",
			err: NewHTTPError(
				http.StatusGone,
				"login session expired, try again",
				nil,
			),
			wantCode:       http.StatusGone,
			wantContains:   "Your session has expired. Please try again.",
			wantNotContain: "login session expired",
		},
		{
			name: "gone_with_user_message_renders_specific_guidance",
			err: newHTTPUserError(
				http.StatusGone,
				"registration link already used or expired",
				"This link has already been used or has expired.",
				nil,
			),
			wantCode:       http.StatusGone,
			wantContains:   "This link has already been used or has expired.",
			wantNotContain: "registration link already used or expired",
		},
		{
			name:           "bad_request_renders_generic_retry",
			err:            NewHTTPError(http.StatusBadRequest, "state not found", nil),
			wantCode:       http.StatusBadRequest,
			wantContains:   "The request could not be processed. Please try again.",
			wantNotContain: "state not found",
		},
		{
			name:         "plain_error_renders_500",
			err:          errTestUnexpected,
			wantCode:     http.StatusInternalServerError,
			wantContains: "Something went wrong. Please try again later.",
		},
		{
			name: "node_key_in_use_renders_409",
			err: fmt.Errorf(
				"registering node: %w",
				state.ErrNodeKeyInUse,
			),
			wantCode:     http.StatusConflict,
			wantContains: "Log out on this device and log in again",
		},
		{
			name: "user_deleted_meanwhile_renders_410",
			err: fmt.Errorf(
				"looking up user: %w",
				db.ErrUserNotFound,
			),
			wantCode:     http.StatusGone,
			wantContains: "Start again on your device.",
		},
		{
			name: "user_deleted_in_callback_renders_410",
			err: NewHTTPError(
				http.StatusInternalServerError,
				"could not create or update user",
				fmt.Errorf("updating user: %w", db.ErrUserNotFound),
			),
			wantCode:     http.StatusGone,
			wantContains: "Start again on your device.",
		},
		{
			name:         "html_structure_present",
			err:          NewHTTPError(http.StatusGone, "session expired", nil),
			wantCode:     http.StatusGone,
			wantContains: "<!DOCTYPE html>",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rec := httptest.NewRecorder()
			httpUserError(rec, tt.err)

			assert.Equal(t, tt.wantCode, rec.Code)
			assert.Contains(t, rec.Header().Get("Content-Type"), "text/html")
			assert.Contains(t, rec.Body.String(), tt.wantContains)

			if tt.wantNotContain != "" {
				assert.NotContains(t, rec.Body.String(), tt.wantNotContain)
			}
		})
	}
}

// logBuffer collects log lines; the global logger may be written from more
// than one goroutine.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

// entries returns the logged lines whose message is msg.
func (b *logBuffer) entries(t *testing.T, msg string) []map[string]any {
	t.Helper()

	b.mu.Lock()
	defer b.mu.Unlock()

	var out []map[string]any

	for line := range strings.Lines(b.buf.String()) {
		var entry map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &entry), "line=%q", line)

		if entry[zerolog.MessageFieldName] == msg {
			entry["line.len"] = len(line)
			out = append(out, entry)
		}
	}

	return out
}

// captureLog sends the global logger to a buffer at level until the test
// ends. It changes process-wide state, so callers must not run in parallel,
// and must call it before starting anything that logs.
func captureLog(t *testing.T, level zerolog.Level) *logBuffer {
	t.Helper()

	buf := &logBuffer{}
	prevLogger, prevLevel := log.Logger, zerolog.GlobalLevel()

	log.Logger = zerolog.New(buf)

	zerolog.SetGlobalLevel(level)

	t.Cleanup(func() {
		log.Logger = prevLogger

		zerolog.SetGlobalLevel(prevLevel)
	})

	return buf
}

// requireClipped checks that logged is original cut to the log text limit.
func requireClipped(t *testing.T, original, logged string) {
	t.Helper()

	require.LessOrEqual(t, len(logged), logTextLimit+len("..."))
	require.True(
		t,
		strings.HasSuffix(logged, "..."),
		"clipped text must say so",
	)
	require.True(
		t,
		strings.HasPrefix(original, strings.TrimSuffix(logged, "...")),
		"clipped text must be a prefix of the original",
	)
}

// TestClientTextIsClippedInLogs pins that text a client chooses is cut before
// it reaches a log line, while the response it is sent stays as it was.
//
//nolint:paralleltest // captureLog swaps the global logger.
func TestClientTextIsClippedInLogs(t *testing.T) {
	t.Run("error detail", func(t *testing.T) {
		buf := captureLog(t, zerolog.ErrorLevel)

		version := strings.Repeat("x", 4000)
		req := httptest.NewRequestWithContext(
			context.Background(),
			http.MethodGet,
			"/key?v="+version,
			nil,
		)
		rec := httptest.NewRecorder()

		(&Headscale{}).KeyHandler(rec, req)
		require.Equal(t, http.StatusBadRequest, rec.Code)

		_, err := parseCapabilityVersion(req)
		herr, ok := errors.AsType[HTTPError](err)
		require.True(t, ok)

		entries := buf.entries(t, "user msg: invalid capability version")
		require.Len(t, entries, 1)

		logged, _ := entries[0][zerolog.ErrorFieldName].(string)
		requireClipped(t, herr.Err.Error(), logged)
	})

	t.Run("unparsable node id", func(t *testing.T) {
		buf := captureLog(t, zerolog.ErrorLevel)

		nodeID := strings.Repeat("x", 4000)
		req := httptest.NewRequestWithContext(
			context.Background(),
			http.MethodGet,
			"/machine/ssh/action/x/to/1",
			nil,
		)
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("src_node_id", nodeID)
		rctx.URLParams.Add("dst_node_id", "1")
		req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
		rec := httptest.NewRecorder()

		// A nil headscale proves the request is refused before any lookup.
		(&noiseServer{}).SSHActionHandler(rec, req)
		require.Equal(t, http.StatusBadRequest, rec.Code)

		entries := buf.entries(t, "user msg: Invalid src_node_id")
		require.Len(t, entries, 1)
		assert.Less(t, entries[0]["line.len"], 1024)
	})

	t.Run("ssh local user", func(t *testing.T) {
		buf := captureLog(t, zerolog.InfoLevel)

		app := createTestApp(t)
		user := app.state.CreateUserForTest("clip-ssh-user")
		src := putTestNodeInStore(t, app, user, "clip-src")
		dst := putTestNodeInStore(t, app, user, "clip-dst")

		localUser := strings.Repeat("u", 4000)
		req := newSSHActionRequest(t, src.ID, dst.ID)
		req.URL.RawQuery = url.Values{"local_user": {localUser}}.Encode()
		rec := httptest.NewRecorder()

		(&noiseServer{headscale: app, machineKey: dst.MachineKey}).
			SSHActionHandler(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, "body=%q", rec.Body.String())

		entries := buf.entries(t, "SSH check denied: no matching check rule")
		require.Len(t, entries, 1)

		logged, _ := entries[0]["local_user"].(string)
		requireClipped(t, localUser, logged)
	})
}

func TestRequestLoggerClipsClientText(t *testing.T) {
	t.Parallel()

	path := "/" + strings.Repeat("p", 4096)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
	req.Method = strings.Repeat("M", 4096)

	entry, ok := (&zerologRequestLogger{}).NewLogEntry(req).(*zerologLogEntry)
	require.True(t, ok)

	requireClipped(t, req.Method, entry.method)
	requireClipped(t, path, entry.path)
}

func TestClipForLog(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "short",
			in:   "short",
			want: "short",
		},
		{
			name: "at limit",
			in:   strings.Repeat("a", logTextLimit),
			want: strings.Repeat("a", logTextLimit),
		},
		{
			name: "over limit",
			in:   strings.Repeat("a", logTextLimit+1),
			want: strings.Repeat("a", logTextLimit) + "...",
		},
		{
			name: "multi-byte rune across the limit",
			in:   strings.Repeat("a", logTextLimit-1) + "é" + "z",
			want: strings.Repeat("a", logTextLimit-1) + "...",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.want, clipForLog(tt.in))
		})
	}
}

func TestErrForLog(t *testing.T) {
	t.Parallel()

	require.NoError(t, errForLog(nil))

	short := errTestUnexpected
	assert.Equal(t, short, errForLog(short), "a short error is logged as is")

	long := fmt.Errorf("parsing %q: %w", strings.Repeat("x", 4000), errTestUnexpected)
	requireClipped(t, long.Error(), errForLog(long).Error())
}

// TestWebAuthPagesCarryTheID: the web provider's pages hand the auth ID to
// the person who opened its link, who runs the command they print.
func TestWebAuthPagesCarryTheID(t *testing.T) {
	provider := NewAuthProviderWeb("https://headscale.example")
	id := types.MustAuthID()

	require.Equal(
		t,
		"https://headscale.example/register/"+id.Raw(),
		provider.RegisterURL(id),
	)
	require.Equal(
		t,
		"https://headscale.example/auth/"+id.Raw(),
		provider.AuthURL(id),
	)

	for path, handler := range map[string]http.HandlerFunc{
		"headscale auth register " + id.Raw() + " USERNAME": provider.RegisterHandler,
		"headscale auth approve " + id.Raw():                provider.AuthHandler,
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("auth_id", id.Raw())
		req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

		rec := httptest.NewRecorder()
		handler(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		require.Contains(t, rec.Body.String(), path)
	}
}

// TestReadyHandler: /ready fails while the server starts or drains, so a
// load balancer sends it no new client, and passes in between. /health is
// liveness and does not follow it.
func TestReadyHandler(t *testing.T) {
	app := createTestApp(t)

	get := func() int {
		rec := httptest.NewRecorder()
		app.ReadyHandler(
			rec,
			httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ready", nil),
		)

		return rec.Code
	}

	assert.Equal(t, http.StatusServiceUnavailable, get(), "starting")

	app.ready.Store(true)
	assert.Equal(t, http.StatusOK, get(), "ready")

	app.ready.Store(false)
	assert.Equal(t, http.StatusServiceUnavailable, get(), "draining")
}
