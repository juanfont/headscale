package hscontrol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/juanfont/headscale/hscontrol/assets"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/templates"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"tailscale.com/tailcfg"
	"tailscale.com/util/truncate"
)

const (
	reservedResponseHeaderSize = 4
)

// logTextLimit bounds the client-chosen text copied into one log field.
// Inside the Noise tunnel, header compression makes resending a long
// request target nearly free for the client.
const logTextLimit = 512

// clipForLog cuts client-chosen text to [logTextLimit] for a log field.
func clipForLog(s string) string {
	if len(s) <= logTextLimit {
		return s
	}

	return truncate.String(s, logTextLimit) + "..."
}

// errForLog clips an error's text for logging, as parse errors quote the
// request. What the caller handles and the client is sent is unchanged.
func errForLog(err error) error {
	if err == nil || len(err.Error()) <= logTextLimit {
		return err
	}

	return errors.New(clipForLog(err.Error())) //nolint:err113 // log-only copy
}

// httpError logs an error and sends an HTTP error response with the given.
func httpError(w http.ResponseWriter, err error) {
	if herr, ok := errors.AsType[HTTPError](err); ok {
		http.Error(w, herr.Msg, herr.Code)
		log.Error().Err(errForLog(herr.Err)).Int(zf.Code, herr.Code).
			Msgf("user msg: %s", herr.Msg)
	} else {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		log.Error().Err(errForLog(err)).
			Int(zf.Code, http.StatusInternalServerError).
			Msg("http internal server error")
	}
}

// httpUserError logs an error and sends a styled HTML error page.
// Use this for browser-facing error paths (OIDC, registration confirm)
// where the user should see a branded page instead of plain text.
// Technical details go to the server log; the HTML page only shows
// an actionable message derived from the HTTP status code.
func httpUserError(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	userMsg := ""

	herr, isHTTP := errors.AsType[HTTPError](err)
	// A refusal stays one when a caller wrapped it as a server fault.
	refused, refusal := loginRefusal(err)
	if refusal != "" && isHTTP && herr.Code != 0 && herr.Code != code {
		refusal = ""
	}

	switch {
	case refusal != "":
		code, userMsg = refused, refusal

		log.Info().Err(errForLog(err)).Int(zf.Code, code).Msg("login refused")
	case isHTTP:
		if herr.Code != 0 {
			code = herr.Code
		}

		userMsg = herr.UserMsg

		log.Error().Err(errForLog(herr.Err)).Int(zf.Code, code).
			Msgf("user msg: %s", herr.Msg)
	default:
		log.Error().Err(errForLog(err)).Int(zf.Code, code).
			Msg("http internal server error")
	}

	if userMsg == "" {
		userMsg = userMessageForStatusCode(code)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)

	page := templates.AuthError(templates.AuthErrorResult{
		Title:   "Headscale - Error",
		Heading: http.StatusText(code),
		Message: userMsg,
	})

	_, werr := w.Write([]byte(page.Render()))
	if werr != nil {
		log.Error().Err(werr).Msg("failed to write HTML error response")
	}
}

// loginRefusal is the status and the words for an err that refuses a login
// and is no fault of the server; no words for any other.
func loginRefusal(err error) (int, string) {
	switch {
	case errors.Is(err, state.ErrNodeKeyInUse):
		return http.StatusConflict,
			"Nothing was changed. Another device has the key of this one. " +
				"Log out on this device and log in again: it then makes a new key."
	case errors.Is(err, db.ErrUserNotFound):
		return http.StatusGone,
			"Your user was removed while this page was open. " +
				"Start again on your device."
	default:
		return 0, ""
	}
}

func userMessageForStatusCode(code int) string {
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return "You are not authorized. Please contact your administrator."
	case code == http.StatusGone:
		return "Your session has expired. Please try again."
	case code >= 400 && code < 500:
		return "The request could not be processed. Please try again."
	default:
		return "Something went wrong. Please try again later."
	}
}

// HTTPError represents an error that is surfaced to the user via web.
type HTTPError struct {
	Code    int    // HTTP response code to send to client; 0 means 500
	Msg     string // Response body to send to non-browser clients
	Err     error  // Detailed error to log on the server
	UserMsg string // Optional safe message for browser-facing error pages
}

func (e HTTPError) Error() string { return fmt.Sprintf("http error[%d]: %s, %s", e.Code, e.Msg, e.Err) }
func (e HTTPError) Unwrap() error { return e.Err }

// NewHTTPError returns an HTTPError containing the given information.
func NewHTTPError(code int, msg string, err error) HTTPError {
	return HTTPError{Code: code, Msg: msg, Err: err}
}

func newHTTPUserError(code int, msg, userMsg string, err error) HTTPError {
	return HTTPError{Code: code, Msg: msg, Err: err, UserMsg: userMsg}
}

var errMethodNotAllowed = NewHTTPError(
	http.StatusMethodNotAllowed,
	"method not allowed",
	nil,
)

var ErrRegisterMethodCLIDoesNotSupportExpire = errors.New(
	"machines registered with CLI do not support expiry",
)

func parseCapabilityVersion(req *http.Request) (tailcfg.CapabilityVersion, error) {
	clientCapabilityStr := req.URL.Query().Get("v")

	if clientCapabilityStr == "" {
		return 0, NewHTTPError(
			http.StatusBadRequest,
			"capability version must be set",
			nil,
		)
	}

	clientCapabilityVersion, err := strconv.Atoi(clientCapabilityStr)
	if err != nil {
		return 0, NewHTTPError(
			http.StatusBadRequest,
			"invalid capability version",
			fmt.Errorf("parsing capability version: %w", err),
		)
	}

	return tailcfg.CapabilityVersion(clientCapabilityVersion), nil
}

// verifyBodyLimit caps the request body for /verify. The DERP verify
// protocol payload ([tailcfg.DERPAdmitClientRequest]) is a few hundred
// bytes; 4 KiB is generous and prevents an unauthenticated client from
// OOMing the public router with arbitrarily large POSTs.
const verifyBodyLimit int64 = 4 * 1024

func (h *Headscale) handleVerifyRequest(
	req *http.Request,
	writer io.Writer,
) error {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return NewHTTPError(
			http.StatusRequestEntityTooLarge,
			"request body too large",
			fmt.Errorf("reading request body: %w", err),
		)
	}

	var derpAdmitClientRequest tailcfg.DERPAdmitClientRequest
	//nolint:noinlineerr
	if err := json.Unmarshal(body, &derpAdmitClientRequest); err != nil {
		return NewHTTPError(
			http.StatusBadRequest,
			"Bad Request: invalid JSON",
			fmt.Errorf("parsing DERP client request: %w", err),
		)
	}

	// Every DERP connect lands here, unauthenticated, so use the NodeKey
	// index rather than scanning every node.
	nv, ok := h.state.GetNodeByNodeKey(derpAdmitClientRequest.NodePublic)

	resp := &tailcfg.DERPAdmitClientResponse{
		Allow: ok && nv.Valid() && nv.Approved(),
	}

	return json.NewEncoder(writer).Encode(resp)
}

// VerifyHandler answers a DERP server's client-verification POST
// ([tailcfg.DERPAdmitClientRequest]). A client is admitted while its NodeKey
// belongs to a registered node that is approved; expiry, tags and
// ephemerality do not gate it.
func (h *Headscale) VerifyHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	if req.Method != http.MethodPost {
		httpError(writer, errMethodNotAllowed)
		return
	}

	req.Body = http.MaxBytesReader(writer, req.Body, verifyBodyLimit)

	// Set the Content-Type before any body byte is written. The first
	// Write in handleVerifyRequest triggers an implicit WriteHeader that
	// snapshots the header map, so setting it afterwards is a no-op. The
	// error path resets the Content-Type via http.Error, so error
	// responses remain text/plain.
	writer.Header().Set("Content-Type", "application/json")

	err := h.handleVerifyRequest(req, writer)
	if err != nil {
		httpError(writer, err)
		return
	}
}

// KeyHandler provides the Headscale pub key
// Listens in /key.
func (h *Headscale) KeyHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	// A Tailscale client in a browser reads /key with a plain request from
	// another origin. The key is public and no credential is involved, so
	// any origin may read it, whatever api.cors.allowed_origins says.
	writer.Header().Set("Access-Control-Allow-Origin", "*")

	// New Tailscale clients send a 'v' parameter to indicate the CurrentCapabilityVersion
	capVer, err := parseCapabilityVersion(req)
	if err != nil {
		httpError(writer, err)
		return
	}

	// Only disclose the Noise public key to clients this server can
	// actually complete a handshake with. Gating on the same floor the
	// Noise handshake enforces (capver.MinSupportedCapabilityVersion, see
	// isSupportedVersion in noise.go) keeps /key consistent with /ts2021:
	// versions the handshake would reject get a clear rejection here
	// instead of a key that only serves as a version-boundary oracle.
	// See https://github.com/juanfont/headscale/issues/3380.
	if !isSupportedVersion(capVer) {
		httpError(
			writer,
			NewHTTPError(
				http.StatusBadRequest,
				"unsupported client version",
				unsupportedClientError(capVer),
			),
		)

		return
	}

	resp := tailcfg.OverTLSPublicKeyResponse{
		PublicKey: h.noisePrivateKey.Public(),
	}

	writer.Header().Set("Content-Type", "application/json")

	err = json.NewEncoder(writer).Encode(resp)
	if err != nil {
		log.Error().Err(err).Msg("failed to encode public key response")
	}
}

// ReadyHandler answers 200 while the server takes clients and 503 while it
// starts or drains, for a readiness probe or load balancer. Liveness is
// /health: a server that is draining is not dead.
func (h *Headscale) ReadyHandler(writer http.ResponseWriter, _ *http.Request) {
	writer.Header().Set("Content-Type", "application/health+json; charset=utf-8")

	res := struct {
		Status string `json:"status"`
	}{Status: "pass"}

	if !h.ready.Load() {
		writer.WriteHeader(http.StatusServiceUnavailable)

		res.Status = "fail"
	}

	err := json.NewEncoder(writer).Encode(res)
	if err != nil {
		log.Error().Err(err).Msg("failed to encode ready response")
	}
}

func (h *Headscale) HealthHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	respond := func(err error) {
		writer.Header().Set("Content-Type", "application/health+json; charset=utf-8")

		res := struct {
			Status string `json:"status"`
		}{
			Status: "pass",
		}

		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)

			res.Status = "fail"
		}

		encErr := json.NewEncoder(writer).Encode(res)
		if encErr != nil {
			log.Error().Err(encErr).Msg("failed to encode health response")
		}
	}

	err := h.state.PingDB(req.Context())
	if err != nil {
		respond(err)

		return
	}

	respond(nil)
}

func (h *Headscale) RobotsHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	writer.Header().Set("Content-Type", "text/plain")
	writer.WriteHeader(http.StatusOK)

	_, err := writer.Write([]byte("User-agent: *\nDisallow: /"))
	if err != nil {
		log.Error().
			Caller().
			Err(err).
			Msg("Failed to write HTTP response")
	}
}

// VersionHandler returns version information about the Headscale server
// Listens in /version.
func (h *Headscale) VersionHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)

	versionInfo := types.GetVersionInfo()

	err := json.NewEncoder(writer).Encode(versionInfo)
	if err != nil {
		log.Error().
			Caller().
			Err(err).
			Msg("Failed to write version response")
	}
}

type AuthProviderWeb struct {
	serverURL string
}

func NewAuthProviderWeb(serverURL string) *AuthProviderWeb {
	return &AuthProviderWeb{
		serverURL: serverURL,
	}
}

// authPathURL builds an auth-flow URL of the form
// "<serverURL>/<kind>/<id>".
func authPathURL(serverURL, kind string, authID types.AuthID) string {
	return fmt.Sprintf("%s/%s/%s", serverURL, kind, authID.Raw())
}

func (a *AuthProviderWeb) RegisterURL(authID types.AuthID) string {
	return authPathURL(a.serverURL, "register", authID)
}

func (a *AuthProviderWeb) AuthURL(authID types.AuthID) string {
	return authPathURL(a.serverURL, "auth", authID)
}

func (a *AuthProviderWeb) AuthHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	authID, err := authIDFromRequest(req)
	if err != nil {
		httpError(writer, err)
		return
	}

	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)

	//nolint:gosec // the ID is validated hex, and the template escapes
	_, err = writer.Write([]byte(templates.AuthWeb(
		"Authentication check",
		"Run the command below in the headscale server to approve this authentication request:",
		"headscale auth approve "+authID.Raw(),
	).Render()))
	if err != nil {
		log.Error().Err(err).Msg("failed to write auth response")
	}
}

func authIDFromRequest(req *http.Request) (types.AuthID, error) {
	raw, err := stringParam(req, "auth_id")
	if err != nil {
		return "", NewHTTPError(
			http.StatusBadRequest,
			"invalid auth id",
			fmt.Errorf("parsing auth_id from URL: %w", err),
		)
	}

	authId, err := types.AuthIDFromString(raw)
	if err != nil {
		return "", NewHTTPError(
			http.StatusBadRequest,
			"invalid auth id",
			fmt.Errorf("parsing auth_id from URL: %w", err),
		)
	}

	return authId, nil
}

// RegisterHandler shows a simple message in the browser to point to the CLI
// Listens in /register/:registration_id.
//
// This is not part of the Tailscale control API, as we could send whatever URL
// in the [tailcfg.RegisterResponse.AuthURL] field.
func (a *AuthProviderWeb) RegisterHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	authId, err := authIDFromRequest(req)
	if err != nil {
		httpError(writer, err)
		return
	}

	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)

	//nolint:gosec // the ID is validated hex, and the template escapes
	_, err = writer.Write([]byte(templates.AuthWeb(
		"Node registration",
		"Run the command below in the headscale server to add this node to your network:",
		"headscale auth register "+authId.Raw()+" USERNAME",
	).Render()))
	if err != nil {
		log.Error().Err(err).Msg("failed to write register response")
	}
}

func FaviconHandler(writer http.ResponseWriter, req *http.Request) {
	writer.Header().Set("Content-Type", "image/png")
	http.ServeContent(
		writer,
		req,
		"favicon.ico",
		time.Unix(0, 0),
		bytes.NewReader(assets.Favicon),
	)
}

// BlankHandler returns a blank page with favicon linked.
func BlankHandler(writer http.ResponseWriter, res *http.Request) {
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)

	_, err := writer.Write([]byte(templates.BlankPage().Render()))
	if err != nil {
		log.Error().
			Caller().
			Err(err).
			Msg("Failed to write HTTP response")
	}
}
