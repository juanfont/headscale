package hscontrol

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/metrics"
	"github.com/juanfont/headscale/hscontrol/capver"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"tailscale.com/control/controlbase"
	"tailscale.com/control/controlhttp/controlhttpserver"
	"tailscale.com/net/netutil"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// ErrUnsupportedClientVersion is returned when a client connects with an unsupported protocol version.
var ErrUnsupportedClientVersion = errors.New("unsupported client version")

// ErrMissingURLParameter is returned when a required URL parameter is not provided.
var ErrMissingURLParameter = errors.New("missing URL parameter")

// ErrSSHDstNodeNotFound is returned when the dst node id on a Noise SSH
// action request does not match any registered node.
var ErrSSHDstNodeNotFound = errors.New("ssh action: unknown dst node id")

// ErrSSHMachineKeyMismatch is returned when the Noise session's machine
// key does not match the dst node referenced in the SSH action URL.
var ErrSSHMachineKeyMismatch = errors.New(
	"ssh action: noise session machine key does not match dst node",
)

// ErrSSHAuthSessionNotBound is returned when an SSH action follow-up
// references an auth session that is not bound to an SSH check pair.
var ErrSSHAuthSessionNotBound = errors.New(
	"ssh action: cached auth session is not an SSH-check binding",
)

// ErrSSHBindingMismatch is returned when an SSH action follow-up's
// (src, dst) pair does not match the cached binding for its auth_id.
var ErrSSHBindingMismatch = errors.New(
	"ssh action: cached binding does not match request src/dst",
)

const (
	// ts2021UpgradePath is the path that the server listens on for the WebSockets upgrade.
	ts2021UpgradePath = "/ts2021"

	// The first 9 bytes from the server to client over Noise are either an HTTP/2
	// settings frame (a normal HTTP/2 setup) or, as Tailscale added later, an "early payload"
	// header that's also 9 bytes long: 5 bytes ([earlyPayloadMagic]) followed by 4 bytes
	// of length. Then that many bytes of JSON-encoded [tailcfg.EarlyNoise].
	// The early payload is optional. Some servers may not send it... But we do!
	earlyPayloadMagic = "\xff\xff\xffTS"

	// noiseBodyLimit is the maximum allowed request body size for Noise protocol
	// handlers. This prevents unauthenticated OOM attacks via unbounded [io.ReadAll].
	// No legitimate Noise request ([tailcfg.MapRequest], [tailcfg.RegisterRequest], etc.) comes close
	// to this limit; typical payloads are a few KB.
	noiseBodyLimit int64 = 1048576 // 1 MiB
)

type noiseServer struct {
	headscale *Headscale

	conn       *controlbase.Conn
	machineKey key.MachinePublic

	// [tailcfg.EarlyNoise]-related stuff
	challenge       key.ChallengePrivate
	protocolVersion int
}

// NoiseUpgradeHandler is to upgrade the connection and hijack the [net.Conn]
// in order to use the Noise-based TS2021 protocol. Listens in /ts2021.
func (h *Headscale) NoiseUpgradeHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	log.Trace().Caller().Msgf("noise upgrade handler for client %s", req.RemoteAddr)

	upgrade := req.Header.Get("Upgrade")
	if upgrade == "" {
		// This probably means that the user is running Headscale behind an
		// improperly configured reverse proxy. TS2021 requires WebSockets to
		// be passed to Headscale. Let's give them a hint.
		log.Warn().
			Caller().
			Msg("no upgrade header in TS2021 request. If headscale is behind a reverse proxy, make sure it is configured to pass WebSockets through.")
		http.Error(writer, "Internal error", http.StatusInternalServerError)

		return
	}

	ns := noiseServer{
		headscale: h,
		challenge: key.NewChallenge(),
	}

	noiseConn, err := controlhttpserver.AcceptHTTP(
		req.Context(),
		writer,
		req,
		*h.noisePrivateKey,
		ns.earlyNoise,
	)
	if err != nil {
		httpError(writer, fmt.Errorf("upgrading noise connection: %w", err))
		return
	}

	tracked, ok := h.noiseTunnels.add(noiseConn)
	if !ok {
		_ = noiseConn.Close()

		return
	}

	ns.conn = noiseConn
	ns.machineKey = ns.conn.Peer()
	ns.protocolVersion = ns.conn.ProtocolVersion()

	// This router is served only over the Noise connection, and exposes only the new API.
	//
	// The HTTP2 server that exposes this router is created for
	// a single hijacked connection from /ts2021, using [netutil.NewOneConnListener]

	r := chi.NewRouter()

	// Outermost, so shutdown waits for the whole request, logging included.
	r.Use(h.noiseTunnels.handler)

	// Limit request body size to prevent unauthenticated OOM attacks.
	// The Noise handshake accepts any machine key without checking
	// registration, so all endpoints behind this router are reachable
	// without credentials.
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, noiseBodyLimit)
			next.ServeHTTP(w, r)
		})
	})
	r.Use(metrics.Collector(metrics.CollectorOpts{
		Host:  false,
		Proto: true,
		Skip: func(r *http.Request) bool {
			return r.Method == http.MethodOptions
		},
	}))
	r.Use(requestID)

	// The outer router resolved trusted_proxies on req before the
	// upgrade; pin that value across the hijack so /machine/* logs the
	// client IP instead of the reverse proxy's loopback peer.
	r.Use(overrideRemoteAddr(req.RemoteAddr))

	r.Use(middleware.RequestLogger(&zerologRequestLogger{}))
	r.Use(middleware.Recoverer)

	r.Route("/machine", func(r chi.Router) {
		r.Post("/register", ns.RegistrationHandler)
		r.Post("/map", ns.PollNetMapHandler)

		// SSH Check mode endpoint, consulted to validate if a given SSH connection should be accepted or rejected.
		r.Get("/ssh/action/{src_node_id}/to/{dst_node_id}", ns.SSHActionHandler)

		// Not implemented yet
		//
		// /whoami is a debug endpoint to validate that the client can communicate over the connection,
		// not clear if there is a specific response, it looks like it is just logged.
		// https://github.com/tailscale/tailscale/blob/dfba01ca9bd8c4df02c3c32f400d9aeb897c5fc7/cmd/tailscale/cli/debug.go#L1138
		r.Get("/whoami", ns.NotImplementedHandler)

		r.Post("/set-dns", ns.SetDNSHandler)

		// A patch of [tailcfg.SetDeviceAttributesRequest] to update device attributes.
		// We currently do not support device attributes.
		r.Patch("/set-device-attr", ns.NotImplementedHandler)

		// A [tailcfg.AuditLogRequest] to send audit log entries to the server.
		// The server is expected to store them "somewhere".
		// We currently do not support device attributes.
		r.Post("/audit-log", ns.NotImplementedHandler)

		// handles requests to get an OIDC ID token. Receives a [tailcfg.TokenRequest].
		r.Post("/id-token", ns.NotImplementedHandler)

		// Asks the server if a feature is available and receive information about how to enable it.
		// Gets a [tailcfg.QueryFeatureRequest] and returns a [tailcfg.QueryFeatureResponse].
		r.Post("/feature/query", ns.NotImplementedHandler)

		r.Post("/update-health", ns.NotImplementedHandler)

		r.Route("/webclient", func(r chi.Router) {})

		r.Post("/c2n", ns.NotImplementedHandler)

		// c2n response endpoint: receives the HTTP response a node produced for a
		// c2n [tailcfg.PingRequest]. Only the target node's Noise session may answer.
		r.Post("/c2n-response", ns.C2NResponseHandler)
	})

	// Serve returns once the listener is drained; the connection outlives it.
	_ = newNoiseHTTPServer(r, types.HTTPTimeout).
		Serve(netutil.NewOneConnListener(tracked, nil))
}

// newNoiseHTTPServer builds the server for one Noise tunnel. The hijack drops
// the outer server's deadlines and any machine key gets a tunnel, so this is
// where a stalled request body (ReadTimeout) and a tunnel with no open stream
// (IdleTimeout) are bounded. WriteTimeout stays unset: it would cut long polls
// and a set-dns waiting for its record to propagate.
func newNoiseHTTPServer(handler http.Handler, timeout time.Duration) *http.Server {
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: timeout,
		ReadTimeout:       timeout,
		IdleTimeout:       timeout,
		Protocols:         new(http.Protocols),
	}
	// Noise already encrypts, so HTTP/2 runs without TLS.
	srv.Protocols.SetUnencryptedHTTP2(true)

	return srv
}

func unsupportedClientError(version tailcfg.CapabilityVersion) error {
	return fmt.Errorf(
		"%w: %s (%d)",
		ErrUnsupportedClientVersion,
		capver.TailscaleVersion(version),
		version,
	)
}

func (ns *noiseServer) earlyNoise(protocolVersion int, writer io.Writer) error {
	if !isSupportedVersion(tailcfg.CapabilityVersion(protocolVersion)) {
		return unsupportedClientError(tailcfg.CapabilityVersion(protocolVersion))
	}

	earlyJSON, err := json.Marshal(&tailcfg.EarlyNoise{
		NodeKeyChallenge: ns.challenge.Public(),
	})
	if err != nil {
		return err
	}

	// 5 bytes that won't be mistaken for an HTTP/2 frame:
	// https://httpwg.org/specs/rfc7540.html#rfc.section.4.1 (Especially not
	// an HTTP/2 settings frame, which isn't of type 'T')
	var notH2Frame [5]byte
	copy(notH2Frame[:], earlyPayloadMagic)

	var lenBuf [4]byte
	//nolint:gosec // JSON length is bounded
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(earlyJSON)))
	// These writes are all buffered by caller, so fine to do them
	// separately:
	if _, err := writer.Write(notH2Frame[:]); err != nil { //nolint:noinlineerr
		return err
	}

	if _, err := writer.Write(lenBuf[:]); err != nil { //nolint:noinlineerr
		return err
	}

	if _, err := writer.Write(earlyJSON); err != nil { //nolint:noinlineerr
		return err
	}

	return nil
}

func isSupportedVersion(version tailcfg.CapabilityVersion) bool {
	return version >= capver.MinSupportedCapabilityVersion
}

func rejectUnsupported(
	writer http.ResponseWriter,
	version tailcfg.CapabilityVersion,
	mkey key.MachinePublic,
	nkey key.NodePublic,
) bool {
	// Reject unsupported versions
	if !isSupportedVersion(version) {
		log.Error().
			Caller().
			Int("minimum_cap_ver", int(capver.MinSupportedCapabilityVersion)).
			Int("client_cap_ver", int(version)).
			Str("minimum_version", capver.TailscaleVersion(capver.MinSupportedCapabilityVersion)).
			Str("client_version", capver.TailscaleVersion(version)).
			Str("node.key", nkey.ShortString()).
			Str("machine.key", mkey.ShortString()).
			Msg("unsupported client connected")
		http.Error(writer, unsupportedClientError(version).Error(), http.StatusBadRequest)

		return true
	}

	return false
}

// overrideRemoteAddr returns middleware that pins r.RemoteAddr to addr.
// Used inside the Noise tunnel: the HTTP/2 server derives r.RemoteAddr
// from the hijacked TCP socket (the reverse proxy's loopback peer), so
// the outer request's resolved client IP must be carried across the
// hijack boundary by hand.
func overrideRemoteAddr(addr string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.RemoteAddr = addr
			next.ServeHTTP(w, r)
		})
	}
}

func (ns *noiseServer) NotImplementedHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	log.Trace().Caller().Str("path", req.URL.String()).Msg("not implemented handler hit")
	http.Error(writer, "Not implemented yet", http.StatusNotImplemented)
}

// maxC2NResponseBytes bounds the c2n response body a node may send. The
// responses headscale asks for are small JSON documents.
const maxC2NResponseBytes = 64 << 10

// C2NResponseHandler handles the POST a node makes with the HTTP response
// to a c2n [tailcfg.PingRequest]. The c2n ID is unguessable, and the
// response is only accepted over the Noise session of the node the
// request was sent to.
func (ns *noiseServer) C2NResponseHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	c2nID := req.URL.Query().Get("id")
	if c2nID == "" {
		http.Error(writer, "missing c2n ID", http.StatusBadRequest)
		return
	}

	nodeID, ok := ns.headscale.state.C2NTarget(c2nID)
	if !ok {
		http.Error(writer, "unknown or expired c2n request", http.StatusNotFound)
		return
	}

	nv, ok := ns.headscale.state.GetNodeByID(nodeID)
	if !ok {
		httpError(writer, NewHTTPError(http.StatusNotFound, "node not found", nil))
		return
	}

	err := machineKeyMismatch(nv, ns.machineKey)
	if err != nil {
		httpError(writer, err)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(writer, req.Body, maxC2NResponseBytes))
	if err != nil {
		status := http.StatusBadRequest

		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			status = http.StatusRequestEntityTooLarge
		}

		httpError(writer, NewHTTPError(status, "reading c2n response", err))

		return
	}

	if !ns.headscale.state.CompleteC2N(c2nID, body) {
		http.Error(writer, "unknown or expired c2n request", http.StatusNotFound)
		return
	}

	writer.WriteHeader(http.StatusNoContent)
}

// PingResponseHandler handles HEAD requests from clients responding to a
// [tailcfg.PingRequest]. The client calls this endpoint to prove connectivity.
// The unguessable ping ID serves as authentication.
func (h *Headscale) PingResponseHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	if req.Method != http.MethodHead {
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	pingID := req.URL.Query().Get("id")
	if pingID == "" {
		http.Error(writer, "missing ping ID", http.StatusBadRequest)
		return
	}

	if h.state.CompletePing(pingID) {
		writer.WriteHeader(http.StatusOK)
	} else {
		http.Error(writer, "unknown or expired ping", http.StatusNotFound)
	}
}

func stringParam(req *http.Request, key string) (string, error) {
	param := chi.URLParam(req, key)
	if param == "" {
		return "", fmt.Errorf("%w: %s", ErrMissingURLParameter, key)
	}

	return param, nil
}

func nodeIDParam(req *http.Request, key string) (types.NodeID, error) {
	param := chi.URLParam(req, key)
	if param == "" {
		return 0, fmt.Errorf("%w: %s", ErrMissingURLParameter, key)
	}

	id, err := types.ParseNodeID(param)
	if err != nil {
		return 0, fmt.Errorf("parsing %s: %w", key, err)
	}

	return id, nil
}

// SSHActionHandler handles the /ssh-action endpoint, returning a
// [tailcfg.SSHAction] to the client with the verdict of an SSH access
// request.
func (ns *noiseServer) SSHActionHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	srcNodeID, err := nodeIDParam(req, "src_node_id")
	if err != nil {
		httpError(writer, NewHTTPError(
			http.StatusBadRequest,
			"Invalid src_node_id",
			err,
		))

		return
	}

	dstNodeID, err := nodeIDParam(req, "dst_node_id")
	if err != nil {
		httpError(writer, NewHTTPError(
			http.StatusBadRequest,
			"Invalid dst_node_id",
			err,
		))

		return
	}

	// Authenticate the Noise session: the destination node is the
	// tailscaled instance asking us whether to permit an incoming SSH
	// connection, so its Noise session must belong to dst. Without this
	// check any unauthenticated client could open a Noise tunnel with a
	// throwaway machine key and pollute lastSSHAuth for arbitrary
	// (src, dst) pairs, defeating SSH check-mode's stolen-key
	// protections.
	dstNode, ok := ns.headscale.state.GetNodeByID(dstNodeID)
	if !ok {
		httpError(writer, NewHTTPError(
			http.StatusNotFound,
			"dst node not found",
			fmt.Errorf("%w: %d", ErrSSHDstNodeNotFound, dstNodeID),
		))

		return
	}

	if dstNode.MachineKey() != ns.machineKey {
		httpError(writer, NewHTTPError(
			http.StatusUnauthorized,
			"machine key does not match dst node",
			fmt.Errorf(
				"%w: machine key %s, dst node %d",
				ErrSSHMachineKeyMismatch,
				ns.machineKey.ShortString(),
				dstNodeID,
			),
		))

		return
	}

	reqLog := log.With().
		Uint64("src_node_id", srcNodeID.Uint64()).
		Uint64("dst_node_id", dstNodeID.Uint64()).
		Str(zf.LocalUser, clipForLog(req.URL.Query().Get("local_user"))).
		Logger()

	reqLog.Trace().Caller().Msg("SSH action request")

	action, err := ns.sshAction(
		req.Context(),
		reqLog,
		srcNodeID,
		dstNodeID,
		req.URL.Query().Get("local_user"),
		req.URL.Query().Get("auth_id"),
	)
	if err != nil {
		httpError(writer, err)

		return
	}

	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(http.StatusOK)

	err = json.NewEncoder(writer).Encode(action)
	if err != nil {
		reqLog.Error().Caller().Err(err).
			Msg("failed to encode SSH action response")

		return
	}

	if flusher, ok := writer.(http.Flusher); ok {
		flusher.Flush()
	}
}

// sshAction resolves the SSH action for the given request parameters.
// It returns the action to send to the client, or an [HTTPError] on failure.
//
// Four cases:
//  1. No check rule covers the pair — reject; the client's rule is stale.
//  2. Initial request, auto-approved — source recently authenticated
//     within the check period, accept immediately.
//  3. Initial request, needs auth — build a [tailcfg.SSHAction.HoldAndDelegate] URL and
//     wait for the user to authenticate.
//  4. Follow-up request — an auth_id is present, wait for the auth
//     verdict and accept or reject. A session that is gone or whose
//     verdict another follow-up consumed is re-decided.
func (ns *noiseServer) sshAction(
	ctx context.Context,
	reqLog zerolog.Logger,
	srcNodeID, dstNodeID types.NodeID,
	localUser, authIDStr string,
) (*tailcfg.SSHAction, error) {
	action := tailcfg.SSHAction{
		AllowAgentForwarding:      true,
		AllowLocalPortForwarding:  true,
		AllowRemotePortForwarding: true,
	}

	// Look up check params from the server's own policy rather than
	// trusting URL parameters, which the client could tamper with.
	// local_user only narrows which rule applies, and it comes from dst,
	// the node enforcing the login.
	checkPeriod, checkFound := ns.headscale.state.SSHCheckParams(
		srcNodeID,
		dstNodeID,
		localUser,
	)

	// Clients only call back for check rules they were sent. Without one in
	// the current policy the client's copy is stale.
	if !checkFound {
		return sshActionDeny(reqLog, &action), nil
	}

	// Follow-up request with auth_id — wait for the auth verdict.
	if authIDStr != "" {
		return ns.sshActionFollowUp(
			ctx,
			reqLog,
			&action,
			authIDStr,
			srcNodeID,
			dstNodeID,
			localUser,
		)
	}

	// Initial request — check if auto-approval applies.
	if checkPeriod > 0 {
		if lastAuth, ok := ns.headscale.state.GetLastSSHAuth(
			srcNodeID,
			dstNodeID,
		); ok && time.Since(lastAuth) < checkPeriod {
			reqLog.Trace().Caller().
				Dur("check_period", checkPeriod).
				Time("last_auth", lastAuth).
				Msg("auto-approved within check period")

			action.Accept = true

			return &action, nil
		}
	}

	// No auto-approval — create an auth session and hold.
	return ns.sshActionHoldAndDelegate(reqLog, &action, srcNodeID, dstNodeID, localUser)
}

// sshActionDeny rejects a check the current policy does not require. It is a
// 200 Reject, not an HTTP error: tailssh retries errors for up to 30 minutes.
func sshActionDeny(reqLog zerolog.Logger, action *tailcfg.SSHAction) *tailcfg.SSHAction {
	action.Reject = true
	action.Message = "# Headscale SSH: no check rule in the tailnet policy covers this connection.\n"

	reqLog.Info().Caller().Msg("SSH check denied: no matching check rule")

	return action
}

// sshActionHoldAndDelegate creates a new auth session bound to the
// (src, dst) pair and returns a [tailcfg.SSHAction.HoldAndDelegate] action that directs the
// client to authenticate.
func (ns *noiseServer) sshActionHoldAndDelegate(
	reqLog zerolog.Logger,
	action *tailcfg.SSHAction,
	srcNodeID, dstNodeID types.NodeID,
	localUser string,
) (*tailcfg.SSHAction, error) {
	holdURL, err := url.Parse(
		ns.headscale.cfg.ServerURL +
			"/machine/ssh/action/$SRC_NODE_ID/to/$DST_NODE_ID",
	)
	if err != nil {
		return nil, NewHTTPError(
			http.StatusInternalServerError,
			"Internal error",
			fmt.Errorf("parsing SSH action URL: %w", err),
		)
	}

	authID, err := types.NewAuthID()
	if err != nil {
		return nil, NewHTTPError(
			http.StatusInternalServerError,
			"Internal error",
			fmt.Errorf("generating auth ID: %w", err),
		)
	}

	err = ns.headscale.state.SetAuthCacheEntry(
		authID,
		types.NewSSHCheckAuthRequest(srcNodeID, dstNodeID),
	)
	if err != nil {
		return nil, authAdmissionError(err)
	}

	authURL := ns.headscale.authProvider.AuthURL(authID)

	// The concrete user, not $LOCAL_USER: Encode escapes the placeholder
	// and tailssh only expands it literally.
	q := holdURL.Query()
	q.Set("local_user", localUser)
	q.Set("auth_id", authID.Raw())
	holdURL.RawQuery = q.Encode()

	action.HoldAndDelegate = holdURL.String()

	// TODO(kradalby): here we can also send a very tiny mapresponse
	// "popping" the url and opening it for the user.
	action.Message = fmt.Sprintf(
		"# Headscale SSH requires an additional check.\n"+
			"# To authenticate, visit: %s\n"+
			"# Authentication checked with Headscale SSH.\n",
		authURL,
	)

	reqLog.Info().Caller().
		Str("auth_id", authID.Hidden()).
		Msg("SSH check pending, waiting for auth")

	return action, nil
}

// sshActionFollowUp handles follow-up requests where the client
// provides an auth_id. It blocks until the auth session resolves, the
// request context is cancelled (e.g. the client disconnects), or a newer
// follow-up parks on the session.
func (ns *noiseServer) sshActionFollowUp(
	ctx context.Context,
	reqLog zerolog.Logger,
	action *tailcfg.SSHAction,
	authIDStr string,
	srcNodeID, dstNodeID types.NodeID,
	localUser string,
) (*tailcfg.SSHAction, error) {
	authID, err := types.AuthIDFromString(authIDStr)
	if err != nil {
		return nil, NewHTTPError(
			http.StatusBadRequest,
			"Invalid auth_id",
			fmt.Errorf("parsing auth_id: %w", err),
		)
	}

	reqLog = reqLog.With().Str("auth_id", authID.Hidden()).Logger()

	// A missing session or consumed verdict must never approve access.
	// The caller checked that the policy still requires authentication;
	// re-delegate so the client can complete a fresh check.
	sessionGone := func(logMsg string) (*tailcfg.SSHAction, error) {
		reqLog.Info().Caller().Msg(logMsg)

		return ns.sshActionHoldAndDelegate(
			reqLog,
			action,
			srcNodeID,
			dstNodeID,
			localUser,
		)
	}

	auth, ok := ns.headscale.state.GetAuthCacheEntryForFollowup(authID)
	if !ok {
		return sessionGone("SSH check auth session missing; re-delegating")
	}

	// Verify the cached binding matches the (src, dst) pair the
	// follow-up URL claims. Without this check an attacker who knew an
	// auth_id could submit a follow-up for any other (src, dst) pair
	// and have its verdict recorded against that pair instead.
	if !auth.IsSSHCheck() {
		return nil, NewHTTPError(
			http.StatusBadRequest,
			"auth session is not for SSH check",
			fmt.Errorf("%w: %s", ErrSSHAuthSessionNotBound, authID.Hidden()),
		)
	}

	binding := auth.SSHCheckBinding()
	if binding.SrcNodeID != srcNodeID || binding.DstNodeID != dstNodeID {
		return nil, NewHTTPError(
			http.StatusUnauthorized,
			"src/dst pair does not match auth session",
			fmt.Errorf(
				"%w: cached %d->%d, request %d->%d",
				ErrSSHBindingMismatch,
				binding.SrcNodeID,
				binding.DstNodeID,
				srcNodeID,
				dstNodeID,
			),
		)
	}

	reqLog.Trace().Caller().Msg("SSH action follow-up")

	superseded := auth.Park()

	select {
	case <-ctx.Done():
		// The client disconnected (or its request timed out) before the
		// auth session resolved. Return an error so the parked goroutine
		// is freed; without this select [noiseServer.sshActionFollowUp] would block
		// until the cache eviction callback signalled [types.AuthRequest.FinishAuth], which
		// could be up to register_cache_expiration (15 minutes).
		return nil, NewHTTPError(
			http.StatusUnauthorized,
			"ssh action follow-up cancelled",
			ctx.Err(),
		)
	case <-superseded:
		// The newer request collects the verdict; this one re-delegates, as
		// it would on a consumed verdict, without waiting for it.
		return sessionGone("SSH check follow-up superseded; re-delegating")
	case <-auth.WaitForAuth():
	}

	// A check vouches for one connection: only the follow-up that retires the
	// session acts on its verdict, so a replay re-decides. Expiry retires the
	// session itself and is refused to whoever waited.
	verdict := auth.Verdict()
	if !ns.headscale.state.DeleteAuthCacheEntry(authID, auth) &&
		!errors.Is(verdict.Err, state.ErrRegistrationExpired) {
		return sessionGone("SSH check verdict already consumed; re-delegating")
	}

	if !verdict.Accept() {
		action.Reject = true

		reqLog.Trace().Caller().Err(verdict.Err).
			Msg("authentication rejected")

		return action, nil
	}

	// The policy may have changed while the user authenticated, and the
	// client won't drop a connection still waiting on its check.
	if _, ok := ns.headscale.state.SSHCheckParams(srcNodeID, dstNodeID, localUser); !ok {
		return sshActionDeny(reqLog, action), nil
	}

	action.Accept = true

	// Record the successful auth for future auto-approval.
	ns.headscale.state.SetLastSSHAuth(srcNodeID, dstNodeID)

	reqLog.Trace().Caller().
		Msg("auth recorded for auto-approval")

	return action, nil
}

// PollNetMapHandler takes care of /machine/:id/map using the Noise protocol
//
// This is the busiest endpoint, as it keeps the HTTP long poll that updates
// the clients when something in the network changes.
//
// The clients POST stuff like [tailcfg.Hostinfo] and their Endpoints here, but
// only after their first request (marked with the [tailcfg.MapRequest.ReadOnly] field).
//
// At this moment the updates are sent in a quite horrendous way, but they kinda work.
func (ns *noiseServer) PollNetMapHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	var mapRequest tailcfg.MapRequest

	err := json.NewDecoder(req.Body).Decode(&mapRequest)
	if err != nil {
		httpError(writer, err)
		return
	}

	// Reject unsupported versions
	if rejectUnsupported(writer, mapRequest.Version, ns.machineKey, mapRequest.NodeKey) {
		return
	}

	nv, err := ns.getAndValidateNode(mapRequest)
	if err != nil {
		// A deleted node gets a bare 404, as Tailscale's control server sends;
		// clients since 1.106 read it as removal and go to NeedsLogin. Do not
		// answer with a netmap: clients reset their map backoff on every netmap,
		// so one followed by the end of the stream is retried within
		// milliseconds, forever.
		// See: https://github.com/juanfont/headscale/issues/3688
		httpError(writer, err)

		return
	}

	// Keep preferred endpoints first; clients retry rejected reports unchanged.
	count := min(len(mapRequest.Endpoints), types.MaxEndpoints)
	mapRequest.Endpoints = slices.Clone(mapRequest.Endpoints[:count])

	mapRequest.EndpointTypes = slices.Clone(
		mapRequest.EndpointTypes[:min(len(mapRequest.EndpointTypes), types.MaxEndpoints)],
	)
	for _, endpoint := range mapRequest.Endpoints {
		if endpoint.Addr().Zone() != "" {
			httpError(
				writer,
				NewHTTPError(
					http.StatusBadRequest,
					"endpoint must not include an IPv6 zone",
					nil,
				),
			)

			return
		}
	}

	if hi := mapRequest.Hostinfo; hi != nil {
		if len(hi.RoutableIPs) > types.MaxRoutableIPs {
			log.Warn().
				Uint64(zf.NodeID, uint64(nv.ID())).
				Int(zf.RoutableIPCount, len(hi.RoutableIPs)).
				Msgf("client announced too many routes, keeping the first %d", types.MaxRoutableIPs)
			hi.RoutableIPs = hi.RoutableIPs[:types.MaxRoutableIPs]
		}

		if hi.NetInfo != nil {
			// Latency measurements are not used by the control server.
			hi.NetInfo.DERPLatency = nil
		}
	}

	// Reject before the session, the node or its peers keep the report.
	err = types.ValidateHostinfo(mapRequest.Hostinfo)
	if err != nil {
		httpError(
			writer,
			NewHTTPError(http.StatusRequestEntityTooLarge, err.Error(), err),
		)

		return
	}

	// A repeated JSON key can leave a short slice backed by a larger array.
	mapRequest.Hostinfo = mapRequest.Hostinfo.Clone()
	mapRequest.DebugFlags = nil

	ns.recordLastControlAddress(nv, req.RemoteAddr)

	sess := ns.headscale.newMapSession(req.Context(), mapRequest, writer, nv)
	sess.log.Trace().Caller().Msg("a node sending a MapRequest with Noise protocol")

	if !sess.isStreaming() {
		sess.serve()
	} else {
		sess.serveLongPoll()
	}
}

// challengeValueRE matches an ACME DNS-01 TXT value: the unpadded
// base64url SHA-256 of the key authorization (RFC 8555 section 8.4).
var challengeValueRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// SetDNSHandler publishes the TXT record of an ACME DNS-01 challenge for
// `tailscale cert`. The client runs ACME itself and asks the CA to
// validate as soon as this returns, so it only answers 200 once the
// record is visible. The client never asks for removal; [dns.Challenges]
// removes the record later.
func (ns *noiseServer) SetDNSHandler(writer http.ResponseWriter, req *http.Request) {
	challenges := ns.headscale.challenges
	if challenges == nil {
		http.Error(
			writer,
			"HTTPS certificates are not enabled on this headscale server",
			http.StatusNotImplemented,
		)

		return
	}

	var setDNS tailcfg.SetDNSRequest

	err := json.NewDecoder(req.Body).Decode(&setDNS)
	if err != nil {
		httpError(
			writer,
			NewHTTPError(http.StatusBadRequest, "invalid set-dns request", err),
		)

		return
	}

	if rejectUnsupported(writer, setDNS.Version, ns.machineKey, setDNS.NodeKey) {
		return
	}

	nv, ok := ns.headscale.state.GetNodeByNodeKey(setDNS.NodeKey)
	if !ok {
		httpError(writer, NewHTTPError(http.StatusNotFound, "node not found", nil))

		return
	}

	err = machineKeyMismatch(nv, ns.machineKey)
	if err != nil {
		httpError(writer, err)

		return
	}

	name, err := validateSetDNS(setDNS, nv, ns.headscale.cfg)
	if err != nil {
		httpError(writer, err)

		return
	}

	err = challenges.Present(req.Context(), nv.ID().Uint64(), name, setDNS.Value)
	if err != nil {
		switch {
		case errors.Is(err, dns.ErrTooManyChallenges):
			err = NewHTTPError(
				http.StatusTooManyRequests,
				"too many pending certificate challenges, try again later",
				err,
			)
		case errors.Is(err, dns.ErrChallengesClosed):
			err = NewHTTPError(
				http.StatusServiceUnavailable,
				"headscale is shutting down, try again later",
				err,
			)
		case errors.Is(err, dns.ErrChallengeProvider):
			err = NewHTTPError(
				http.StatusBadGateway,
				"DNS provider could not create the record, see the headscale log",
				err,
			)
		default:
			err = NewHTTPError(
				http.StatusGatewayTimeout,
				"DNS record not visible on all nameservers yet, try again",
				err,
			)
		}

		httpError(writer, err)

		return
	}

	log.Debug().
		EmbedObject(nv).
		Str("name", name).
		Msg("ACME challenge ready for validation")

	writer.Header().Set("Content-Type", "application/json")

	// The client fails on an empty body, so the empty response is encoded.
	err = json.NewEncoder(writer).Encode(tailcfg.SetDNSResponse{})
	if err != nil {
		log.Error().Caller().Err(err).Msg("writing set-dns response")
	}
}

// validateSetDNS lets a node publish only the challenge of its own
// certificate name, and returns that name. The Noise endpoint accepts any
// machine key and the client's LocalAPI forwards any name and value, so
// this is what stops a node from writing arbitrary records into the
// operator's zone.
func validateSetDNS(
	req tailcfg.SetDNSRequest,
	nv types.NodeView,
	cfg *types.Config,
) (string, error) {
	if nv.IsExpired() {
		return "", NewHTTPError(http.StatusForbidden, "node is expired", nil)
	}

	domain, ok := nv.CertDomain(cfg)
	if !ok {
		return "", NewHTTPError(http.StatusForbidden, "node has no certificate name", nil)
	}

	if req.Type != "TXT" {
		return "", NewHTTPError(
			http.StatusBadRequest,
			"only TXT records are supported",
			nil,
		)
	}

	// The client sends the name built from CertDomains, so it matches
	// exactly; folding case would let lookalike Unicode letters match.
	name := types.ACMEChallengePrefix + domain
	if req.Name != name {
		return "", NewHTTPError(
			http.StatusForbidden,
			"name is not the ACME challenge of this node's certificate",
			nil,
		)
	}

	if !challengeValueRE.MatchString(req.Value) {
		return "", NewHTTPError(
			http.StatusBadRequest,
			"value is not an ACME DNS-01 challenge",
			nil,
		)
	}

	return name, nil
}

func regErr(err error) *tailcfg.RegisterResponse {
	return &tailcfg.RegisterResponse{Error: err.Error()}
}

// RegistrationHandler handles the actual registration process of a node.
func (ns *noiseServer) RegistrationHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	if req.Method != http.MethodPost {
		httpError(writer, errMethodNotAllowed)

		return
	}

	var registerRequest tailcfg.RegisterRequest

	decodeErr := json.NewDecoder(req.Body).Decode(&registerRequest)
	if decodeErr == nil {
		if registerRequest.Followup != "" {
			// Keep only fields used by logout checks or a refreshed registration.
			var auth *tailcfg.RegisterResponseAuth
			if registerRequest.Auth != nil {
				auth = &tailcfg.RegisterResponseAuth{}
			}

			registerRequest = tailcfg.RegisterRequest{
				Version:  registerRequest.Version,
				NodeKey:  registerRequest.NodeKey,
				Followup: registerRequest.Followup,
				Expiry:   registerRequest.Expiry,
				Auth:     auth,
				Hostinfo: registrationDataFromRequest(
					registerRequest,
					ns.machineKey,
				).Hostinfo,
			}
		}

		if hi := registerRequest.Hostinfo; hi != nil {
			if len(hi.RoutableIPs) > types.MaxRoutableIPs {
				log.Warn().Str(zf.MachineKey, ns.machineKey.ShortString()).
					Int(zf.RoutableIPCount, len(hi.RoutableIPs)).
					Msgf("client announced too many routes, keeping the first %d", types.MaxRoutableIPs)
				hi.RoutableIPs = hi.RoutableIPs[:types.MaxRoutableIPs]
			}

			if hi.NetInfo != nil {
				hi.NetInfo.DERPLatency = nil
			}
		}
	}

	// Reject before a pending registration, a waiting follow-up or the node keeps it.
	if decodeErr == nil {
		decodeErr = types.ValidateHostinfo(registerRequest.Hostinfo)
	}

	// The floor must be enforced before handleRegister: a logout, pre-auth
	// key use or auth-cache write it performs is not undone by a later 400.
	// A failed decode still gets checked against whatever Version it read.
	if rejectUnsupported(
		writer,
		registerRequest.Version,
		ns.machineKey,
		registerRequest.NodeKey,
	) {
		return
	}

	statusCode := http.StatusOK
	registerResponse := func() *tailcfg.RegisterResponse { //nolint:contextcheck
		if decodeErr != nil {
			return regErr(decodeErr)
		}

		// A waiting follow-up must not retain the decoder's excess slice capacity.
		registerRequest.Hostinfo = registerRequest.Hostinfo.Clone()

		resp, err := ns.headscale.handleRegister(
			req.Context(),
			registerRequest,
			ns.machineKey,
		)
		if err != nil {
			// The client only retries, so this is the operator's one sign of a refused node.
			e := log.Warn().Err(err).
				Str(zf.MachineKey, ns.machineKey.ShortString()).
				Str(zf.NodeKey, registerRequest.NodeKey.ShortString())
			if registerRequest.Hostinfo != nil {
				e = e.Str(zf.Hostname, registerRequest.Hostinfo.Hostname)
			}

			e.Msg("registration refused")

			if httpErr, ok := errors.AsType[HTTPError](err); ok {
				// Keep permanent errors in HTTP 200 so controlclient surfaces
				// RegisterResponse.Error; a fault of the server is retried.
				if httpErr.Code >= http.StatusInternalServerError {
					statusCode = httpErr.Code
				}

				if httpErr.Code == http.StatusServiceUnavailable {
					writer.Header().Set("Retry-After", "10")
				}

				return &tailcfg.RegisterResponse{
					Error: httpErr.Msg,
				}
			}

			// The user or the admin can end these; a retry cannot.
			if errors.Is(err, state.ErrNodeKeyInUse) ||
				errors.Is(err, types.ErrHostinfoTooLarge) ||
				errors.Is(err, db.ErrCouldNotAllocateIP) {
				return regErr(err)
			}

			// A fault of the server, whose text can name the database. With HTTP 200
			// the client would show it and end the login; now it tries again.
			statusCode = http.StatusInternalServerError

			return &tailcfg.RegisterResponse{Error: "internal server error"}
		}

		return resp
	}()

	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(statusCode)

	err := json.NewEncoder(writer).Encode(registerResponse)
	if err != nil {
		log.Error().
			Caller().
			Err(err).
			Msg("noise registration handler: failed to encode RegisterResponse")

		return
	}

	// Ensure response is flushed to client
	if flusher, ok := writer.(http.Flusher); ok {
		flusher.Flush()
	}
}

// getAndValidateNode retrieves the node from the in-memory NodeStore using the
// NodeKey and validates that it matches the MachineKey from the Noise session.
// Its 404s end a client's session: clients read a map 404 as removal from the
// tailnet, so a node that still exists must never be answered with one.
func (ns *noiseServer) getAndValidateNode(
	mapRequest tailcfg.MapRequest,
) (types.NodeView, error) {
	nv, ok := ns.headscale.state.GetNodeByNodeKey(mapRequest.NodeKey)
	if !ok {
		return types.NodeView{}, NewHTTPError(http.StatusNotFound, "node not found", nil)
	}

	// Validate that the MachineKey in the Noise session matches the one associated with the NodeKey.
	if ns.machineKey != nv.MachineKey() {
		return types.NodeView{}, NewHTTPError(
			http.StatusNotFound,
			"node key in request does not match the one associated with this machine key",
			nil,
		)
	}

	return nv, nil
}

// recordLastControlAddress stores the outer request's resolved client address
// once the node's keys are validated. Failing to store it must not fail the
// poll.
func (ns *noiseServer) recordLastControlAddress(node types.NodeView, remoteAddr string) {
	addr, ok := parsePeerAddr(remoteAddr)
	if !ok {
		return
	}

	err := ns.headscale.state.SetLastControlAddress(node.ID(), addr)
	if err != nil {
		log.Error().
			Err(err).
			EmbedObject(node).
			Msg("could not persist node control connection address")
	}
}

// tunnels holds the open Noise tunnels. They are hijacked and each runs its
// own HTTP/2 server, which the outer server's Shutdown does not reach, so
// shutdown closes them itself, after the map sessions on them ended.
type tunnels struct {
	mu     sync.Mutex
	closed bool
	open   map[*trackedConn]struct{}

	// running holds the requests in flight on the tunnels; they may write
	// state, so closeAll waits for them.
	running sync.WaitGroup
}

// add tracks c until it closes; false once shutdown closed the tunnels.
func (t *tunnels) add(c net.Conn) (net.Conn, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.closed {
		return nil, false
	}

	if t.open == nil {
		t.open = make(map[*trackedConn]struct{})
	}

	tc := &trackedConn{Conn: c, tunnels: t}
	t.open[tc] = struct{}{}

	return tc, true
}

// handler counts the requests of next as running on the tunnels, and
// refuses new ones once they are closed.
func (t *tunnels) handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.mu.Lock()

		if t.closed {
			t.mu.Unlock()
			http.Error(w, "server shutting down", http.StatusServiceUnavailable)

			return
		}

		t.running.Add(1)
		t.mu.Unlock()

		defer t.running.Done()

		next.ServeHTTP(w, r)
	})
}

// closeAll closes every open tunnel, refuses new ones and new requests, and
// waits until ctx ends for the requests still running.
func (t *tunnels) closeAll(ctx context.Context) {
	t.mu.Lock()
	t.closed = true
	open := t.open
	t.open = nil
	t.mu.Unlock()

	for c := range open {
		_ = c.Conn.Close()
	}

	done := make(chan struct{})

	go func() {
		t.running.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		log.Warn().
			Msg("Noise requests still running at the shutdown deadline; closing state anyway")
	}
}

type trackedConn struct {
	net.Conn

	tunnels *tunnels
}

func (c *trackedConn) Close() error {
	c.tunnels.mu.Lock()
	delete(c.tunnels.open, c)
	c.tunnels.mu.Unlock()

	return c.Conn.Close()
}
