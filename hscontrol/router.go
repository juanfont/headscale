package hscontrol

import (
	"context"
	"crypto/rand"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/metrics"
	apiv0 "github.com/juanfont/headscale/hscontrol/api/headscale/v0"
	apiv1 "github.com/juanfont/headscale/hscontrol/api/v1"
	apiv2 "github.com/juanfont/headscale/hscontrol/api/v2"
	derpServer "github.com/juanfont/headscale/hscontrol/derp/server"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
)

// securityHeaders sets baseline response headers on every HTTP response:
// deny framing (clickjacking), forbid MIME-type sniffing, drop the Referer
// header on outbound navigation. Cheap defense-in-depth for HTML surfaces.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// serveHumaMux dispatches to a Huma mux mounted under the outer chi router.
// Huma registers operations at absolute paths (/api/v1/...), so chi's route
// context must be cleared for the inner mux to re-match against the original URL.
func serveHumaMux(mux http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		mux.ServeHTTP(w, req.WithContext(
			context.WithValue(req.Context(), chi.RouteCtxKey, nil),
		))
	}
}

func (h *Headscale) createRouter(
	legacyAPI, tailscaleAPI, headscaleAPI http.Handler,
) *chi.Mux {
	r := chi.NewRouter()
	r.Use(metrics.Collector(metrics.CollectorOpts{
		Host:  false,
		Proto: true,
		Skip: func(r *http.Request) bool {
			return r.Method == http.MethodOptions
		},
	}))
	r.Use(requestID)

	if h.realIPMiddleware != nil {
		r.Use(h.realIPMiddleware)
	}

	r.Use(middleware.RequestLogger(&zerologRequestLogger{}))
	r.Use(middleware.Recoverer)
	r.Use(securityHeaders)
	// Outermost for /api/v1, so the router's own 404 of the bare path is
	// marked as well.
	// TODO(0.33): remove with /api/v1.
	r.Use(apiv1.DeprecationHeaders)

	// TS2021 accepts both the native client's HTTP POST upgrade and the
	// browser/WASM client's WebSocket GET upgrade; NoiseUpgradeHandler
	// dispatches on the Upgrade header, not the method. Registering GET as
	// well keeps the router from rejecting the WebSocket handshake with 405.
	r.Get(ts2021UpgradePath, h.NoiseUpgradeHandler)
	r.Post(ts2021UpgradePath, h.NoiseUpgradeHandler)

	r.Get("/robots.txt", h.RobotsHandler)
	r.Get("/health", h.HealthHandler)
	r.Get("/ready", h.ReadyHandler)
	r.Get("/version", h.VersionHandler)
	r.Get("/key", h.KeyHandler)

	register, auth := h.authProvider.RegisterHandler, h.authProvider.AuthHandler

	if provider, ok := h.authProvider.(*AuthProviderOIDC); ok {
		register, auth = countOIDCErrors(register), countOIDCErrors(auth)

		r.Get(
			"/oidc/callback",
			countOIDCErrors(provider.OIDCCallbackHandler),
		)
		r.Get(
			"/register/confirm/{auth_id}",
			countOIDCErrors(provider.RegisterConfirmGetHandler),
		)
		r.Post(
			"/register/confirm/{auth_id}",
			countOIDCErrors(provider.RegisterConfirmHandler),
		)
	}

	r.Get("/register/{auth_id}", register)
	r.Get("/auth/{auth_id}", auth)

	r.Get("/apple", h.AppleConfigMessage)
	r.Get("/apple/{platform}", h.ApplePlatformConfig)
	r.Get("/windows", h.WindowsConfigMessage)

	if h.cfg.Node.DeviceApproval {
		r.Get("/admin", h.DeviceApprovalMessage)
	}

	r.Post("/verify", h.VerifyHandler)

	if h.cfg.DERP.Server.Enabled {
		r.HandleFunc(
			"/derp",
			h.DERPServer.DERPHandler,
		)
		r.HandleFunc(
			"/derp/probe",
			derpServer.DERPProbeHandler,
		)
		r.HandleFunc(
			"/derp/latency-check",
			derpServer.DERPProbeHandler,
		)
		r.HandleFunc(
			"/bootstrap-dns",
			derpServer.DERPBootstrapDNSHandler(h.state.DERPMap),
		)
	}

	// Auth is enforced inside each Huma mux per-operation, so the whole API
	// mounts as one handler per version: operations need an API key while the
	// OpenAPI document and docs UI stay public. v1 is the legacy API, frozen
	// and without CORS; v2 is the Tailscale API; headscale/v0 is Headscale's
	// own.
	corsMW := cors(h.cfg.API.CORS.AllowedOrigins)
	limit := apiRateLimit(h.cfg.API.RateLimit)

	r.Route("/api", func(r chi.Router) {
		// TODO(0.33): remove with /api/v1.
		r.With(limit(apiv1.RateLimited)).Handle("/v1/*", serveHumaMux(legacyAPI))
		// After CORS, so a browser can read a 429 and a preflight costs
		// nothing.
		r.With(corsMW, limit(apiv2.RateLimited)).
			Handle("/v2/*", serveHumaMux(tailscaleAPI))
		// The bare path is v0's too, so it answers a v0 problem. The version
		// headers go first: a preflight carries them.
		v0 := r.With(apiv0.VersionHeaders, corsMW, limit(apiv0.RateLimited))
		v0.Handle("/headscale/v0", serveHumaMux(headscaleAPI))
		v0.Handle("/headscale/v0/*", serveHumaMux(headscaleAPI))
	})
	// Ping response endpoint: receives HEAD from clients responding
	// to a [tailcfg.PingRequest]. The unguessable ping ID serves as authentication.
	r.Head("/machine/ping-response", h.PingResponseHandler)

	r.Get("/favicon.ico", FaviconHandler)
	r.Get("/", BlankHandler)

	return r
}

// HTTPHandler returns an [http.Handler] for the [Headscale] control server.
// The handler serves the Tailscale control protocol including the /key
// endpoint and /ts2021 Noise upgrade path.
func (h *Headscale) HTTPHandler() http.Handler {
	return h.createRouter(h.apiHandlers())
}

// SocketHandler returns the [http.Handler] of the unix socket: the three
// APIs, with no TLS and no credential.
func (h *Headscale) SocketHandler() http.Handler {
	return socketHandler(h.apiHandlers())
}

// apiHandlers builds the legacy, the Tailscale and the Headscale API, in
// that order, once per server, so the router and the socket serve the same
// set. Each Huma mux matches its full /api/... paths.
func (h *Headscale) apiHandlers() (http.Handler, http.Handler, http.Handler) {
	h.apisOnce.Do(func() {
		// TODO(0.33): remove with /api/v1.
		h.legacyAPI, _ = apiv1.Handler(apiv1.Backend{
			State:  h.state,
			Change: h.Change,
			Cfg:    h.cfg,
		})

		h.tailscaleAPI, _ = apiv2.Handler(apiv2.Backend{
			State:     h.state,
			Change:    h.Change,
			Cfg:       h.cfg,
			Connected: h.isConnected,
		})

		h.headscaleAPI = apiv0.Handler(apiv0.Backend{
			State:         h.state,
			Change:        h.Change,
			Cfg:           h.cfg,
			Connected:     h.isConnected,
			ConnectedSeen: h.connectedSeen,
		})
	})

	return h.legacyAPI, h.tailscaleAPI, h.headscaleAPI
}

// socketHandler serves the APIs over the unix socket: access to the socket
// is the credential, so WithLocalTrust tells each API to skip its check.
// Everything that is not v2 or v0 goes to the legacy API. v0 gets request
// IDs for its problems and the request log line each names, as on the
// router; the socket has no router to give them.
func socketHandler(legacyAPI, tailscaleAPI, headscaleAPI http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/api/v2/", apiv2.WithLocalTrust(tailscaleAPI))
	// The bare path too: the catch-all would hand it to the legacy API.
	local := requestID(
		middleware.RequestLogger(
			&zerologRequestLogger{},
		)(
			apiv0.WithLocalTrust(headscaleAPI),
		),
	)
	mux.Handle(apiv0.Prefix, local)
	mux.Handle(apiv0.Prefix+"/", local)
	// TODO(0.33): remove with /api/v1.
	mux.Handle("/", apiv1.WithLocalTrust(legacyAPI))

	// Around the mux, so its redirects carry it; it marks /api/v1 paths only,
	// though the catch-all hands every other path to the legacy API.
	// TODO(0.33): remove with /api/v1: return mux.
	return apiv1.DeprecationHeaders(mux)
}

// requestID gives each request an ID the server makes, so the ID in a
// problem names one line of the request log. It is random and short, holds
// no host name, and X-Request-Id from a client is ignored: a client must not
// choose what goes into the log or point at another request's lines.
func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := rand.Text()[:12]
		next.ServeHTTP(
			w,
			r.WithContext(context.WithValue(r.Context(), middleware.RequestIDKey, id)),
		)
	})
}

// [zerologRequestLogger] implements chi's [middleware.LogFormatter]
// to route HTTP request logs through zerolog.
type zerologRequestLogger struct{}

func (z *zerologRequestLogger) NewLogEntry(
	r *http.Request,
) middleware.LogEntry {
	return &zerologLogEntry{
		method:    clipForLog(r.Method),
		path:      clipForLog(types.HideSecrets(r.URL.Path)),
		proto:     r.Proto,
		remote:    r.RemoteAddr,
		requestID: middleware.GetReqID(r.Context()),
	}
}

type zerologLogEntry struct {
	method    string
	path      string
	proto     string
	remote    string
	requestID string
}

func (e *zerologLogEntry) Write(
	status, bytes int,
	header http.Header,
	elapsed time.Duration,
	extra any,
) {
	log.Info().
		Str("method", e.method).
		Str("path", e.path).
		Str("proto", e.proto).
		Str("remote", e.remote).
		Str(zf.RequestID, e.requestID).
		Int("status", status).
		Int("bytes", bytes).
		Dur("elapsed", elapsed).
		Msg("http request")
}

func (e *zerologLogEntry) Panic(
	v any,
	stack []byte,
) {
	log.Error().
		Interface("panic", v).
		Bytes("stack", stack).
		Msg("http handler panic")
}
