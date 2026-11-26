package hscontrol

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/cenkalti/backoff/v5"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/metrics"
	apiv0 "github.com/juanfont/headscale/hscontrol/api/headscale/v0"
	apiv1 "github.com/juanfont/headscale/hscontrol/api/v1"
	apiv2 "github.com/juanfont/headscale/hscontrol/api/v2"
	"github.com/juanfont/headscale/hscontrol/capver"
	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/derp"
	derpServer "github.com/juanfont/headscale/hscontrol/derp/server"
	"github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/mapper"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/juanfont/headscale/hscontrol/util/zlog"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/mholt/acmez/v3/acme"
	"github.com/pkg/profile"
	"github.com/rs/zerolog/log"
	"github.com/sasha-s/go-deadlock"
	"golang.org/x/sync/errgroup"
	"tailscale.com/envknob"
	"tailscale.com/net/memnet"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

var (
	errSTUNAddressNotSet                   = errors.New("STUN address not set")
	errTLSCertificateNotValidNow           = errors.New("TLS certificate is not valid now")
	errUnsupportedLetsEncryptChallengeType = errors.New(
		"unknown value for Lets Encrypt challenge type",
	)
	errEmptyInitialDERPMap = errors.New(
		"initial DERPMap is empty, Headscale requires at least one entry",
	)
)

var (
	debugDeadlock        = envknob.Bool("HEADSCALE_DEBUG_DEADLOCK")
	debugDeadlockTimeout = envknob.RegisterDuration("HEADSCALE_DEBUG_DEADLOCK_TIMEOUT")
)

func init() {
	deadlock.Opts.Disable = !debugDeadlock
	if debugDeadlock {
		deadlock.Opts.DeadlockTimeout = debugDeadlockTimeout()
		deadlock.Opts.PrintAllCurrentGoroutines = true
	}
}

const (
	updateInterval     = 5 * time.Second
	privateKeyFileMode = 0o600
	headscaleDirPerm   = 0o700
)

// Headscale represents the base app of the service.
type Headscale struct {
	cfg             *types.Config
	state           *state.State
	noisePrivateKey *key.MachinePrivate
	ephemeralGC     *db.EphemeralGarbageCollector

	// The three APIs, built once and shared by the TCP router and the unix
	// socket: /api/v1 is the legacy API, /api/v2 the Tailscale API and
	// /api/headscale/v0 Headscale's own.
	apisOnce      sync.Once
	connectedSeen func() time.Time // nil is the wall clock; set only by tests
	// TODO(0.33): remove with /api/v1: legacyAPI.
	legacyAPI, tailscaleAPI, headscaleAPI http.Handler

	DERPServer *derpServer.DERPServer

	// realIPMiddleware is nil when cfg.TrustedProxies is empty; the
	// router skips the mount and r.RemoteAddr stays as the TCP peer.
	realIPMiddleware func(http.Handler) http.Handler

	// challenges is nil unless dns.certificates is enabled.
	challenges *dns.Challenges

	// Things that generate changes
	extraRecordMan *dns.ExtraRecordsMan
	authProvider   AuthProvider
	mapBatcher     *mapper.Batcher

	// One per long-poll session, held through its Disconnect cleanup, so
	// shutdown can close state after waiting on it.
	clientStreamsOpen sync.WaitGroup
}

var (
	profilingEnabled = envknob.Bool("HEADSCALE_DEBUG_PROFILING_ENABLED")
	profilingPath    = envknob.String("HEADSCALE_DEBUG_PROFILING_PATH")
	dumpConfig       = envknob.Bool("HEADSCALE_DEBUG_DUMP_CONFIG")
)

// NewHeadscale logs cfg's advisories, validates it and builds the server.
// An invalid cfg is returned as Validate's error before anything is read
// or written.
func NewHeadscale(cfg *types.Config) (*Headscale, error) {
	// First: an advisory can explain the error.
	for _, w := range config.Warnings(cfg) {
		log.Warn().Msg(w)
	}

	err := config.Validate(cfg)
	if err != nil {
		return nil, err
	}

	if profilingEnabled {
		runtime.SetBlockProfileRate(1)
	}

	// Unreadable is a config error, not an unavailable provider: it stops
	// startup, before anything is written, whatever
	// only_start_if_oidc_is_available says.
	var oidcClientSecret string
	if cfg.OIDC.Issuer != "" {
		oidcClientSecret, err = types.ResolveSecret("oidc.client_secret", string(cfg.OIDC.ClientSecret))
		if err != nil {
			return nil, err
		}
	}

	noisePrivateKey, err := readOrCreatePrivateKey(cfg.AbsPath(cfg.Noise.PrivateKeyPath))
	if err != nil {
		return nil, fmt.Errorf("reading or creating Noise protocol private key: %w", err)
	}

	provider := cfg.DNSConfig.Challenge.Provider
	if provider == nil && cfg.DNSConfig.Challenge.ProviderName() != "" {
		provider, err = cfg.DNSConfig.Challenge.NewProvider(types.ResolveSecret)
		if err != nil {
			return nil, fmt.Errorf("building dns.challenge.provider: %w", err)
		}
	}

	// Only node certificates let a client pick what is published; a record
	// shared by headscale's own certificate alone is harmless.
	if iso, ok := provider.(dns.Isolator); ok && cfg.DNSConfig.Certificates.Enabled {
		err = iso.CheckIsolation()
		if err != nil {
			// A Go-only provider may have no name.
			name := cmp.Or(cfg.DNSConfig.Challenge.ProviderName(), fmt.Sprintf("%T", provider))

			return nil, fmt.Errorf("%w for %s: %w", dns.ErrProviderConfig, name, err)
		}
	}

	cfg.StartDNS(provider)

	s, err := state.NewState(cfg)
	if err != nil {
		return nil, fmt.Errorf("init state: %w", err)
	}

	app := Headscale{
		cfg:               cfg,
		noisePrivateKey:   noisePrivateKey,
		clientStreamsOpen: sync.WaitGroup{},
		state:             s,
	}

	if cfg.DNSConfig.Certificates.Enabled {
		app.challenges = dns.NewChallenges(
			provider,
			cfg.DNSConfig.CertificateZone(),
			cfg.DNSConfig.Challenge.ResolverAddrs(),
			cfg.DNSConfig.Challenge.PropagationTimeout,
		)
	}

	if len(cfg.TrustedProxies) > 0 {
		app.realIPMiddleware, err = trustedProxyRealIP(cfg.TrustedProxies)
		if err != nil {
			return nil, fmt.Errorf("building trusted_proxies middleware: %w", err)
		}
	}

	// Initialize ephemeral garbage collector
	ephemeralGC := db.NewEphemeralGarbageCollector(func(ni types.NodeID) {
		node, ok := app.state.GetNodeByID(ni)
		if !ok {
			// A delete that raced this timer already did its job.
			log.Debug().Caller().Uint64("node.id", ni.Uint64()).Msg("ephemeral node already deleted, skipping garbage collection")

			return
		}

		// Schedule and Cancel run outside the session transition, so a
		// disconnecting session can arm a timer after a reconnect already
		// cancelled it. The session count is authoritative; a stale timer
		// is dropped and the next disconnect arms a fresh one. Not Online():
		// an expired node keeps polling while offline.
		// ponytail: a Connect between this check and DeleteNode still loses
		// the node; only reachable after a full inactivity timeout. Needs a
		// delete-if-idle in State if that edge matters.
		if node.ActiveSessions() > 0 {
			log.Debug().Caller().EmbedObject(node).Msg("ephemeral node has a live session, skipping garbage collection")

			return
		}

		// A user claiming a tagged node can clear its ephemeral flag after
		// the timer is armed.
		if !node.IsEphemeral() {
			log.Debug().Caller().EmbedObject(node).
				Msg("node is no longer ephemeral, skipping garbage collection")

			return
		}

		changes, err := app.state.DeleteNode(node)
		app.Change(changes...)

		if err != nil {
			log.Error().Err(err).EmbedObject(node).Msg("ephemeral node deletion failed")
			return
		}

		log.Debug().Caller().EmbedObject(node).Msg("ephemeral node deleted because garbage collection timeout reached")
	})
	app.ephemeralGC = ephemeralGC

	var authProvider AuthProvider

	authProvider = NewAuthProviderWeb(cfg.ServerURL)
	if cfg.OIDC.Issuer != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		oidcProvider, err := NewAuthProviderOIDC(
			ctx,
			&app,
			cfg.ServerURL,
			&cfg.OIDC,
			oidcClientSecret,
		)
		if err != nil {
			if cfg.OIDC.OnlyStartIfOIDCIsAvailable {
				return nil, err
			} else {
				log.Warn().Err(err).Msg("failed to set up OIDC provider, falling back to CLI based authentication")
			}
		} else {
			authProvider = oidcProvider
		}
	}

	app.authProvider = authProvider

	if cfg.DERP.Server.Enabled {
		derpServerKey, err := readOrCreatePrivateKey(cfg.AbsPath(cfg.DERP.Server.PrivateKeyPath))
		if err != nil {
			return nil, fmt.Errorf("reading or creating DERP server private key: %w", err)
		}

		if derpServerKey.Equal(*noisePrivateKey) {
			return nil, config.ErrSameKey
		}

		if cfg.DERP.Server.VerifyClients {
			t := http.DefaultTransport.(*http.Transport) //nolint:forcetypeassert
			t.RegisterProtocol(
				derpServer.DerpVerifyScheme,
				derpServer.NewDERPVerifyTransport(app.handleVerifyRequest),
			)
		}

		embeddedDERPServer, err := derpServer.NewDERPServer(
			cfg.ServerURL,
			key.NodePrivate(*derpServerKey),
			&cfg.DERP,
		)
		if err != nil {
			return nil, err
		}

		app.DERPServer = embeddedDERPServer
	}

	return &app, nil
}

// Redirect to our TLS url.
func (h *Headscale) redirect(w http.ResponseWriter, req *http.Request) {
	target := h.cfg.ServerURL + req.URL.RequestURI()
	http.Redirect(w, req, target, http.StatusFound) //nolint:gosec // G710: target prefixed by trusted ServerURL
}

// watchPolicyFile reloads a policy file when it is saved, so it is in force
// without a signal; one the server refuses leaves the last valid policy,
// and GET /health says so.
func (h *Headscale) watchPolicyFile(ctx context.Context) error {
	if h.cfg.Policy.Mode != types.PolicyModeFile || h.cfg.Policy.Path == "" {
		return nil
	}

	err := util.WatchFile(ctx, h.cfg.AbsPath(h.cfg.Policy.Path), []byte(h.state.Policy().Data), h.reloadPolicyFile)
	if err != nil {
		return fmt.Errorf("watching the policy file: %w", err)
	}

	// A refused file may have been refused because of the users: read it
	// again when they change.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-h.state.PolicyFileRetry():
				h.reloadPolicyFile() //nolint:contextcheck // the policy store has a deadline of its own, under the policy lock
			}
		}
	}()

	return nil
}

// reloadPolicyFile installs the policy file after it changed.
func (h *Headscale) reloadPolicyFile() {
	changes, err := h.state.ReloadPolicy()
	h.Change(changes...)

	if err != nil {
		log.Error().Err(err).Msg("the policy file changed and is refused; the last valid policy stays in force")

		return
	}

	log.Info().Msg("the policy file changed and is in force")
}

func (h *Headscale) scheduledTasks(ctx context.Context) {
	expireTicker := time.NewTicker(updateInterval)
	defer expireTicker.Stop()

	lastExpiryCheck := time.Unix(0, 0)

	var refreshes sync.WaitGroup
	defer refreshes.Wait()

	if h.cfg.DERP.AutoUpdate && h.cfg.DERP.UpdateFrequency != 0 {
		// A refresh retries for minutes when a source is unreachable; the
		// tasks below must not wait for it.
		refreshes.Go(func() { h.refreshDERPMap(ctx) })
	}

	if h.cfg.AutoUpdate.CheckVersions {
		refreshes.Go(func() { h.refreshClientVersions(ctx) })
	}

	var extraRecordsUpdate <-chan []tailcfg.DNSRecord
	if h.extraRecordMan != nil {
		extraRecordsUpdate = h.extraRecordMan.UpdateCh()
	}

	var (
		haProber     *state.HAHealthProber
		haHealthChan <-chan time.Time
	)
	if h.cfg.Node.Routes.HA.ProbeInterval > 0 {
		haProber = state.NewHAHealthProber(
			h.state,
			h.cfg.Node.Routes.HA,
			h.cfg.ServerURL,
			h.mapBatcher.IsConnected,
		)

		haTicker := time.NewTicker(h.cfg.Node.Routes.HA.ProbeInterval)
		defer haTicker.Stop()

		haHealthChan = haTicker.C

		log.Info().
			Dur("interval", h.cfg.Node.Routes.HA.ProbeInterval).
			Dur("timeout", h.cfg.Node.Routes.HA.ProbeTimeout).
			Msg("HA subnet router health probing enabled")
	}

	var revokedKeyGCChan <-chan time.Time

	if h.cfg.Credentials.RevokedRetention > 0 {
		revokedKeyTicker := time.NewTicker(time.Hour)
		defer revokedKeyTicker.Stop()

		revokedKeyGCChan = revokedKeyTicker.C
	}

	// OAuth access tokens are short-lived (1h) and re-minted on demand; reap
	// expired rows hourly so the table stays bounded.
	accessTokenTicker := time.NewTicker(time.Hour)
	defer accessTokenTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Info().Caller().Msg("scheduled task worker is shutting down.")
			return

		case <-revokedKeyGCChan:
			cutoff := time.Now().Add(-h.cfg.Credentials.RevokedRetention)

			reaped, err := h.state.DestroyRevokedCredentialsBefore(cutoff)
			if err != nil {
				log.Error().Err(err).Msg("removing revoked credentials")
			} else if reaped > 0 {
				log.Info().Int64("count", reaped).Msg("removed revoked credentials")
			}

		case <-accessTokenTicker.C:
			reaped, err := h.state.DeleteExpiredAccessTokens(time.Now())
			if err != nil {
				log.Error().Err(err).Msg("reaping expired oauth access tokens")
			} else if reaped > 0 {
				log.Debug().Int64("count", reaped).Msg("reaped expired oauth access tokens")
			}

		case <-expireTicker.C:
			var (
				expiredNodeChanges []change.Change
				changed            bool
			)

			lastExpiryCheck, expiredNodeChanges, changed = h.state.ExpireExpiredNodes(lastExpiryCheck)

			if c := h.state.CatchUpPolicyUsers(); !c.IsEmpty() {
				h.Change(c)
			}

			if changed {
				log.Trace().Interface("changes", expiredNodeChanges).Msgf("expiring nodes")

				// Send the changes directly since they're already in the new format
				for _, nodeChange := range expiredNodeChanges {
					h.Change(nodeChange)
				}
			}

		case records, ok := <-extraRecordsUpdate:
			if !ok {
				continue
			}

			h.cfg.SetExtraRecords(records)
			h.state.WarnNodesHoldingExtraRecords()

			h.Change(change.ExtraRecords())

		case <-haHealthChan:
			haProber.ProbeOnce(ctx, h.Change)
		}
	}
}

// clientVersionsInterval is how often the newest Tailscale clients are read.
const clientVersionsInterval = 6 * time.Hour

// refreshClientVersions reads the newest stable Tailscale clients now and
// every clientVersionsInterval until ctx ends. A failed read keeps the last
// list.
func (h *Headscale) refreshClientVersions(ctx context.Context) {
	client := &http.Client{Timeout: time.Minute}

	ticker := time.NewTicker(clientVersionsInterval)
	defer ticker.Stop()

	for {
		v, err := state.FetchClientVersions(ctx, client, state.ClientVersionsURL)
		if err != nil {
			log.Warn().Err(err).Msg("reading the newest Tailscale client versions")
		} else {
			h.state.SetClientVersions(v)
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// refreshDERPMap reloads the DERP map every derp.update_frequency until
// ctx ends.
func (h *Headscale) refreshDERPMap(ctx context.Context) {
	ticker := time.NewTicker(h.cfg.DERP.UpdateFrequency)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		// select picks either when both are ready; Serve waits for this
		// goroutine, so a cancelled refresh must not start another fetch.
		if ctx.Err() != nil {
			return
		}

		log.Info().Msg("fetching DERPMap updates")

		derpMap, err := backoff.Retry(ctx, func() (*tailcfg.DERPMap, error) {
			derpMap, err := derp.GetDERPMap(ctx, h.cfg.DERP, h.cfg.DERPShuffleSeed())
			if err != nil {
				return nil, err
			}

			if h.cfg.DERP.Server.Enabled && h.cfg.DERP.Server.AutomaticallyAddEmbeddedDerpRegion {
				region, err := h.DERPServer.GenerateRegion() //nolint:contextcheck // only a debug DNS lookup uses a context
				if err != nil {
					return nil, fmt.Errorf("generating embedded DERP region: %w", err)
				}

				derpMap.Regions[region.RegionID] = &region
			}

			return derpMap, nil
		}, backoff.WithBackOff(backoff.NewExponentialBackOff()))
		if err != nil {
			log.Error().Err(err).Msg("failed to build new DERPMap, retrying later")
			continue
		}

		h.state.SetDERPMap(derpMap)

		h.Change(change.DERPMap())
	}
}

// ensureUnixSocketIsAbsent will check if the given path for headscales unix socket is clear
// and will remove it if it is not.
func (h *Headscale) ensureUnixSocketIsAbsent() error {
	// File does not exist, all fine
	if _, err := os.Stat(h.cfg.UnixSocket); errors.Is(err, os.ErrNotExist) { //nolint:noinlineerr
		return nil
	}

	return os.Remove(h.cfg.UnixSocket)
}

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

func (h *Headscale) createRouter(legacyAPI, tailscaleAPI, headscaleAPI http.Handler) *chi.Mux {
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
	r.Get("/version", h.VersionHandler)
	r.Get("/key", h.KeyHandler)
	r.Get("/register/{auth_id}", h.authProvider.RegisterHandler)
	r.Get("/auth/{auth_id}", h.authProvider.AuthHandler)

	if provider, ok := h.authProvider.(*AuthProviderOIDC); ok {
		r.Get("/oidc/callback", provider.OIDCCallbackHandler)
		r.Get("/register/confirm/{auth_id}", provider.RegisterConfirmGetHandler)
		r.Post("/register/confirm/{auth_id}", provider.RegisterConfirmHandler)
	}

	r.Get("/apple", h.AppleConfigMessage)
	r.Get("/apple/{platform}", h.ApplePlatformConfig)
	r.Get("/windows", h.WindowsConfigMessage)

	r.Post("/verify", h.VerifyHandler)

	if h.cfg.DERP.Server.Enabled {
		r.HandleFunc("/derp", h.DERPServer.DERPHandler)
		r.HandleFunc("/derp/probe", derpServer.DERPProbeHandler)
		r.HandleFunc("/derp/latency-check", derpServer.DERPProbeHandler)
		r.HandleFunc("/bootstrap-dns", derpServer.DERPBootstrapDNSHandler(h.state.DERPMap))
	}

	// Auth is enforced inside each Huma mux per-operation, so the whole API
	// mounts as one handler per version: operations need an API key while the
	// OpenAPI document and docs UI stay public. v1 is the legacy API, frozen
	// and without CORS; v2 is the Tailscale API; headscale/v0 is Headscale's
	// own.
	corsMW := cors(h.cfg.API.CORS.AllowedOrigins)

	r.Route("/api", func(r chi.Router) {
		// TODO(0.33): remove with /api/v1.
		r.Handle("/v1/*", serveHumaMux(legacyAPI))
		r.With(corsMW).Handle("/v2/*", serveHumaMux(tailscaleAPI))
		// The bare path is v0's too, so it answers a v0 problem. The version
		// headers go first: a preflight carries them.
		v0 := r.With(apiv0.VersionHeaders, corsMW)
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

// Serve launches the HTTP servers that run Headscale and its API. It shuts
// down gracefully when ctx is cancelled or any of its components fails, and
// returns that component's error.
//
//nolint:gocyclo // complex server startup function
func (h *Headscale) Serve(ctx context.Context) error {
	var err error

	capver.CanOldCodeBeCleanedUp()

	if profilingEnabled {
		if profilingPath != "" {
			err = os.MkdirAll(profilingPath, os.ModePerm)
			if err != nil {
				return fmt.Errorf("creating profiling directory: %w", err)
			}

			defer profile.Start(profile.ProfilePath(profilingPath)).Stop()
		} else {
			defer profile.Start().Stop()
		}
	}

	if dumpConfig {
		out, err := config.Marshal(h.cfg, ".yaml")
		if err != nil {
			return fmt.Errorf("dumping config: %w", err)
		}

		_, _ = os.Stdout.Write(out)
	}

	versionInfo := types.GetVersionInfo()
	log.Info().Str("version", versionInfo.Version).Str("commit", versionInfo.Commit).Msg("starting headscale")
	log.Info().
		Str("minimum_version", capver.TailscaleVersion(capver.MinSupportedCapabilityVersion)).
		Msg("Clients with a lower minimum version will be rejected")

	// The cancel stops what already started when Serve returns early.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	errorGroup, ctx := errgroup.WithContext(ctx)

	h.mapBatcher = mapper.NewBatcherAndMapper(h.cfg, h.state)

	h.mapBatcher.Start()
	defer h.mapBatcher.Close()

	// The scheduled tasks log, feed the batcher and touch the state: they end
	// before the batcher closes and before Serve returns, on every path.
	var tasks sync.WaitGroup

	defer func() {
		cancel()
		tasks.Wait()
	}()

	if h.cfg.DERP.Server.Enabled {
		// When embedded DERP is enabled we always need a STUN server
		if h.cfg.DERP.Server.STUNAddr == "" {
			return errSTUNAddressNotSet
		}

		stunServer, err := h.DERPServer.ListenSTUN(ctx)
		if err != nil {
			return err
		}

		errorGroup.Go(stunServer.Serve)
	}

	// Start on the sources that loaded; only a map with no region at all,
	// after the embedded region and the policy's derpMap, is fatal.
	derpMap, derpErr := derp.GetDERPMap(ctx, h.cfg.DERP, h.cfg.DERPShuffleSeed())
	if derpErr != nil {
		log.Warn().Err(derpErr).Msg("skipping DERP map sources that failed to load")
	}

	if h.cfg.DERP.Server.Enabled && h.cfg.DERP.Server.AutomaticallyAddEmbeddedDerpRegion {
		region, err := h.DERPServer.GenerateRegion() //nolint:contextcheck // only a debug DNS lookup uses a context
		if err != nil {
			return fmt.Errorf("generating embedded DERP region: %w", err)
		}

		derpMap.Regions[region.RegionID] = &region
	}

	h.state.SetDERPMap(derpMap)

	if h.state.DERPMap().Regions().Len() == 0 {
		return errors.Join(errEmptyInitialDERPMap, derpErr)
	}

	// Start ephemeral node garbage collector and schedule all nodes
	// that are already in the database and ephemeral. If they are still
	// around between restarts, they will reconnect and the GC will
	// be cancelled.
	go h.ephemeralGC.Start()

	ephmNodes := h.state.ListEphemeralNodes()
	for _, node := range ephmNodes.All() {
		h.ephemeralGC.Schedule(node.ID(), h.cfg.Node.Ephemeral.InactivityTimeout)
	}

	if h.cfg.DNSConfig.ExtraRecordsPath != "" {
		h.extraRecordMan, err = dns.NewExtraRecordsManager(h.cfg.DNSConfig.ExtraRecordsPath)
		if err != nil {
			return fmt.Errorf("setting up extrarecord manager: %w", err)
		}

		h.cfg.SetExtraRecords(h.extraRecordMan.Records())

		// Deferred before Close, so it waits for Run to see Close.
		var watcher sync.WaitGroup
		defer watcher.Wait()

		watcher.Go(h.extraRecordMan.Run) //nolint:contextcheck // stopped by Close
		defer h.extraRecordMan.Close()
	}

	// Covers the records from the config too.
	h.state.WarnNodesHoldingExtraRecords()

	err = h.watchPolicyFile(ctx)
	if err != nil {
		return err
	}

	// Start all scheduled tasks, e.g. expiring nodes, derp updates and
	// records updates
	tasks.Go(func() { h.scheduledTasks(ctx) })

	//
	//
	// Set up LOCAL listeners
	//

	err = h.ensureUnixSocketIsAbsent()
	if err != nil {
		return fmt.Errorf("removing old socket file: %w", err)
	}

	socketDir := filepath.Dir(h.cfg.UnixSocket)

	err = util.EnsureDir(socketDir)
	if err != nil {
		return fmt.Errorf("setting up unix socket: %w", err)
	}

	socketListener, err := new(net.ListenConfig).Listen(ctx, "unix", h.cfg.UnixSocket)
	if err != nil {
		return fmt.Errorf("setting up socket: %w", err)
	}

	// Change socket permissions
	if err := os.Chmod(h.cfg.UnixSocket, fs.FileMode(h.cfg.UnixSocketPermission)); err != nil { //nolint:noinlineerr
		return fmt.Errorf("changing socket permission: %w", err)
	}

	// One instance of each API serves both the unix socket and the remote
	// router.
	legacyAPI, tailscaleAPI, headscaleAPI := h.apiHandlers() //nolint:contextcheck // builds handlers; each request brings its context

	socketServer := &http.Server{
		Handler:     socketHandler(legacyAPI, tailscaleAPI, headscaleAPI),
		ReadTimeout: types.HTTPTimeout,
	}

	errorGroup.Go(serveHTTP(socketServer, socketListener))

	//
	//
	// Set up REMOTE listeners
	//

	tlsBundle, err := h.getTLSSettings(ctx)
	if err != nil {
		return fmt.Errorf("configuring TLS settings: %w", err)
	}

	tlsConfig := tlsBundle.Config

	//
	//
	// HTTP setup
	//
	// This is the regular router that we expose
	// over our main Addr
	router := h.createRouter(legacyAPI, tailscaleAPI, headscaleAPI)

	httpServer := &http.Server{
		Addr:        string(h.cfg.Addr),
		Handler:     router,
		ReadTimeout: types.HTTPTimeout,

		// Long polling should not have any timeout, this is overridden
		// further down the chain
		WriteTimeout: types.HTTPTimeout,
	}

	var httpListener net.Listener

	if tlsConfig != nil {
		httpServer.TLSConfig = tlsConfig
		httpListener, err = tls.Listen("tcp", string(h.cfg.Addr), tlsConfig)
	} else {
		httpListener, err = new(net.ListenConfig).Listen(ctx, "tcp", string(h.cfg.Addr))
	}

	if err != nil {
		return &types.ListenerBindError{
			Listener: "main HTTP",
			YAMLKey:  "listen_addr",
			Addr:     string(h.cfg.Addr),
			Err:      err,
		}
	}

	errorGroup.Go(serveHTTP(httpServer, httpListener))

	log.Info().
		Msgf("listening and serving HTTP on: %s", h.cfg.Addr)

	var (
		insecureTLSServer   *http.Server
		insecureTLSListener net.Listener
	)

	if addr := derpServer.DebugInsecureTLSListenAddr(); addr != "" {
		insecureTLSConfig, err := selfSignedTLSConfig()
		if err != nil {
			return fmt.Errorf("creating self-signed TLS certificate: %w", err)
		}

		insecureTLSListener, err = tls.Listen("tcp", addr, insecureTLSConfig)
		if err != nil {
			return &types.ListenerBindError{
				Listener: "insecure TLS",
				YAMLKey:  "HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR",
				Addr:     addr,
				Err:      err,
			}
		}

		insecureTLSServer = &http.Server{
			Handler:      router,
			ReadTimeout:  types.HTTPTimeout,
			WriteTimeout: types.HTTPTimeout,
		}

		errorGroup.Go(serveHTTP(insecureTLSServer, insecureTLSListener))

		log.Warn().
			Str("addr", addr).
			Msg("serving TLS with a self-signed certificate (HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR); for tests only")
	}

	if tlsBundle.ACMEServer != nil {
		log.Info().Msgf(
			"listening and serving ACME HTTP-01 challenge on: %s",
			tlsBundle.ACMEListener.Addr())
		errorGroup.Go(func() error {
			err := tlsBundle.ACMEServer.Serve(tlsBundle.ACMEListener)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("ACME HTTP-01 challenge listener: %w", err)
			}

			return nil
		})
	}

	if tlsBundle.Manage != nil {
		err := tlsBundle.Manage(ctx)
		if err != nil {
			return fmt.Errorf("managing TLS certificate: %w", err)
		}
	}

	// Only start debug/metrics server if address is configured
	var debugHTTPServer *http.Server

	var debugHTTPListener net.Listener

	if h.cfg.MetricsAddr != "" {
		debugHTTPListener, err = (&net.ListenConfig{}).Listen(ctx, "tcp", string(h.cfg.MetricsAddr))
		if err != nil {
			return &types.ListenerBindError{
				Listener: "metrics",
				YAMLKey:  "metrics_listen_addr",
				Addr:     string(h.cfg.MetricsAddr),
				Err:      err,
			}
		}

		debugHTTPServer = h.debugHTTPServer()

		errorGroup.Go(serveHTTP(debugHTTPServer, debugHTTPListener))

		log.Info().
			Msgf("listening and serving debug and metrics on: %s", h.cfg.MetricsAddr)
	} else {
		log.Info().Msg("metrics server disabled (metrics_listen_addr is empty)")
	}

	var tailsqlCancel context.CancelFunc

	if h.cfg.TailSQL.Enabled {
		// Embedded nodes reach control in memory: no port, and no TLS or
		// proxy between them and the server. Noise encrypts the stream.
		var controlNet memnet.Network

		controlLn, err := controlNet.Listen("tcp", embeddedControlAddr)
		if err != nil {
			return fmt.Errorf("embedded control listener: %w", err)
		}

		errorGroup.Go(func() error { return httpServer.Serve(controlLn) })

		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == embeddedControlAddr {
				return controlNet.Dial(ctx, network, addr)
			}

			return new(net.Dialer).DialContext(ctx, network, addr)
		}

		var tailsqlCtx context.Context

		tailsqlCtx, tailsqlCancel = context.WithCancel(ctx)

		errorGroup.Go(func() error {
			err := runTailSQLService(tailsqlCtx, h.state, dial, "http://"+embeddedControlAddr, h.cfg.AbsPath(h.cfg.TailSQL.StateDir), h.cfg.SQLitePath())
			if err != nil {
				log.Error().Err(err).Msg("tailsql stopped")
			}

			return nil
		})
	}

	// Stop signals belong to the caller, which cancels ctx; SIGHUP reloads.
	sighup := make(chan os.Signal, 1)

	signal.Notify(sighup, syscall.SIGHUP)
	defer signal.Stop(sighup)

	errorGroup.Go(func() error {
		for {
			select {
			case sig := <-sighup:
				log.Info().
					Str("signal", sig.String()).
					Msg("Received SIGHUP")

				if tlsBundle.Reload != nil {
					err := tlsBundle.Reload()
					if err != nil {
						log.Error().Err(err).Msg("reloading TLS certificate failed, still serving the previous one")
					}
				}

				if h.cfg.Policy.IsEmpty() {
					continue
				}

				log.Info().Msg("Reloading ACL policy")

				changes, err := h.state.ReloadPolicy() //nolint:contextcheck // the policy store has a deadline of its own, under the policy lock
				h.Change(changes...)

				if err != nil {
					log.Error().Err(err).Msgf("reloading policy")
					continue
				}

			case <-ctx.Done():
				info := func(msg string) { log.Info().Msg(msg) }

				log.Info().
					Str("reason", context.Cause(ctx).Error()).
					Msg("shutting down gracefully")

				h.ephemeralGC.Close()

				// Before the shutdown clock starts: the servers' grace period
				// is theirs alone.
				info("waiting for scheduled tasks")
				tasks.Wait()

				// Gracefully shut down servers
				shutdownCtx, cancel := context.WithTimeout(
					context.WithoutCancel(ctx),
					types.HTTPShutdownTimeout,
				)
				defer cancel()

				if debugHTTPServer != nil {
					info("shutting down debug http server")

					err := debugHTTPServer.Shutdown(shutdownCtx)
					if err != nil {
						log.Error().Err(err).Msg("failed to shutdown prometheus http")
					}
				}

				info("shutting down main http server")

				err := httpServer.Shutdown(shutdownCtx)
				if err != nil {
					log.Error().Err(err).Msg("failed to shutdown http")
				}

				if insecureTLSServer != nil {
					info("shutting down insecure TLS server")

					err := insecureTLSServer.Shutdown(shutdownCtx)
					if err != nil {
						log.Error().Err(err).Msg("failed to shutdown insecure TLS server")
					}
				}

				if tlsBundle.ACMEServer != nil {
					info("shutting down ACME HTTP-01 challenge server")

					err := tlsBundle.ACMEServer.Shutdown(shutdownCtx)
					if err != nil {
						log.Error().Err(err).Msg("failed to shutdown ACME HTTP-01 server")
					}

					tlsBundle.ACMEListener.Close()
				}

				if tlsBundle.Stop != nil {
					tlsBundle.Stop()
				}

				if h.challenges != nil {
					info("removing pending ACME challenge records")
					h.challenges.Close() //nolint:contextcheck // each delete has its own bounded context
				}

				info("closing batcher")
				h.mapBatcher.Close()

				info("waiting for netmap stream to close")
				h.clientStreamsOpen.Wait()

				info("shutting down api server (socket)")

				if err := socketServer.Shutdown(shutdownCtx); err != nil { //nolint:noinlineerr
					log.Error().Err(err).Msg("failed to shutdown socket server")
				}

				if tailsqlCancel != nil {
					info("shutting down tailsql")
					tailsqlCancel()
				}

				// Close network listeners
				info("closing network listeners")

				if debugHTTPListener != nil {
					debugHTTPListener.Close()
				}

				httpListener.Close()

				if insecureTLSListener != nil {
					insecureTLSListener.Close()
				}

				// Stop listening (and unlink the socket if unix type):
				info("closing socket listener")
				socketListener.Close()

				// The OIDC state cache runs its own TTL sweeper goroutine.
				if p, ok := h.authProvider.(*AuthProviderOIDC); ok {
					p.authCache.Close()
				}

				// Close state connections
				info("closing state and database")

				err = h.state.Close()
				if err != nil {
					log.Error().Err(err).Msg("failed to close state")
				}

				log.Info().
					Msg("Headscale stopped")

				return nil
			}
		}
	})

	return errorGroup.Wait()
}

// serveHTTP treats a graceful Shutdown as success so only a real failure
// cancels the group.
func serveHTTP(srv *http.Server, l net.Listener) func() error {
	return func() error {
		err := srv.Serve(l)
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}

		return err
	}
}

// tlsBundle carries the TLS settings produced by getTLSSettings. When
// HTTP-01 ACME is configured, ACMEServer and ACMEListener are populated
// so the caller can register the challenge listener with the errgroup
// and wire it into the shutdown path. Otherwise both are nil.
type tlsBundle struct {
	Config       *tls.Config
	ACMEServer   *http.Server
	ACMEListener net.Listener

	// Manage starts obtaining and renewing the certificate. It must run
	// after the listeners are bound: the ACME library binds a challenge
	// port itself when nothing serves it yet. Nil without ACME.
	Manage func(context.Context) error
	// Stop ends certificate maintenance. Nil without ACME.
	Stop func()
	// Reload swaps in the certificate now on disk for new connections. On
	// error the previous certificate keeps serving. Nil unless the
	// certificate comes from tls.cert_path and tls.key_path.
	Reload func() error
}

// acmeTrustedRoots verifies the ACME directory; nil means the system roots.
// Tests point it at their CA.
var acmeTrustedRoots *x509.CertPool

// acmeTLSSettings gets headscale's own certificate with certmagic, which
// keeps it renewed. DNS-01 publishes the challenge through the same DNS
// provider as node certificates.
func (h *Headscale) acmeTLSSettings(ctx context.Context) (*tlsBundle, error) {
	acmeCfg := h.cfg.TLS.ACME
	logger := zlog.Zap(log.Logger).Named("acme")

	issuer := certmagic.ACMEIssuer{
		CA:           string(acmeCfg.URL),
		Email:        acmeCfg.Email,
		Agreed:       true,
		TrustedRoots: acmeTrustedRoots,
		Logger:       logger,
	}

	var err error

	switch acmeCfg.ChallengeType {
	case types.DNS01ChallengeType:
		resolvers := h.cfg.DNSConfig.Challenge.ResolverAddrs()
		issuer.DNS01Solver = dns01Solver{
			DNS01Solver: &certmagic.DNS01Solver{
				DNSProvider: h.cfg.DNSProvider(),
				TTL:         dns.ChallengeTTL,
				Resolvers:   resolvers,
				Logger:      logger,
			},
			wait: dns.AwaitTXT(resolvers, h.cfg.DNSConfig.Challenge.PropagationTimeout),
		}

	case types.TLSALPN01ChallengeType:
		// Validated on the main listener, which must be reachable on port 443.
		issuer.DisableHTTPChallenge = true
		issuer.ListenHost, _, _ = net.SplitHostPort(string(h.cfg.Addr))

		issuer.AltTLSALPNPort, err = types.PortFromAddr(string(h.cfg.Addr))
		if err != nil {
			return nil, fmt.Errorf("parsing listen_addr: %w", err)
		}

	case types.HTTP01ChallengeType:
		// TLS-ALPN-01 stays on, as with autocert: setups that only open
		// port 443 have always been validated that way.
		issuer.AltTLSALPNPort, err = types.PortFromAddr(string(h.cfg.Addr))
		if err != nil {
			return nil, fmt.Errorf("parsing listen_addr: %w", err)
		}

		issuer.ListenHost, _, _ = net.SplitHostPort(string(acmeCfg.HTTPListen))

		issuer.AltHTTPPort, err = types.PortFromAddr(string(acmeCfg.HTTPListen))
		if err != nil {
			return nil, fmt.Errorf("parsing tls.acme.http_listen: %w", err)
		}

	default:
		return nil, errUnsupportedLetsEncryptChallengeType
	}

	var magic *certmagic.Config

	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return magic, nil },
		Logger:           logger,
	})
	magic = certmagic.New(cache, certmagic.Config{
		Storage: &certmagic.FileStorage{Path: h.cfg.AbsPath(acmeCfg.CacheDir)},
		Logger:  logger,
	})

	bundle := &tlsBundle{
		Manage: func(ctx context.Context) error { return magic.ManageAsync(ctx, []string{acmeCfg.Hostname}) },
		Stop:   cache.Stop,
	}

	acmeIssuer := certmagic.NewACMEIssuer(magic, issuer)
	// For Let's Encrypt, certmagic retries against Let's Encrypt staging,
	// registering an account there; retries stay on tls.acme.url.
	acmeIssuer.TestCA = ""
	magic.Issuers = []certmagic.Issuer{acmeIssuer}

	bundle.Config = magic.TLSConfig()
	bundle.Config.NextProtos = append([]string{"h2", "http/1.1"}, bundle.Config.NextProtos...)
	bundle.Config.MinVersion = tls.VersionTLS12

	if acmeCfg.ChallengeType == types.HTTP01ChallengeType {
		bundle.ACMEServer = &http.Server{
			Addr:        string(acmeCfg.HTTPListen),
			Handler:     acmeIssuer.HTTPChallengeHandler(http.HandlerFunc(h.redirect)),
			ReadTimeout: types.HTTPTimeout,
		}

		bundle.ACMEListener, err = (&net.ListenConfig{}).Listen(ctx, "tcp", string(acmeCfg.HTTPListen))
		if err != nil {
			cache.Stop()

			return nil, &types.ListenerBindError{
				Listener: "ACME HTTP-01 challenge",
				YAMLKey:  "tls.acme.http_listen",
				Addr:     string(acmeCfg.HTTPListen),
				Err:      err,
			}
		}
	}

	return bundle, nil
}

// dns01Solver checks propagation as for node certificates instead of the
// way certmagic does: certmagic accepts the first nameserver serving the
// value and follows only the first CNAME of a delegated challenge.
type dns01Solver struct {
	*certmagic.DNS01Solver

	wait func(ctx context.Context, fqdn, value string) error
}

// Wait runs before the CA is asked to validate. When it fails, the ACME
// client cleans the challenge up.
func (s dns01Solver) Wait(ctx context.Context, ch acme.Challenge) error {
	return s.wait(ctx, ch.DNS01TXTRecordName()+".", ch.DNS01KeyAuthorization())
}

func (h *Headscale) getTLSSettings(ctx context.Context) (*tlsBundle, error) {
	tlsEnabled := h.cfg.TLS.ACME.Hostname != "" || h.cfg.TLS.CertPath != ""
	if tlsEnabled && !strings.HasPrefix(h.cfg.ServerURL, "https://") {
		log.Warn().Msg("listening with TLS but ServerURL does not start with https://")
	} else if !tlsEnabled && !strings.HasPrefix(h.cfg.ServerURL, "http://") {
		log.Warn().Msg("listening without TLS but ServerURL does not start with http://")
	}

	if h.cfg.TLS.ACME.Hostname != "" {
		return h.acmeTLSSettings(ctx)
	}

	if h.cfg.TLS.CertPath == "" {
		return &tlsBundle{}, nil
	}

	certPath, keyPath := h.cfg.AbsPath(h.cfg.TLS.CertPath), h.cfg.AbsPath(h.cfg.TLS.KeyPath)

	load := func() (*tls.Certificate, error) {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("loading TLS keypair (tls.cert_path=%q, tls.key_path=%q): %w",
				certPath, keyPath, err)
		}

		return &cert, nil
	}

	cert, err := load()
	if err != nil {
		return nil, err
	}

	var current atomic.Pointer[tls.Certificate]

	current.Store(cert)

	tlsConfig := &tls.Config{
		NextProtos: []string{"http/1.1"},
		// Not Certificates: crypto/tls prefers those when a client sends no
		// SNI, so that client would never see a reload.
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return current.Load(), nil },
		MinVersion:     tls.VersionTLS12,
	}

	reload := func() error {
		cert, err := load()
		if err != nil {
			return err
		}

		// Loading does not check validity. Swapping in a certificate no client
		// accepts would turn a bad deploy into an outage.
		now, leaf := time.Now(), cert.Leaf
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return fmt.Errorf("%w (tls.cert_path=%q): valid from %s until %s",
				errTLSCertificateNotValidNow, certPath,
				leaf.NotBefore.Format(time.RFC3339), leaf.NotAfter.Format(time.RFC3339))
		}

		current.Store(cert)

		log.Info().
			Str("cert_path", certPath).
			Str("not_after", leaf.NotAfter.Format(time.RFC3339)).
			Msg("TLS certificate reloaded")

		return nil
	}

	return &tlsBundle{Config: tlsConfig, Reload: reload}, nil
}

// selfSignedTLSConfig returns a TLS config with a fresh in-memory certificate.
// Its only clients skip verification (DERP InsecureForTests, and the noise
// dialer, which authenticates the server itself), so the subject and validity
// are arbitrary.
func selfSignedTLSConfig() (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "headscale"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		NextProtos:   []string{"http/1.1"},
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

func readOrCreatePrivateKey(path string) (*key.MachinePrivate, error) {
	dir := filepath.Dir(path)

	err := util.EnsureDir(dir)
	if err != nil {
		return nil, fmt.Errorf("ensuring private key directory: %w", err)
	}

	machineKey, err := config.ReadPrivateKey(path)
	if errors.Is(err, os.ErrNotExist) {
		log.Info().Str("path", path).Msg("no private key file at path, creating...")

		machineKey := key.NewMachine()

		machineKeyStr, err := machineKey.MarshalText()
		if err != nil {
			return nil, fmt.Errorf(
				"converting private key to string for saving: %w",
				err,
			)
		}

		err = os.WriteFile(path, machineKeyStr, privateKeyFileMode)
		if err != nil {
			return nil, fmt.Errorf(
				"saving private key to disk at path %q: %w",
				path,
				err,
			)
		}

		return &machineKey, nil
	}

	return machineKey, err
}

// Change is used to send changes to nodes.
// All change should be enqueued here and empty will be automatically
// ignored.
func (h *Headscale) Change(cs ...change.Change) {
	// Every delete path publishes its removal here; a deleted node's
	// inactivity timer has nothing left to collect.
	for _, c := range cs {
		for _, id := range c.DeletedNodes {
			h.ephemeralGC.Cancel(id)
		}
	}

	h.mapBatcher.AddWork(slices.Concat(cs, h.state.DrainSelfRefreshes())...)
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
	local := requestID(middleware.RequestLogger(&zerologRequestLogger{})(apiv0.WithLocalTrust(headscaleAPI)))
	mux.Handle(apiv0.Prefix, local)
	mux.Handle(apiv0.Prefix+"/", local)
	// TODO(0.33): remove with /api/v1.
	mux.Handle("/", apiv1.WithLocalTrust(legacyAPI))

	// Around the mux, so its redirects carry it; it marks /api/v1 paths only,
	// though the catch-all hands every other path to the legacy API.
	// TODO(0.33): remove with /api/v1: return mux.
	return apiv1.DeprecationHeaders(mux)
}

// NoisePublicKey returns the server's Noise protocol public key.
func (h *Headscale) NoisePublicKey() key.MachinePublic {
	return h.noisePrivateKey.Public()
}

// GetState returns the server's state manager for programmatic access
// to users, nodes, policies, and other server state.
func (h *Headscale) GetState() *state.State {
	return h.state
}

// SetServerURLForTest updates the server URL in the configuration.
// This is needed for test servers where the URL is not known until
// the HTTP test server starts.
// It panics when called outside of tests.
func (h *Headscale) SetServerURLForTest(tb testing.TB, url string) {
	tb.Helper()

	h.cfg.ServerURL = url
}

// SetConnectedSeenForTest sets the last seen that API v0 reports for a
// connected node, so the minute a test expects is the one the server
// prints. Nothing else follows it. It must come before the first
// HTTPHandler or SocketHandler.
func (h *Headscale) SetConnectedSeenForTest(tb testing.TB, now func() time.Time) {
	tb.Helper()

	h.connectedSeen = now
}

// StartBatcherForTest initialises and starts the map response batcher.
// It registers a cleanup function on tb to stop the batcher and wait for map sessions.
// It panics when called outside of tests.
func (h *Headscale) StartBatcherForTest(tb testing.TB) {
	tb.Helper()

	h.mapBatcher = mapper.NewBatcherAndMapper(h.cfg, h.state)
	h.mapBatcher.Start()
	tb.Cleanup(func() {
		h.mapBatcher.Close()
		h.clientStreamsOpen.Wait()
	})
}

// MapBatcher returns the map response batcher (for test use).
func (h *Headscale) MapBatcher() *mapper.Batcher {
	return h.mapBatcher
}

// isConnected reads mapBatcher on each call: tests build the HTTP handler
// before they start the batcher.
func (h *Headscale) isConnected(id types.NodeID) bool {
	return h.mapBatcher.IsConnected(id)
}

// StartEphemeralGCForTest starts the ephemeral node garbage collector.
// It registers a cleanup function on tb to stop the collector.
// It panics when called outside of tests.
func (h *Headscale) StartEphemeralGCForTest(tb testing.TB) {
	tb.Helper()

	go h.ephemeralGC.Start()

	tb.Cleanup(func() { h.ephemeralGC.Close() })
}

// StartPolicyWatchForTest watches the policy file as [Headscale.Serve] does,
// until tb ends.
func (h *Headscale) StartPolicyWatchForTest(tb testing.TB) {
	tb.Helper()

	err := h.watchPolicyFile(tb.Context())
	if err != nil {
		tb.Fatalf("watching the policy file: %v", err)
	}
}

// requestID gives each request an ID the server makes, so the ID in a
// problem names one line of the request log. It is random and short, holds
// no host name, and X-Request-Id from a client is ignored: a client must not
// choose what goes into the log or point at another request's lines.
func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := rand.Text()[:12]
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), middleware.RequestIDKey, id)))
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
