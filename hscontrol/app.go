package hscontrol

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/db"
	derpServer "github.com/juanfont/headscale/hscontrol/derp/server"
	"github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/mapper"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"github.com/sasha-s/go-deadlock"
	"tailscale.com/envknob"
	"tailscale.com/types/key"
)

var (
	errSTUNAddressNotSet = errors.New("STUN address not set")
	errSocketInUse       = errors.New(
		"another headscale is serving unix_socket",
	)
	errSocketNotASocket = errors.New(
		"unix_socket exists and is not a socket",
	)
	errTLSCertificateNotValidNow = errors.New(
		"TLS certificate is not valid now",
	)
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
	clientStreams sessions

	noiseTunnels tunnels

	// ready is true from READY=1 to STOPPING=1; /ready reports it.
	ready atomic.Bool
}

var (
	profilingEnabled = envknob.Bool("HEADSCALE_DEBUG_PROFILING_ENABLED")
	profilingPath    = envknob.String("HEADSCALE_DEBUG_PROFILING_PATH")
	dumpConfig       = envknob.Bool("HEADSCALE_DEBUG_DUMP_CONFIG")
)

// NewHeadscale logs cfg's advisories, validates it and builds the server.
// An invalid cfg is returned as Validate's error before anything is read
// or written. Cancelling ctx ends a wait for the database lock or for OIDC
// discovery, and stops startup after the migrations, which run to the end.
func NewHeadscale(ctx context.Context, cfg *types.Config) (_ *Headscale, err error) {
	// First: an advisory can explain the error.
	for _, w := range config.Warnings(cfg) {
		log.Warn().Msg(w)
	}

	err = config.Validate(cfg)
	if err != nil {
		return nil, err
	}

	if profilingEnabled {
		runtime.SetBlockProfileRate(1)
	}

	// Unreadable is a config error, not an unavailable provider: it stops
	// startup, before anything is written, whatever
	// require_provider_at_startup says.
	var oidcClientSecret string
	if cfg.OIDC.Issuer != "" {
		oidcClientSecret, err = types.ResolveSecret(
			"oidc.client_secret",
			string(cfg.OIDC.ClientSecret),
		)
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
			name := cmp.Or(
				cfg.DNSConfig.Challenge.ProviderName(),
				fmt.Sprintf("%T", provider),
			)

			return nil, fmt.Errorf("%w for %s: %w", dns.ErrProviderConfig, name, err)
		}
	}

	cfg.StartDNS(provider)

	s, err := state.NewState(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("init state: %w", err)
	}

	app := Headscale{
		cfg:             cfg,
		noisePrivateKey: noisePrivateKey,
		state:           s,
	}
	// A later failure must not leave the database or the OIDC cache open.
	defer func() {
		if err != nil {
			app.closeOIDC()

			_ = s.Close()
		}
	}()
	// Migrations ran to the end; a stop asked for meanwhile ends startup here.
	err = ctx.Err()
	if err != nil {
		return nil, err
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
		glog := log.With().Caller().Str(zf.Component, "ephemeral-gc").Logger()

		node, ok := app.state.GetNodeByID(ni)
		if !ok {
			// A delete that raced this timer already did its job.
			glog.Debug().
				Uint64(zf.NodeID, ni.Uint64()).
				Msg("node already deleted, skipping")

			return
		}

		glog = glog.With().EmbedObject(node).Logger()

		// Schedule and Cancel run outside the session transition, so a
		// disconnecting session can arm a timer after a reconnect already
		// cancelled it. The session count is authoritative; a stale timer
		// is dropped and the next disconnect arms a fresh one. Not Online():
		// an expired node keeps polling while offline.
		// ponytail: a Connect between this check and DeleteNode still loses
		// the node; only reachable after a full inactivity timeout. Needs a
		// delete-if-idle in State if that edge matters.
		if node.ActiveSessions() > 0 {
			glog.Debug().Msg("node has a live session, skipping")

			return
		}

		// A user claiming a tagged node can clear its ephemeral flag after
		// the timer is armed.
		if !node.IsEphemeral() {
			glog.Debug().Msg("node is no longer ephemeral, skipping")

			return
		}

		changes, err := app.state.DeleteNode(node)
		app.Change(changes...)

		if errors.Is(err, state.ErrNodeNotInNodeStore) {
			glog.Debug().Msg("node already deleted")

			return
		}

		if err != nil {
			glog.Error().Err(err).Msg("node deletion failed")

			// Its timer is spent, and a client that stays away arms no other. The
			// full timeout, as this may replace the timer of a login since.
			app.ephemeralGC.Schedule(ni, cfg.Node.Ephemeral.InactivityTimeout)

			return
		}

		glog.Debug().Msg("node deleted after inactivity timeout")
	})
	app.ephemeralGC = ephemeralGC

	app.authProvider, err = app.newAuthProvider(ctx, oidcClientSecret)
	if err != nil {
		return nil, err
	}

	if cfg.DERP.Server.Enabled {
		derpServerKey, err := readOrCreatePrivateKey(
			cfg.AbsPath(cfg.DERP.Server.PrivateKeyPath),
		)
		if err != nil {
			return nil, fmt.Errorf("reading or creating DERP server private key: %w", err)
		}

		if derpServerKey.Equal(*noisePrivateKey) {
			return nil, config.ErrSameKey
		}

		if cfg.DERP.Server.VerifyClients {
			registerDERPVerify(app.handleVerifyRequest)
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

// NoisePublicKey returns the server's Noise protocol public key.
func (h *Headscale) NoisePublicKey() key.MachinePublic {
	return h.noisePrivateKey.Public()
}

// GetState returns the server's state manager for programmatic access
// to users, nodes, policies, and other server state.
func (h *Headscale) GetState() *state.State {
	return h.state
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

// derpVerify is the verify handler of the newest server; the default
// transport is process-wide and takes a scheme only once.
// shortcut: with several servers in one process, the newest answers every
// embedded DERP server's verify; give each DERP server its own client if
// embedders need more than one.
var (
	derpVerify     atomic.Pointer[func(*http.Request, io.Writer) error]
	derpVerifyOnce sync.Once
)

func registerDERPVerify(handle func(*http.Request, io.Writer) error) {
	derpVerify.Store(&handle)

	derpVerifyOnce.Do(func() {
		t := http.DefaultTransport.(*http.Transport) //nolint:forcetypeassert
		t.RegisterProtocol(
			derpServer.DerpVerifyScheme,
			derpServer.NewDERPVerifyTransport(func(r *http.Request, w io.Writer) error {
				return (*derpVerify.Load())(r, w)
			}),
		)
	})
}

// newAuthProvider is OIDC when oidc.issuer is set and the provider answers,
// web login otherwise. A stop during discovery, or an unavailable provider
// with oidc.require_provider_at_startup, is an error.
func (h *Headscale) newAuthProvider(
	ctx context.Context,
	oidcClientSecret string,
) (AuthProvider, error) {
	cfg := h.cfg

	var authProvider AuthProvider

	authProvider = NewAuthProviderWeb(cfg.ServerURL)
	if cfg.OIDC.Issuer != "" {
		discoverCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()

		oidcProvider, err := NewAuthProviderOIDC(
			discoverCtx,
			h,
			cfg.ServerURL,
			&cfg.OIDC,
			oidcClientSecret,
		)
		if err != nil {
			// A stop is not an unavailable provider: do not start without it.
			if ctx.Err() != nil {
				return nil, fmt.Errorf("discovering OIDC provider: %w", ctx.Err())
			}

			if cfg.OIDC.RequireProviderAtStartup {
				return nil, err
			} else {
				log.Warn().
					Err(err).
					Msg("failed to set up OIDC provider, falling back to CLI based authentication")
			}
		} else {
			authProvider = oidcProvider
		}
	}

	return authProvider, nil
}
