package hscontrol

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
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
	"github.com/rs/zerolog/log"
	"github.com/sasha-s/go-deadlock"
	"tailscale.com/envknob"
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
