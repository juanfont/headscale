package hscontrol

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/juanfont/headscale/hscontrol/capver"
	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/derp"
	derpServer "github.com/juanfont/headscale/hscontrol/derp/server"
	"github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/mapper"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/pkg/profile"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/tailscale/squibble"
	"golang.org/x/sync/errgroup"
	"tailscale.com/net/memnet"
)

// RunServer runs the server that l configures, as `headscale serve` does,
// until ctx ends or the process gets SIGINT, SIGTERM or SIGQUIT. The diff of
// a SQLite schema that fails to validate goes to stdout.
func RunServer(ctx context.Context, l *config.Loaded, stdout io.Writer) error {
	logNoConfigFile(l)

	cfg := l.Config
	// The server never uses the CLI's key, which may be an unread file:
	// reference.
	cfg.CLI.APIKey = ""

	app, err := NewHeadscale(cfg) //nolint:contextcheck // making the server takes no context
	if err != nil {
		if squibbleErr, ok := errors.AsType[squibble.ValidationError](err); ok {
			fmt.Fprintf(stdout, "SQLite schema failed to validate:\n")
			fmt.Fprintln(stdout, squibbleErr.Diff)
		}

		return fmt.Errorf("initializing: creating new headscale: %w", err)
	}

	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)
	defer stop()

	err = app.Serve(ctx)
	if err != nil {
		return types.ExplainBindError(err)
	}

	return nil
}

// UseLogConfig applies cfg's log.level, and logs to w as JSON when cfg sets
// log.format: json.
func UseLogConfig(cfg *types.Config, w io.Writer) {
	zerolog.SetGlobalLevel(cfg.Log.Level.Zerolog())

	if cfg.Log.Format == types.JSONLogFormat {
		log.Logger = log.Output(w)
	}
}

// LogWarnings logs each of warnings, such as what loading a configuration
// warns about.
func LogWarnings(warnings []string) {
	for _, w := range warnings {
		log.Warn().Msg(w)
	}
}

// logNoConfigFile says when the server runs without a file. The loader does
// not warn: client commands need no file unless they use an API key.
func logNoConfigFile(l *config.Loaded) {
	if l.File == "" {
		log.Info().Msg("no configuration file, using defaults and the environment")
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

	// One instance of each API serves both the unix socket and the remote
	// router.
	legacyAPI, tailscaleAPI, headscaleAPI := h.apiHandlers() //nolint:contextcheck // builds handlers; each request brings its context

	socket, err := h.listenSocket(ctx, legacyAPI, tailscaleAPI, headscaleAPI)
	if err != nil {
		return err
	}

	errorGroup.Go(socket.serve)

	tlsBundle, err := h.getTLSSettings(ctx)
	if err != nil {
		return fmt.Errorf("configuring TLS settings: %w", err)
	}

	router := h.createRouter(legacyAPI, tailscaleAPI, headscaleAPI)

	mainHTTP, err := h.listenMain(ctx, tlsBundle.Config, router)
	if err != nil {
		return err
	}

	errorGroup.Go(mainHTTP.serve)

	insecureTLS, err := listenInsecureTLS(router)
	if err != nil {
		return err
	}

	if insecureTLS != nil {
		errorGroup.Go(insecureTLS.serve)
	}

	var acme *httpListener

	if tlsBundle.ACMEServer != nil {
		acme = &httpListener{
			name: "ACME HTTP-01 challenge server",
			srv:  tlsBundle.ACMEServer,
			ln:   tlsBundle.ACMEListener,
		}

		log.Info().Msgf(
			"listening and serving ACME HTTP-01 challenge on: %s",
			tlsBundle.ACMEListener.Addr())
		errorGroup.Go(func() error {
			err := acme.serve()
			if err != nil {
				return fmt.Errorf("ACME HTTP-01 challenge listener: %w", err)
			}

			return nil
		})
	}

	// After the challenge listeners bind, or certmagic binds the port
	// itself.
	if tlsBundle.Manage != nil {
		err := tlsBundle.Manage(ctx)
		if err != nil {
			return fmt.Errorf("managing TLS certificate: %w", err)
		}
	}

	debug, err := h.listenMetrics(ctx)
	if err != nil {
		return err
	}

	if debug != nil {
		errorGroup.Go(debug.serve)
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

		errorGroup.Go(func() error { return mainHTTP.srv.Serve(controlLn) })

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

				debug.shutdown(shutdownCtx)
				mainHTTP.shutdown(shutdownCtx)
				insecureTLS.shutdown(shutdownCtx)
				acme.shutdown(shutdownCtx)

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

				socket.shutdown(shutdownCtx)

				if tailsqlCancel != nil {
					info("shutting down tailsql")
					tailsqlCancel()
				}

				// The OIDC state cache runs its own TTL sweeper goroutine.
				if p, ok := h.authProvider.(*AuthProviderOIDC); ok {
					p.authCache.Close()
				}

				// Close state connections
				info("closing state and database")

				err := h.state.Close()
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

// httpListener is one HTTP server and the listener it serves on.
type httpListener struct {
	name string
	srv  *http.Server
	ln   net.Listener
}

// serve treats a graceful Shutdown as success so only a real failure
// cancels the group.
func (l *httpListener) serve() error {
	err := l.srv.Serve(l.ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}

	return err
}

// shutdown does nothing on nil, so a listener the config turned off needs
// no check at the call site.
func (l *httpListener) shutdown(ctx context.Context) {
	if l == nil {
		return
	}

	log.Info().Msgf("shutting down %s", l.name)

	err := l.srv.Shutdown(ctx)
	if err != nil {
		log.Error().Err(err).Msgf("failed to shut down %s", l.name)
	}
}

// listenSocket serves the APIs over the unix socket; see [socketHandler].
func (h *Headscale) listenSocket(ctx context.Context, legacyAPI, tailscaleAPI, headscaleAPI http.Handler) (*httpListener, error) {
	err := h.ensureUnixSocketIsAbsent()
	if err != nil {
		return nil, fmt.Errorf("removing old socket file: %w", err)
	}

	socketDir := filepath.Dir(h.cfg.UnixSocket)

	err = util.EnsureDir(socketDir)
	if err != nil {
		return nil, fmt.Errorf("setting up unix socket: %w", err)
	}

	socketListener, err := new(net.ListenConfig).Listen(ctx, "unix", h.cfg.UnixSocket)
	if err != nil {
		return nil, fmt.Errorf("setting up socket: %w", err)
	}

	// Change socket permissions
	if err := os.Chmod(h.cfg.UnixSocket, fs.FileMode(h.cfg.UnixSocketPermission)); err != nil { //nolint:noinlineerr
		return nil, fmt.Errorf("changing socket permission: %w", err)
	}

	return &httpListener{
		name: "api server (socket)",
		srv: &http.Server{
			Handler:     socketHandler(legacyAPI, tailscaleAPI, headscaleAPI),
			ReadTimeout: types.HTTPTimeout,
		},
		ln: socketListener,
	}, nil
}

// listenMain binds listen_addr, with TLS when tlsConfig is set.
func (h *Headscale) listenMain(ctx context.Context, tlsConfig *tls.Config, router http.Handler) (*httpListener, error) {
	httpServer := &http.Server{
		Addr:        string(h.cfg.Addr),
		Handler:     router,
		ReadTimeout: types.HTTPTimeout,

		// Long polling should not have any timeout, this is overridden
		// further down the chain
		WriteTimeout: types.HTTPTimeout,
	}

	var (
		mainLn net.Listener
		err    error
	)

	if tlsConfig != nil {
		httpServer.TLSConfig = tlsConfig
		mainLn, err = tls.Listen("tcp", string(h.cfg.Addr), tlsConfig)
	} else {
		mainLn, err = new(net.ListenConfig).Listen(ctx, "tcp", string(h.cfg.Addr))
	}

	if err != nil {
		return nil, &types.ListenerBindError{
			Listener: "main HTTP",
			YAMLKey:  "listen_addr",
			Addr:     string(h.cfg.Addr),
			Err:      err,
		}
	}

	log.Info().
		Msgf("listening and serving HTTP on: %s", h.cfg.Addr)

	return &httpListener{name: "main http server", srv: httpServer, ln: mainLn}, nil
}

// listenInsecureTLS binds HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR with a
// self-signed certificate. Nil when unset.
func listenInsecureTLS(router http.Handler) (*httpListener, error) {
	addr := derpServer.DebugInsecureTLSListenAddr()
	if addr == "" {
		return nil, nil //nolint:nilnil // nil listener means off
	}

	insecureTLSConfig, err := selfSignedTLSConfig()
	if err != nil {
		return nil, fmt.Errorf("creating self-signed TLS certificate: %w", err)
	}

	insecureTLSListener, err := tls.Listen("tcp", addr, insecureTLSConfig)
	if err != nil {
		return nil, &types.ListenerBindError{
			Listener: "insecure TLS",
			YAMLKey:  "HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR",
			Addr:     addr,
			Err:      err,
		}
	}

	log.Warn().
		Str("addr", addr).
		Msg("serving TLS with a self-signed certificate (HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR); for tests only")

	return &httpListener{
		name: "insecure TLS server",
		srv: &http.Server{
			Handler:      router,
			ReadTimeout:  types.HTTPTimeout,
			WriteTimeout: types.HTTPTimeout,
		},
		ln: insecureTLSListener,
	}, nil
}

// listenMetrics binds metrics_listen_addr. Nil when unset.
func (h *Headscale) listenMetrics(ctx context.Context) (*httpListener, error) {
	if h.cfg.MetricsAddr == "" {
		log.Info().Msg("metrics server disabled (metrics_listen_addr is empty)")

		return nil, nil //nolint:nilnil // nil listener means off
	}

	debugHTTPListener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", string(h.cfg.MetricsAddr))
	if err != nil {
		return nil, &types.ListenerBindError{
			Listener: "metrics",
			YAMLKey:  "metrics_listen_addr",
			Addr:     string(h.cfg.MetricsAddr),
			Err:      err,
		}
	}

	log.Info().
		Msgf("listening and serving debug and metrics on: %s", h.cfg.MetricsAddr)

	return &httpListener{name: "debug http server", srv: h.debugHTTPServer(), ln: debugHTTPListener}, nil
}
