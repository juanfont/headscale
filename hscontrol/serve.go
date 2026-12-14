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
	"time"

	"github.com/juanfont/headscale/hscontrol/capver"
	"github.com/juanfont/headscale/hscontrol/config"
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
)

// RunServer runs the server that l configures, as `headscale serve` does,
// until ctx ends or the process gets SIGINT or SIGTERM; see [serveSignals].
// The diff of a SQLite schema that fails to validate goes to stdout.
func RunServer(ctx context.Context, l *config.Loaded, stdout io.Writer) error {
	logNoConfigFile(l)

	cfg := l.Config
	// The server never uses the CLI's key, which may be an unread file:
	// reference.
	cfg.CLI.APIKey = ""

	// Before startup: a stop during migrations or OIDC discovery ends it
	// cleanly instead of killing the process.
	ctx, stop := serveSignals(ctx)
	defer stop()

	if cfg.HA.IsActiveStandby() {
		err := runHAServer(ctx, cfg, stdout)
		if err != nil {
			return types.ExplainBindError(err)
		}

		return nil
	}

	app, err := NewHeadscale(ctx, cfg)
	if err != nil {
		if squibbleErr, ok := errors.AsType[squibble.ValidationError](err); ok {
			fmt.Fprintf(stdout, "SQLite schema failed to validate:\n")
			fmt.Fprintln(stdout, squibbleErr.Diff)
		}

		return fmt.Errorf("initializing: creating new headscale: %w", err)
	}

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

// ensureUnixSocketIsAbsent clears unix_socket for a new listener. A socket
// another server still answers on is refused, so a second headscale does not
// take the running one's CLI; anything but a socket is never removed.
func (h *Headscale) ensureUnixSocketIsAbsent(ctx context.Context) error {
	fi, err := os.Lstat(h.cfg.UnixSocket)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return err
	}

	if fi.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("%w: %q", errSocketNotASocket, h.cfg.UnixSocket)
	}

	dialCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()

	conn, err := new(net.Dialer).DialContext(dialCtx, "unix", h.cfg.UnixSocket)
	if err == nil {
		_ = conn.Close()

		return fmt.Errorf("%w %q", errSocketInUse, h.cfg.UnixSocket)
	}

	return os.Remove(h.cfg.UnixSocket)
}

// Serve launches the HTTP servers that run Headscale and its API. It shuts
// down gracefully when ctx is cancelled or any of its components fails, and
// returns that component's error.
func (h *Headscale) Serve(ctx context.Context) (err error) {
	// Every start below is followed by its deferred stop, so any return
	// stops what started, in reverse. State closes last.
	defer h.closeState(ctx)
	defer h.closeOIDC()
	defer h.closeChallenges(ctx)

	capver.CanOldCodeBeCleanedUp()

	if profilingEnabled {
		if profilingPath != "" {
			err = os.MkdirAll(profilingPath, os.ModePerm)
			if err != nil {
				return fmt.Errorf("creating profiling directory: %w", err)
			}

			defer profile.Start(profile.ProfilePath(profilingPath), profile.NoShutdownHook).Stop()
		} else {
			defer profile.Start(profile.NoShutdownHook).Stop()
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

	ctx, cancel := context.WithCancel(ctx)
	errorGroup, ctx := errgroup.WithContext(ctx)

	// After every stop below: a server's Serve returns only once stopped. A
	// component that failed is Serve's error.
	defer func() {
		cancel()

		werr := errorGroup.Wait()
		if err == nil {
			err = werr
		}
	}()

	drain, releaseDrain := drainDeadline(ctx)
	defer releaseDrain()

	// Before anything can call Change.
	stopMapSessions := h.startMapSessions(drain) //nolint:contextcheck // its stop runs after ctx ended; drain carries the deadline
	defer stopMapSessions()

	stopDERP, err := h.startDERP(ctx, errorGroup)
	if err != nil {
		return err
	}
	defer stopDERP()

	// Nodes need a DERP map before any listener takes them.
	err = h.loadInitialDERPMap(ctx)
	if err != nil {
		return err
	}

	stopExtraRecords, err := h.startExtraRecords()
	if err != nil {
		return err
	}
	defer stopExtraRecords()

	// Covers the records from the config too.
	h.state.WarnNodesHoldingExtraRecords()

	// One instance of each API serves both the unix socket and the remote
	// router.
	legacyAPI, tailscaleAPI, headscaleAPI := h.apiHandlers() //nolint:contextcheck // builds handlers; each request brings its context

	// Servers: each stop shuts down within drain, then closes what is left.
	var (
		tlsCfg      *tlsBundle
		mainHTTPSrv *http.Server
	)

	if h.haHooks != nil {
		detachSocket := h.haHooks.AttachSocket(socketHandler(legacyAPI, tailscaleAPI, headscaleAPI))
		stopSocket := sync.OnceFunc(func() { detachSocket(drain()) })
		defer stopSocket()

		tlsCfg = &tlsBundle{Reload: h.haHooks.ReloadTLS}
		router := h.createRouter(legacyAPI, tailscaleAPI, headscaleAPI)

		detachMain := h.haHooks.AttachMain(router)
		stopMain := sync.OnceFunc(func() { detachMain(drain()) })
		defer stopMain()

		if h.cfg.MetricsAddr != "" {
			detachMetrics := h.haHooks.AttachMetrics(h.debugHTTPServer().Handler)
			stopDebug := sync.OnceFunc(func() { detachMetrics(drain()) })
			defer stopDebug()
		}
	} else {
		socket, err := h.listenSocket(ctx, legacyAPI, tailscaleAPI, headscaleAPI)
		if err != nil {
			return err
		}

		stopSocket := socket.start(errorGroup, drain) //nolint:contextcheck // its stop runs after ctx ended; drain carries the deadline
		defer stopSocket()

		var stopTLS func()

		tlsCfg, stopTLS, err = h.startTLS(ctx)
		if err != nil {
			return err
		}
		defer stopTLS()

		router := h.createRouter(legacyAPI, tailscaleAPI, headscaleAPI)

		mainHTTP, err := h.listenMain(ctx, tlsCfg.Config, router)
		if err != nil {
			return err
		}

		mainHTTPSrv = mainHTTP.srv

		stopMain := mainHTTP.start(errorGroup, drain) //nolint:contextcheck // as stopSocket
		defer stopMain()

		insecureTLS, err := listenInsecureTLS(router)
		if err != nil {
			return err
		}

		stopInsecureTLS := insecureTLS.start(errorGroup, drain) //nolint:contextcheck // as stopSocket
		defer stopInsecureTLS()

		stopACME := tlsCfg.acmeListener().start(errorGroup, drain) //nolint:contextcheck // as stopSocket
		defer stopACME()

		// After the challenge listeners bind, or certmagic binds the port
		// itself.
		if tlsCfg.Manage != nil {
			err := tlsCfg.Manage(ctx)
			if err != nil {
				return fmt.Errorf("managing TLS certificate: %w", err)
			}
		}

		debug, err := h.listenMetrics(ctx)
		if err != nil {
			return err
		}

		stopDebug := debug.start(errorGroup, drain) //nolint:contextcheck // as stopSocket
		defer stopDebug()
	}

	stopTailSQL, err := h.startTailSQL(ctx, errorGroup, mainHTTPSrv)
	if err != nil {
		return err
	}
	defer stopTailSQL()

	// Last, so they stop first: they call Change and write state, and end
	// before the servers' grace period starts. A node that reconnects
	// before its collection is armed is spared: the GC skips live nodes.
	stopGC := h.startEphemeralGC()
	defer stopGC()

	stopPolicyWatch, err := h.startPolicyWatch(ctx)
	if err != nil {
		return err
	}
	defer stopPolicyWatch()

	stopTasks := h.startTasks(ctx)
	defer stopTasks()

	stopReload := h.startReload(tlsCfg) //nolint:contextcheck // the policy store has a deadline of its own, under the policy lock
	defer stopReload()

	// Dependents start once every listener is bound.
	if h.haHooks != nil {
		h.haHooks.SetReady(true)
	} else {
		sdNotify("READY=1")
	}

	h.ready.Store(true)

	// The caller stopped Serve, or a component failed.
	<-ctx.Done()

	log.Info().Str("reason", context.Cause(ctx).Error()).Msg("shutting down gracefully")
	h.ready.Store(false)

	if h.haHooks != nil {
		h.haHooks.SetReady(false)
	} else {
		sdNotify("STOPPING=1")
	}

	return nil
}

// shutdownTimeout bounds the whole drain; tests shorten it.
var shutdownTimeout = types.HTTPShutdownTimeout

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

	return fmt.Errorf("%s: %w", l.name, err)
}

// start serves l in eg. The returned stop shuts it down within drain, then
// closes what is left. A nil l, a listener the config turned off, starts
// nothing.
func (l *httpListener) start(eg *errgroup.Group, drain func() context.Context) func() {
	if l == nil {
		return func() {}
	}

	eg.Go(l.serve)

	return sync.OnceFunc(func() {
		l.shutdown(drain())
		l.close()
	})
}

// close stops serving at once. It follows shutdown on a graceful stop,
// where it has nothing left to do, and replaces it on an early return.
func (l *httpListener) close() {
	if l != nil {
		_ = l.srv.Close()
	}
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
	err := h.ensureUnixSocketIsAbsent(ctx)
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
		_ = socketListener.Close()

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

// startEphemeralGC starts the ephemeral node garbage collector and schedules
// the ephemeral nodes already stored. Nodes still around after a restart
// reconnect, which cancels their collection. The returned stop closes it and
// waits for its loop and any deletion running.
func (h *Headscale) startEphemeralGC() func() {
	var loop sync.WaitGroup

	loop.Go(h.ephemeralGC.Start)

	for _, node := range h.state.ListEphemeralNodes().All() {
		h.ephemeralGC.Schedule(node.ID(), h.cfg.Node.Ephemeral.InactivityTimeout)
	}

	return sync.OnceFunc(func() {
		h.ephemeralGC.Close()
		loop.Wait()
	})
}

// startExtraRecords loads dns.extra_records_path and watches it. The
// returned stop closes the watcher and waits for it.
func (h *Headscale) startExtraRecords() (func(), error) {
	if h.cfg.DNSConfig.ExtraRecordsPath == "" {
		return func() {}, nil
	}

	var err error

	h.extraRecordMan, err = dns.NewExtraRecordsManager(h.cfg.DNSConfig.ExtraRecordsPath)
	if err != nil {
		return nil, fmt.Errorf("setting up extrarecord manager: %w", err)
	}

	h.cfg.SetExtraRecords(h.extraRecordMan.Records())

	var watcher sync.WaitGroup

	watcher.Go(h.extraRecordMan.Run)

	return func() {
		h.extraRecordMan.Close()
		watcher.Wait()
	}, nil
}

// reload swaps in the TLS certificate now on disk and reloads the policy.
// A failed step logs and keeps what was in force.
func (h *Headscale) reload(tlsBundle *tlsBundle) {
	if tlsBundle.Reload != nil {
		err := tlsBundle.Reload()
		if err != nil {
			log.Error().Err(err).Msg("reloading TLS certificate failed, still serving the previous one")
		}
	}

	if h.cfg.Policy.IsEmpty() {
		return
	}

	log.Info().Msg("Reloading ACL policy")

	changes, err := h.state.ReloadPolicy() //nolint:contextcheck // the policy store has a deadline of its own, under the policy lock
	h.Change(changes...)

	if err != nil {
		log.Error().Err(err).Msgf("reloading policy")
	}
}

// startTLS loads headscale's own certificate, or starts its ACME client.
// The returned stop ends certificate maintenance; certmagic's cache must
// stop only once.
func (h *Headscale) startTLS(ctx context.Context) (*tlsBundle, func(), error) {
	bundle, err := h.getTLSSettings(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("configuring TLS settings: %w", err)
	}

	return bundle, sync.OnceFunc(func() {
		if bundle.Stop != nil {
			bundle.Stop()
		}
	}), nil
}

// closeChallenges removes the ACME challenge records still pending, for at
// most the shutdown deadline.
func (h *Headscale) closeChallenges(ctx context.Context) {
	if h.challenges != nil {
		log.Info().Msg("removing pending ACME challenge records")

		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()

		h.challenges.Close(ctx)
	}
}

// vacuumTimeout bounds the VACUUM before close, so a large database cannot
// hold up shutdown past a service manager's stop timeout.
const vacuumTimeout = 10 * time.Second

// closeState compacts and closes the state's database. Nothing may write
// after.
func (h *Headscale) closeState(ctx context.Context) {
	vacuumCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vacuumTimeout)
	defer cancel()

	err := h.state.Vacuum(vacuumCtx)
	if err != nil {
		log.Warn().Err(err).Msg("vacuuming the database before close")
	}

	log.Info().Msg("closing state and database")

	err = h.state.Close()
	if err != nil {
		log.Error().Err(err).Msg("failed to close state")
	}

	log.Info().Msg("Headscale stopped")
}

// closeOIDC stops the OIDC state cache's TTL sweeper goroutine.
func (h *Headscale) closeOIDC() {
	if p, ok := h.authProvider.(*AuthProviderOIDC); ok {
		p.authCache.Close()
	}
}

// serveSignals is the context serve runs under. SIGINT or SIGTERM cancels
// it; a second one kills the process, for a drain that hangs. SIGHUP is
// ignored until Serve takes it for reloads, so a reload during startup does
// not kill the server. SIGQUIT keeps Go's default: exit with a stack dump.
func serveSignals(parent context.Context) (context.Context, context.CancelFunc) {
	signal.Ignore(syscall.SIGHUP)

	ctx, cancel := context.WithCancelCause(parent)
	sigs := make(chan os.Signal, 1)

	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		select {
		case sig := <-sigs:
			// Default handling first, so the stop a caller sees can
			// already be forced.
			signal.Stop(sigs)
			cancel(fmt.Errorf("received %s", sig)) //nolint:err113 // a cause for logs, never matched
		case <-ctx.Done():
			signal.Stop(sigs)
		}
	}()

	return ctx, func() { cancel(context.Canceled) }
}

// startDERP starts the embedded DERP server's STUN listener. The returned
// stop ends STUN, waits for it, and disconnects the DERP clients, whose
// connections are hijacked and out of the HTTP servers' reach.
func (h *Headscale) startDERP(ctx context.Context, eg *errgroup.Group) (func(), error) {
	if !h.cfg.DERP.Server.Enabled {
		return func() {}, nil
	}

	if h.cfg.DERP.Server.STUNAddr == "" {
		return nil, errSTUNAddressNotSet
	}

	ctx, cancel := context.WithCancel(ctx)

	stunServer, err := h.DERPServer.ListenSTUN(ctx)
	if err != nil {
		cancel()
		h.closeDERPServer()

		return nil, err
	}

	done := make(chan struct{})

	eg.Go(func() error {
		defer close(done)

		return stunServer.Serve()
	})

	return sync.OnceFunc(func() {
		cancel()
		<-done
		h.closeDERPServer()
	}), nil
}

// closeDERPServer disconnects the embedded DERP server's clients.
func (h *Headscale) closeDERPServer() {
	log.Info().Msg("closing embedded DERP server")

	err := h.DERPServer.Close()
	if err != nil {
		log.Error().Err(err).Msg("failed to close embedded DERP server")
	}
}

// sdNotify tells systemd, under Type=notify, what the server is doing. A
// failure only logs: the server runs the same without it.
func sdNotify(state string) {
	err := util.SDNotify(state)
	if err != nil {
		log.Warn().Err(err).Str("state", state).Msg("notifying systemd")
	}
}

// drainDeadline returns the one deadline the waiting stops share. Its clock
// starts at the first stop that asks, so the time Serve ran does not count.
// The second func frees it.
func drainDeadline(ctx context.Context) (func() context.Context, func()) {
	get := sync.OnceValues(func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	})

	return func() context.Context {
			ctx, _ := get()

			return ctx
		}, func() {
			_, cancel := get()
			cancel()
		}
}

// startMapSessions starts the batcher, which every Change feeds. The
// returned stop refuses new map sessions, closes the batcher, which ends the
// open ones, waits until drain for them to save their last state, and then
// closes the Noise tunnels that carried them.
func (h *Headscale) startMapSessions(drain func() context.Context) func() {
	h.mapBatcher = mapper.NewBatcherAndMapper(h.cfg, h.state)
	h.mapBatcher.Start()

	return sync.OnceFunc(func() {
		h.clientStreams.close()
		log.Info().Msg("closing batcher")
		h.mapBatcher.Close()
		log.Info().Msg("waiting for netmap stream to close")
		h.clientStreams.wait(drain())
		log.Info().Msg("closing Noise tunnels")
		h.noiseTunnels.closeAll(drain())
	})
}

// startTasks runs the scheduled tasks until the returned stop, which waits
// for them.
func (h *Headscale) startTasks(ctx context.Context) func() {
	ctx, cancel := context.WithCancel(ctx)

	var tasks sync.WaitGroup

	tasks.Go(func() { h.scheduledTasks(ctx) })

	return sync.OnceFunc(func() {
		cancel()
		tasks.Wait()
	})
}

// startReload reloads the TLS certificate and the policy on SIGHUP until the
// returned stop, which waits for a reload in progress.
func (h *Headscale) startReload(tlsBundle *tlsBundle) func() {
	sighup := make(chan os.Signal, 1)
	done := make(chan struct{})

	signal.Notify(sighup, syscall.SIGHUP)

	var loop sync.WaitGroup

	loop.Go(func() {
		for {
			select {
			case <-done:
				return
			case sig := <-sighup:
				log.Info().Str("signal", sig.String()).Msg("Received SIGHUP")

				h.reload(tlsBundle) //nolint:contextcheck // the policy store has a deadline of its own, under the policy lock
			}
		}
	})

	return sync.OnceFunc(func() {
		signal.Stop(sighup)
		close(done)
		loop.Wait()
	})
}
