package hscontrol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/ha"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/rs/zerolog/log"
	"github.com/tailscale/squibble"
	"golang.org/x/sync/errgroup"
)

// runHAServer runs Headscale in active_standby HA mode:
//  1. Validates configuration and opens a dedicated PostgreSQL LeaseManager.
//  2. Binds listen_addr, unix_socket, and metrics_listen_addr ONCE with
//     hot-swappable Standby/Leader handlers (zero port re-bind races).
//  3. Runs the Standby <-> Leader lifecycle loop, constructing a fresh
//     Headscale instance on each leadership epoch and draining cleanly before
//     releasing the lease on graceful shutdown.
func runHAServer(ctx context.Context, cfg *types.Config, stdout io.Writer) error {
	for _, w := range config.Warnings(cfg) {
		log.Warn().Msg(w)
	}

	if err := config.Validate(cfg); err != nil {
		return err
	}

	mgr, err := ha.OpenPostgresLeaseManager(cfg)
	if err != nil {
		return fmt.Errorf("initializing HA lease manager: %w", err)
	}
	defer func() {
		if cerr := mgr.Close(); cerr != nil {
			log.Warn().Err(cerr).Msg("ha: closing lease manager")
		}
	}()

	if err := mgr.EnsureSchema(ctx); err != nil {
		return fmt.Errorf("initializing HA lease schema: %w", err)
	}

	return runHAServerWithManager(ctx, cfg, mgr, stdout, func(leaseCtx context.Context, lease ha.Lease, hooks *ha.LeaderHooks) error {
		// Pass a per-epoch shallow copy so NewHeadscale's cfg.StartDNS does not
		// mutate the outer shared *types.Config across leadership transitions.
		epochCfg := *cfg

		app, err := NewHeadscale(ha.WithFencer(leaseCtx, lease), &epochCfg)
		if err != nil {
			if squibbleErr, ok := errors.AsType[squibble.ValidationError](err); ok {
				fmt.Fprintf(stdout, "SQLite schema failed to validate:\n")
				fmt.Fprintln(stdout, squibbleErr.Diff)
			}

			return fmt.Errorf("initializing leader headscale: %w", err)
		}

		app.haHooks = hooks

		return app.Serve(leaseCtx)
	})
}

func runHAServerWithManager(
	ctx context.Context,
	cfg *types.Config,
	mgr ha.LeaseManager,
	_ io.Writer,
	runLeader ha.LeaderFunc,
) (err error) {
	ctx, cancel := context.WithCancel(ctx)
	errorGroup, ctx := errgroup.WithContext(ctx)

	defer func() {
		cancel()

		werr := errorGroup.Wait()
		if err == nil {
			err = werr
		}
	}()

	drain, releaseDrain := drainDeadline(ctx)
	defer releaseDrain()

	shellCfg := *cfg
	if shellCfg.TLS.ACME.Hostname != "" && shellCfg.TLS.ACME.ChallengeType == types.DNS01ChallengeType {
		provider := shellCfg.DNSConfig.Challenge.Provider
		if provider == nil && shellCfg.DNSConfig.Challenge.ProviderName() != "" {
			provider, err = shellCfg.DNSConfig.Challenge.NewProvider(types.ResolveSecret)
			if err != nil {
				return fmt.Errorf("building dns.challenge.provider for TLS ACME: %w", err)
			}
		}

		shellCfg.StartDNS(provider)
	}

	shell := &Headscale{cfg: &shellCfg}

	tlsBundle, stopTLS, err := shell.startTLS(ctx)
	if err != nil {
		return err
	}
	defer stopTLS()

	runner := ha.NewRunner(mgr, ha.RunnerOptions{
		AdvertiseAddr: string(cfg.HA.AdvertiseAddr),
		StandbyProxy:  cfg.HA.StandbyProxy,
		RetryInterval: cfg.HA.RetryInterval,
		ReloadTLS:     tlsBundle.Reload,
	})

	socket, err := listenHASocket(ctx, shell, runner.SocketHandler())
	if err != nil {
		return err
	}

	stopSocket := socket.start(errorGroup, drain) //nolint:contextcheck // its stop runs after ctx ended; drain carries the deadline
	defer stopSocket()

	mainHTTP, err := shell.listenMain(ctx, tlsBundle.Config, runner.MainHandler())
	if err != nil {
		return err
	}

	stopMain := mainHTTP.start(errorGroup, drain) //nolint:contextcheck // as stopSocket
	defer stopMain()

	stopACME := tlsBundle.acmeListener().start(errorGroup, drain) //nolint:contextcheck // as stopSocket
	defer stopACME()

	if tlsBundle.Manage != nil {
		if err := tlsBundle.Manage(ctx); err != nil {
			return fmt.Errorf("managing TLS certificate: %w", err)
		}
	}

	metricsListener, err := listenHAMetrics(ctx, cfg, runner.MetricsHandler())
	if err != nil {
		return err
	}

	stopMetrics := metricsListener.start(errorGroup, drain) //nolint:contextcheck // as stopSocket
	defer stopMetrics()

	sdNotify("READY=1")
	defer sdNotify("STOPPING=1")

	return runner.Run(ctx, runLeader)
}

func listenHASocket(ctx context.Context, shell *Headscale, handler http.Handler) (*httpListener, error) {
	if err := shell.ensureUnixSocketIsAbsent(ctx); err != nil {
		return nil, fmt.Errorf("removing old socket file: %w", err)
	}

	socketDir := filepath.Dir(shell.cfg.UnixSocket)
	if err := util.EnsureDir(socketDir); err != nil {
		return nil, fmt.Errorf("setting up unix socket: %w", err)
	}

	socketListener, err := new(net.ListenConfig).Listen(ctx, "unix", shell.cfg.UnixSocket)
	if err != nil {
		return nil, fmt.Errorf("setting up socket: %w", err)
	}

	if err := os.Chmod(shell.cfg.UnixSocket, fs.FileMode(shell.cfg.UnixSocketPermission)); err != nil {
		_ = socketListener.Close()

		return nil, fmt.Errorf("changing socket permission: %w", err)
	}

	return &httpListener{
		name: "api server (socket)",
		srv: &http.Server{
			Handler:     handler,
			ReadTimeout: types.HTTPTimeout,
		},
		ln: socketListener,
	}, nil
}

func listenHAMetrics(ctx context.Context, cfg *types.Config, handler http.Handler) (*httpListener, error) {
	if cfg.MetricsAddr == "" {
		log.Info().Msg("metrics server disabled (metrics_listen_addr is empty)")

		return nil, nil //nolint:nilnil // nil listener means off
	}

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", string(cfg.MetricsAddr))
	if err != nil {
		return nil, &types.ListenerBindError{
			Listener: "metrics",
			YAMLKey:  "metrics_listen_addr",
			Addr:     string(cfg.MetricsAddr),
			Err:      err,
		}
	}

	log.Info().Msgf("listening and serving debug and metrics on: %s", cfg.MetricsAddr)

	return &httpListener{
		name: "debug http server",
		srv: &http.Server{
			Addr:         string(cfg.MetricsAddr),
			Handler:      handler,
			ReadTimeout:  types.HTTPTimeout,
			WriteTimeout: 0,
		},
		ln: ln,
	}, nil
}
