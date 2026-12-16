package hscontrol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/control/ts2021"
	"tailscale.com/derp/derphttp"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tstest"
	"tailscale.com/types/key"
)

func TestLogNoConfigFile(t *testing.T) {
	oldLogger, oldLevel := log.Logger, zerolog.GlobalLevel()

	zerolog.SetGlobalLevel(zerolog.TraceLevel)
	t.Cleanup(func() {
		log.Logger = oldLogger

		zerolog.SetGlobalLevel(oldLevel)
	})

	type line struct{ Level, Message string }

	tests := []struct {
		name string
		file string
		want []line
	}{
		{
			name: "no file",
			want: []line{
				{
					Level:   "info",
					Message: "no configuration file, using defaults and the environment",
				},
			},
		},
		{
			name: "file",
			file: "/x/config.yaml",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer

			log.Logger = zerolog.New(&buf)

			logNoConfigFile(&config.Loaded{File: tt.file})

			var got []line

			for l := range strings.Lines(buf.String()) {
				var r line
				require.NoError(t, json.Unmarshal([]byte(l), &r), l)

				got = append(got, r)
			}

			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("logged (-want +got):\n%s", diff)
			}
		})
	}
}

// TestRunServerDropsTheCLIKey: the server never uses the CLI's key, and the
// debug config page prints the configuration the server holds, its cli
// section included; a file: reference would show its path there.
func TestRunServerDropsTheCLIKey(t *testing.T) {
	dir := t.TempDir()

	// t.TempDir is under the test's name, too long for a socket path.
	short, err := os.MkdirTemp("", "hs") //nolint:usetesting // see above
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(short) })

	derp := filepath.Join(dir, "derp.yaml")
	require.NoError(
		t,
		os.WriteFile(
			derp,
			[]byte(
				"regions:\n  900:\n    regionid: 900\n    regioncode: test\n    nodes:\n      - name: 900a\n        regionid: 900\n        hostname: derp.example.com\n",
			),
			0o600,
		),
	)

	file := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(
		file,
		[]byte(`server_url: http://127.0.0.1:8080
listen_addr: 127.0.0.1:0
metrics_listen_addr: ""
unix_socket: `+short+`/s
noise:
  private_key_path: `+dir+`/noise.key
database:
  type: sqlite
  sqlite:
    path: `+dir+`/db.sqlite
derp:
  urls: []
  paths: [`+derp+`]
check_updates: false
auto_update:
  check_client_versions: false
cli:
  api_key: file:/run/secrets/headscale_api_key
`),
		0o600,
	))

	l, err := config.Load(file, true, nil)
	require.NoError(t, err)
	// Else the empty key at the end proves nothing.
	require.Equal(
		t,
		types.Secret("file:/run/secrets/headscale_api_key"),
		l.Config.CLI.APIKey,
	)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	done := make(chan error, 1)

	go func() { done <- RunServer(ctx, l, io.Discard) }()

	// Cancelled before it starts, the server would not read its DERP map.
	require.Eventually(t, func() bool {
		_, err := os.Stat(short + "/s")

		return err == nil
	}, 10*time.Second, 10*time.Millisecond, "the server listens")

	cancel()
	require.NoError(t, <-done)
	require.Empty(t, l.Config.CLI.APIKey)
}

// serveTestConfig is validConfig serving on loopback and a unix socket, with
// the embedded DERP server and its STUN listener on stunAddr.
func serveTestConfig(t *testing.T, stunAddr string) *types.Config {
	t.Helper()

	cfg := validConfig(t)
	dir := filepath.Dir(cfg.Noise.PrivateKeyPath)
	cfg.Addr = "127.0.0.1:0"
	cfg.UnixSocket = filepath.Join(dir, "hs.sock")
	cfg.DERP.URLs = nil
	cfg.DERP.Server = types.DERPServerConfig{
		Enabled:        true,
		AddRegionToMap: true,
		PrivateKeyPath: filepath.Join(dir, "derp.key"),
		RegionID:       999,
		RegionCode:     "test",
		STUNAddr:       types.ListenAddr(stunAddr),
	}

	return &cfg
}

// A component that cannot start must hand its error back to Serve so the
// deferred shutdown runs; log.Fatal used to exit the process and skip it.
// https://github.com/juanfont/headscale/issues/3499
func TestServeReturnsSTUNBindError(t *testing.T) {
	checkResources(t)

	taken, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	require.NoError(t, err)

	defer taken.Close()

	cfg := serveTestConfig(t, taken.LocalAddr().String())

	app, err := NewHeadscale(t.Context(), cfg)
	require.NoError(t, err)

	err = app.Serve(t.Context())
	require.ErrorIs(t, err, syscall.EADDRINUSE)

	var bindErr *types.ListenerBindError
	require.ErrorAs(t, err, &bindErr)

	assert.Zero(t, openFiles(t, cfg.Database.Sqlite.Path), "database still open")
}

// TestServeReturnsMainBindError: a taken listen_addr comes back from Serve
// as a ListenerBindError, as STUN does.
func TestServeReturnsMainBindError(t *testing.T) {
	checkResources(t)

	taskStopped := logged(t, "scheduled task worker is shutting down")

	taken, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	defer taken.Close()

	cfg := serveTestConfig(t, "127.0.0.1:0")
	cfg.Addr = types.ListenAddr(taken.Addr().String())

	app, err := NewHeadscale(t.Context(), cfg)
	require.NoError(t, err)

	err = app.Serve(t.Context())
	require.ErrorIs(t, err, syscall.EADDRINUSE)

	var bindErr *types.ListenerBindError
	require.ErrorAs(t, err, &bindErr)
	assert.Equal(t, "listen_addr", bindErr.YAMLKey)

	// The socket bound before listen_addr failed; it is gone with the rest.
	assert.NoFileExists(t, cfg.UnixSocket)

	// The scheduled tasks start after every listener: a failed start
	// changes nothing.
	select {
	case <-taskStopped:
		t.Error("a scheduled task ran although the server never started")
	default:
	}

	assert.Zero(t, openFiles(t, cfg.Database.Sqlite.Path), "database still open")
}

// Cancelling the context must run the graceful shutdown and return nil, so
// an embedder can stop Serve without sending the process a signal.
func TestServeStopsOnContextCancel(t *testing.T) {
	checkResources(t)

	cfg := serveTestConfig(t, "127.0.0.1:0")
	cfg.Addr = types.ListenAddr(net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t))))

	app, err := NewHeadscale(t.Context(), cfg)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	served := make(chan error, 1)

	go func() { served <- app.Serve(ctx) }()

	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", cfg.UnixSocket)
		},
	}}

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		// TODO(0.33): remove with /api/v1: ask v0's /health.
		req, err := http.NewRequestWithContext(
			ctx,
			http.MethodGet,
			"http://unix/api/v1/health",
			nil,
		)
		require.NoError(c, err)

		res, err := client.Do(req)
		require.NoError(c, err)

		defer res.Body.Close()

		assert.Equal(c, http.StatusOK, res.StatusCode)
	}, 10*time.Second, 50*time.Millisecond)

	cancel()

	select {
	case err := <-served:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after its context was cancelled")
	}

	assert.NoFileExists(t, cfg.UnixSocket)
	assert.Empty(
		t,
		goroutinesIn("hscontrol/db.(*EphemeralGarbageCollector).Start"),
		"the GC loop outlived Serve",
	)

	// The main listener is closed: its address binds again.
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", string(cfg.Addr))
	require.NoError(t, err)
	require.NoError(t, ln.Close())
}

// TestServeWaitsForScheduledTasks: shutdown lets a scheduled task in flight
// end before it closes the batcher or the state, and Serve returns after it.
// A log hook holds the task, in its own goroutine, as it stops.
func TestServeWaitsForScheduledTasks(t *testing.T) {
	held, release := make(chan struct{}), make(chan struct{})
	heldOnce, releaseOnce := sync.OnceFunc(
		func() { close(held) },
	), sync.OnceFunc(
		func() { close(release) },
	)

	old, oldLevel := log.Logger, zerolog.GlobalLevel()
	log.Logger = zerolog.New(io.Discard).
		Hook(zerolog.HookFunc(func(_ *zerolog.Event, _ zerolog.Level, msg string) {
			if msg == "scheduled task worker is shutting down." {
				heldOnce()
				<-release
			}
		}))

	zerolog.SetGlobalLevel(zerolog.InfoLevel)

	t.Cleanup(func() {
		releaseOnce()

		log.Logger = old

		zerolog.SetGlobalLevel(oldLevel)
	})

	cfg := serveTestConfig(t, "127.0.0.1:0")

	app, err := NewHeadscale(t.Context(), cfg)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	served := make(chan error, 1)

	go func() { served <- app.Serve(ctx) }()

	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", cfg.UnixSocket)
		},
	}}

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		// TODO(0.33): remove with /api/v1: ask v0's /health.
		req, err := http.NewRequestWithContext(
			ctx,
			http.MethodGet,
			"http://unix/api/v1/health",
			nil,
		)
		require.NoError(c, err)

		res, err := client.Do(req)
		require.NoError(c, err)

		defer res.Body.Close()

		assert.Equal(c, http.StatusOK, res.StatusCode)
	}, 10*time.Second, 50*time.Millisecond)

	cancel()

	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("the scheduled tasks never saw the cancel")
	}

	batcher := app.MapBatcher()

	// Judge only once shutdown is parked waiting for the task, or has closed
	// the batcher without waiting.
	require.Eventually(t, func() bool {
		select {
		case <-batcher.Done():
			return true
		default:
			return serveParkedInWait()
		}
	}, 10*time.Second, time.Millisecond, "shutdown neither waited for its scheduled tasks nor closed the batcher")

	select {
	case <-batcher.Done():
		t.Fatal("the batcher closed while a scheduled task was running")
	default:
	}

	require.NoError(
		t,
		app.state.PingDB(t.Context()),
		"the database closed while a scheduled task was running",
	)

	releaseOnce()

	select {
	case err := <-served:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after its scheduled tasks ended")
	}
}

// serveParkedInWait reports whether a goroutine of [Headscale.Serve] is
// blocked in a [sync.WaitGroup.Wait] it calls itself. It matches by frame
// name: moving tasks.Wait out of startTasks's stop needs a new prefix here,
// or the test passes only because the batcher closed.
func serveParkedInWait() bool {
	buf := make([]byte, 1<<22)
	buf = buf[:runtime.Stack(buf, true)]

	for g := range strings.SplitSeq(string(buf), "\n\n") {
		_, after, ok := strings.Cut(g, "\nsync.(*WaitGroup).Wait(")
		if !ok {
			continue
		}

		// Skip the rest of the Wait line and its file line.
		frames := strings.SplitN(after, "\n", 3)
		if len(frames) == 3 &&
			strings.HasPrefix(
				frames[2],
				"github.com/juanfont/headscale/hscontrol.(*Headscale).startTasks",
			) {
			return true
		}
	}

	return false
}

// TestServeStopsAHeldDERPRefresh: cancelling Serve ends a DERP refresh
// waiting on a source that does not answer, and the sources after it are not
// read: shutdown waits for the refresh, so it must not wait out each
// source's timeout.
func TestServeStopsAHeldDERPRefresh(t *testing.T) {
	held := make(chan struct{})
	heldOnce := sync.OnceFunc(func() { close(held) })

	var firstRequests, secondRequests atomic.Int32

	first := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The first request is Serve's startup fetch.
			if firstRequests.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)

				return
			}

			heldOnce()
			<-r.Context().Done()
		}),
	)
	t.Cleanup(first.Close)

	second := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			secondRequests.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		}),
	)
	t.Cleanup(second.Close)

	cfg := serveTestConfig(t, "127.0.0.1:0")
	cfg.DERP.URLs = []types.HTTPURL{types.HTTPURL(first.URL), types.HTTPURL(second.URL)}
	cfg.DERP.RefreshInterval = time.Millisecond

	app, err := NewHeadscale(t.Context(), cfg)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	served := make(chan error, 1)

	go func() { served <- app.Serve(ctx) }()

	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("no DERP refresh started")
	}

	cancel()

	select {
	case err := <-served:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return promptly while a DERP source held its refresh")
	}

	assert.Equal(
		t,
		int32(1),
		secondRequests.Load(),
		"the refresh read the source after the held one",
	)
}

// TestServeRefusesADERPPipe: a pipe in derp.paths is refused at every read,
// so neither startup nor a refresh blocks on it, and Serve stops at once.
func TestServeRefusesADERPPipe(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "derp.json")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))

	fetching := make(chan struct{})
	fetchingOnce := sync.OnceFunc(func() { close(fetching) })

	old, oldLevel := log.Logger, zerolog.GlobalLevel()
	log.Logger = zerolog.New(io.Discard).
		Hook(zerolog.HookFunc(func(_ *zerolog.Event, _ zerolog.Level, msg string) {
			if msg == "fetching DERPMap updates" {
				fetchingOnce()
			}
		}))

	zerolog.SetGlobalLevel(zerolog.InfoLevel)

	t.Cleanup(func() {
		log.Logger = old

		zerolog.SetGlobalLevel(oldLevel)
	})

	cfg := serveTestConfig(t, "127.0.0.1:0")
	cfg.DERP.Paths = []string{fifo}
	cfg.DERP.RefreshInterval = time.Millisecond

	app, err := NewHeadscale(t.Context(), cfg)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	served := make(chan error, 1)

	go func() { served <- app.Serve(ctx) }()

	select {
	case <-fetching:
	case err := <-served:
		t.Fatalf("Serve returned (err=%v) before a DERP refresh", err)
	case <-time.After(10 * time.Second):
		t.Fatal("no DERP refresh started: startup blocked on the pipe")
	}

	cancel()

	select {
	case err := <-served:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return promptly with a pipe in derp.paths")
	}
}

// startServe runs Serve on cfg until all listeners are ready. The
// returned stop cancels Serve and returns its error.
func startServe(t *testing.T, cfg *types.Config) (*Headscale, func() error) {
	t.Helper()

	app, err := NewHeadscale(t.Context(), cfg)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	served := make(chan error, 1)

	go func() { served <- app.Serve(ctx) }()

	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", cfg.UnixSocket)
		},
	}}

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		req, err := http.NewRequestWithContext(
			ctx,
			http.MethodGet,
			"http://unix/api/v1/health",
			nil,
		)
		require.NoError(c, err)

		res, err := client.Do(req)
		require.NoError(c, err)

		defer res.Body.Close()

		assert.Equal(c, http.StatusOK, res.StatusCode)
		assert.True(c, app.ready.Load(), "the Unix socket can answer before TCP binds")
	}, 10*time.Second, 50*time.Millisecond)

	return app, func() error {
		cancel()

		select {
		case err := <-served:
			return err
		case <-time.After(30 * time.Second):
			t.Fatal("Serve did not return after its context was cancelled")

			return nil
		}
	}
}

// TestServeStopsWithTailSQL: a graceful stop with tailsql on returns nil, so
// `headscale serve` exits 0 and systemd does not mark the unit failed.
func TestServeStopsWithTailSQL(t *testing.T) {
	checkResources(t)

	ready := logged(t, "tailsql ready")

	cfg := serveTestConfig(t, "127.0.0.1:0")
	cfg.TailSQL.Enabled = true
	cfg.TailSQL.StateDir = t.TempDir()

	_, stop := startServe(t, cfg)

	select {
	case <-ready:
	case <-time.After(30 * time.Second):
		t.Fatal("tailsql never became ready")
	}

	require.NoError(t, stop())

	// Its servers read the database file; none may outlive Serve.
	assert.Empty(t, goroutinesIn("hscontrol.runTailSQLService", "hscontrol.serveTailSQL"))
}

// logged returns a channel closed once a log message starting with prefix
// is written, until t ends.
func logged(t *testing.T, prefix string) <-chan struct{} {
	t.Helper()

	seen := make(chan struct{})
	once := sync.OnceFunc(func() { close(seen) })

	old, oldLevel := log.Logger, zerolog.GlobalLevel()
	log.Logger = zerolog.New(io.Discard).
		Hook(zerolog.HookFunc(func(_ *zerolog.Event, _ zerolog.Level, msg string) {
			if strings.HasPrefix(msg, prefix) {
				once()
			}
		}))

	zerolog.SetGlobalLevel(zerolog.InfoLevel)

	t.Cleanup(func() {
		log.Logger = old

		zerolog.SetGlobalLevel(oldLevel)
	})

	return seen
}

// goroutinesIn returns the stacks of the goroutines running in a function
// whose name starts with one of prefixes.
func goroutinesIn(prefixes ...string) []string {
	buf := make([]byte, 1<<22)
	buf = buf[:runtime.Stack(buf, true)]

	var found []string

	for g := range strings.SplitSeq(string(buf), "\n\n") {
		for _, p := range prefixes {
			if strings.Contains(g, "github.com/juanfont/headscale/"+p) {
				found = append(found, g)

				break
			}
		}
	}

	return found
}

// TestServeSignals runs serve's signal handling in a child whose drain
// hangs: SIGHUP during startup does not kill it, the first SIGINT starts
// the drain, a second one ends the process, and SIGQUIT dumps the stacks.
func TestServeSignals(t *testing.T) {
	start := func(t *testing.T, mode string) (*exec.Cmd, *bufio.Reader, *bytes.Buffer) {
		t.Helper()

		//nolint:gosec // this test binary
		cmd := exec.CommandContext(
			t.Context(),
			os.Args[0],
			"-test.run=^TestServeSignalsProcess$",
		)

		cmd.Env = append(os.Environ(), "HEADSCALE_TEST_SIGNALS="+mode)

		var stderr bytes.Buffer

		cmd.Stderr = &stderr

		stdout, err := cmd.StdoutPipe()
		require.NoError(t, err)
		require.NoError(t, cmd.Start())

		out := bufio.NewReader(stdout)
		line, err := out.ReadString('\n')
		require.NoError(t, err)
		require.Equal(t, "ready\n", line)

		return cmd, out, &stderr
	}

	// exited waits for the child, which a broken handler leaves running.
	exited := func(t *testing.T, cmd *exec.Cmd) error {
		t.Helper()

		done := make(chan error, 1)

		go func() { done <- cmd.Wait() }()

		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()

			t.Fatal("the process ignored the signal")

			return nil
		}
	}

	t.Run("second interrupt forces exit", func(t *testing.T) {
		cmd, out, _ := start(t, "drain")

		require.NoError(t, cmd.Process.Signal(syscall.SIGHUP))
		require.NoError(t, cmd.Process.Signal(syscall.SIGINT))

		line, err := out.ReadString('\n')
		require.NoError(t, err, "SIGHUP or the first SIGINT killed the process")
		require.Equal(t, "draining\n", line)

		require.NoError(t, cmd.Process.Signal(syscall.SIGINT))

		var exitErr *exec.ExitError
		require.ErrorAs(t, exited(t, cmd), &exitErr)

		status, ok := exitErr.Sys().(syscall.WaitStatus)
		require.True(t, ok)
		assert.True(t, status.Signaled(), "ended by the signal")
		assert.Equal(t, syscall.SIGINT, status.Signal())
	})

	t.Run("serve still reloads on hangup", func(t *testing.T) {
		cmd, out, _ := start(t, "reload")

		require.NoError(t, cmd.Process.Signal(syscall.SIGHUP))

		line, err := out.ReadString('\n')
		require.NoError(t, err)
		require.Equal(t, "reload\n", line)

		require.NoError(t, cmd.Process.Kill())

		_ = cmd.Wait()
	})

	t.Run("quit dumps stacks", func(t *testing.T) {
		cmd, _, stderr := start(t, "drain")

		require.NoError(t, cmd.Process.Signal(syscall.SIGQUIT))
		require.Error(t, exited(t, cmd))
		assert.Contains(t, stderr.String(), "goroutine ")
	})
}

// TestServeSignalsProcess is the child of TestServeSignals.
func TestServeSignalsProcess(t *testing.T) {
	mode := os.Getenv("HEADSCALE_TEST_SIGNALS")
	if mode == "" {
		t.Skip("child of TestServeSignals")
	}

	ctx, stop := serveSignals(context.Background())
	defer stop()

	if mode == "reload" {
		// As Serve takes SIGHUP once it is ready.
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)

		fmt.Println("ready")
		<-hup
		fmt.Println("reload")
		<-time.After(time.Hour)

		return
	}

	fmt.Println("ready")
	<-ctx.Done()
	fmt.Println("draining")

	// A drain that never ends.
	<-time.After(time.Hour)
}

// TestServeClosesConnectionsAfterTheDeadline: a request that does not
// finish within the shutdown deadline has its connection closed, rather
// than left to its read timeout after Serve returned.
func TestServeClosesConnectionsAfterTheDeadline(t *testing.T) {
	old := shutdownTimeout
	shutdownTimeout = 200 * time.Millisecond

	t.Cleanup(func() { shutdownTimeout = old })

	cfg := serveTestConfig(t, "127.0.0.1:0")
	cfg.Addr = types.ListenAddr(net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t))))

	_, stop := startServe(t, cfg)

	conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", string(cfg.Addr))
	require.NoError(t, err)

	defer conn.Close()

	// Half a request: the connection is active until the rest arrives.
	_, err = conn.Write([]byte("GET /health HTTP/1.1\r\nHost: headscale\r\n"))
	require.NoError(t, err)

	require.NoError(t, stop())

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))

	_, err = conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "the server left the connection open")
}

// TestServeDoesNotWaitForeverOnASession: a map session that never ends
// holds the drain only until the deadline.
func TestServeDoesNotWaitForeverOnASession(t *testing.T) {
	old := shutdownTimeout
	shutdownTimeout = 200 * time.Millisecond

	t.Cleanup(func() { shutdownTimeout = old })

	app, stop := startServe(t, serveTestConfig(t, "127.0.0.1:0"))

	// A session whose cleanup never finishes.
	require.True(t, app.clientStreams.add())

	start := time.Now()

	require.NoError(t, stop())
	assert.Less(t, time.Since(start), 10*time.Second)
}

// TestServeDisconnectsDERPClients: the embedded DERP server's connections
// are hijacked, so Shutdown does not reach them; Serve closes the server.
func TestServeDisconnectsDERPClients(t *testing.T) {
	checkResources(t)

	cfg := serveTestConfig(t, "127.0.0.1:0")
	cfg.Addr = types.ListenAddr(net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t))))

	_, stop := startServe(t, cfg)

	c, err := derphttp.NewClient(
		key.NewNode(),
		"http://"+string(cfg.Addr)+"/derp",
		t.Logf,
		netmon.NewStatic(),
	)
	require.NoError(t, err)

	defer c.Close()

	require.NoError(t, c.Connect(t.Context()))

	_, err = c.Recv()
	require.NoError(t, err, "server info")

	require.NoError(t, stop())

	recv := make(chan error, 1)

	go func() {
		_, err := c.Recv()
		recv <- err
	}()

	select {
	case err := <-recv:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the DERP client is still connected after Serve returned")
	}
}

// TestServeClosesNoiseTunnels: a Noise tunnel is hijacked and runs its own
// HTTP/2 server, which Shutdown does not reach; after Serve returns no
// request gets through on a tunnel opened before.
func TestServeClosesNoiseTunnels(t *testing.T) {
	checkResources(t)

	cfg := serveTestConfig(t, "127.0.0.1:0")
	cfg.Addr = types.ListenAddr(net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t))))

	app, stop := startServe(t, cfg)

	dialer := tsdial.NewDialer(netmon.NewStatic())

	t.Cleanup(func() { _ = dialer.Close() })

	client, err := ts2021.NewClient(ts2021.ClientOpts{
		ServerURL:    "http://" + string(cfg.Addr),
		PrivKey:      key.NewMachine(),
		ServerPubKey: app.NoisePublicKey(),
		Dialer:       dialer,
		Logf:         t.Logf,
	})
	require.NoError(t, err)

	t.Cleanup(func() { _ = client.Close() })

	whoami := func() error {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		resp, err := client.DoWithBody(
			ctx,
			http.MethodGet,
			"/machine/whoami",
			key.NodePublic{},
			nil,
		)
		if err != nil {
			return err
		}

		return resp.Body.Close()
	}

	require.NoError(t, whoami(), "the tunnel works before the stop")
	require.NoError(t, stop())
	require.Error(t, whoami(), "a tunnel outlived Serve")
}

// TestServeRefusesASocketInUse: a second server on the same unix_socket
// fails, and the first one keeps its socket and CLI. A path that is not a
// socket is never removed.
func TestServeRefusesASocketInUse(t *testing.T) {
	t.Run("live socket", func(t *testing.T) {
		first := serveTestConfig(t, "127.0.0.1:0")
		startServe(t, first)

		second := serveTestConfig(t, "127.0.0.1:0")
		second.UnixSocket = first.UnixSocket

		app, err := NewHeadscale(t.Context(), second)
		require.NoError(t, err)

		// Bounded: a second server that took the socket would serve until then.
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		err = app.Serve(ctx)
		require.ErrorIs(t, err, errSocketInUse)

		conn, err := new(net.Dialer).DialContext(t.Context(), "unix", first.UnixSocket)
		require.NoError(t, err, "the first server lost its socket")
		require.NoError(t, conn.Close())
	})

	t.Run("not a socket", func(t *testing.T) {
		cfg := serveTestConfig(t, "127.0.0.1:0")
		require.NoError(t, os.WriteFile(cfg.UnixSocket, []byte("keep"), 0o600))

		app, err := NewHeadscale(t.Context(), cfg)
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		require.Error(t, app.Serve(ctx))
		assert.FileExists(t, cfg.UnixSocket)
	})
}

// TestServeNotifiesSystemd: under Type=notify, systemd starts dependents on
// READY=1, sent once every listener is bound, and learns of the stop from
// STOPPING=1 before the drain.
func TestServeNotifiesSystemd(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "notify")

	conn, err := net.ListenUnixgram(
		"unixgram",
		&net.UnixAddr{Name: sock, Net: "unixgram"},
	)
	require.NoError(t, err)

	defer conn.Close()

	t.Setenv("NOTIFY_SOCKET", sock)

	next := func() string {
		t.Helper()

		require.NoError(t, conn.SetReadDeadline(time.Now().Add(10*time.Second)))

		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		require.NoError(t, err)

		return string(buf[:n])
	}

	app, stop := startServe(t, serveTestConfig(t, "127.0.0.1:0"))
	assert.Equal(t, "READY=1", next())
	assert.True(t, app.ready.Load(), "/ready passes once systemd is told")

	require.NoError(t, stop())
	assert.Equal(t, "STOPPING=1", next())
	assert.False(t, app.ready.Load(), "/ready fails from the stop on")
}

// checkResources fails t if a goroutine it started outlives it. os/signal's
// loop starts with the first Notify, which Serve makes, and runs for the
// process, so it starts here first.
func checkResources(t *testing.T) {
	t.Helper()

	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGWINCH)
	signal.Stop(c)

	tstest.ResourceCheck(t)
}

// TestServeStopsThePolicyWatch: the watch on a policy file reloads the
// policy and calls Change; it ends with Serve, before the state closes.
func TestServeStopsThePolicyWatch(t *testing.T) {
	checkResources(t)

	cfg := serveTestConfig(t, "127.0.0.1:0")
	cfg.Policy.Mode = types.PolicyModeFile
	cfg.Policy.Path = filepath.Join(t.TempDir(), "policy.hujson")
	require.NoError(t, os.WriteFile(cfg.Policy.Path, []byte("{}"), 0o600))

	_, stop := startServe(t, cfg)

	require.NoError(t, stop())
	assert.Empty(
		t,
		goroutinesIn(
			"hscontrol/util.watchFile",
			"hscontrol.(*Headscale).startPolicyWatch",
		),
	)
}
