// Package servertest provides an in-process test harness for Headscale's
// control plane. It wires a real Headscale server to real Tailscale
// [controlclient.Direct] instances, enabling fast, deterministic tests
// of the full control protocol without Docker or separate processes.
package servertest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	hscontrol "github.com/juanfont/headscale/hscontrol"
	"github.com/juanfont/headscale/hscontrol/config"
	hsdns "github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"tailscale.com/derp/derpserver"
	"tailscale.com/envknob"
	"tailscale.com/net/memnet"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// TestServer is an in-process Headscale control server suitable for
// use with Tailscale's [controlclient.Direct].
//
// Control traffic uses tailscale.com/net/memnet and stays in-process. The
// DERP and STUN servers that real clients need listen on loopback.
type TestServer struct {
	App *hscontrol.Headscale
	URL string

	// SocketPath is a real unix socket that serves the APIs as the socket
	// of `headscale serve` does: no TLS, no credential.
	SocketPath string

	memNet     *memnet.Network
	ln         net.Listener
	httpServer *http.Server
	// socketServer serves SocketPath; socketClient reaches it.
	socketServer *http.Server
	socketClient *http.Client
	st           *state.State
	cfg          *types.Config
}

// ServerOption configures a [TestServer].
type ServerOption func(*serverConfig)

type serverConfig struct {
	batchDelay            time.Duration
	bufferedChanSize      int
	ephemeralTimeout      time.Duration
	nodeExpiry            time.Duration
	batcherWorkers        int
	nodeStoreBatchTimeout time.Duration
	registerCacheExpiry   time.Duration
	taildropEnabled       bool
	logTailEnabled        bool
	realListener          bool
	magicDNSDomain        string
	dnsResolvers          []string
	certProvider          hsdns.Provider
	prefixV4              netip.Prefix
	// revokedRetention is nil for the default; 0 is a value of its own.
	revokedRetention *time.Duration
	policyFile       string
	connectedSeen    func() time.Time
}

func defaultServerConfig() *serverConfig {
	return &serverConfig{
		batchDelay:       50 * time.Millisecond,
		bufferedChanSize: 30,
		batcherWorkers:   1,
		ephemeralTimeout: 30 * time.Second,
		taildropEnabled:  true,
		prefixV4:         netip.MustParsePrefix("100.64.0.0/10"),
	}
}

// WithConnectedSeen sets the last seen that API v0 reports for a connected
// node, so the minute a test expects is the one the server prints.
func WithConnectedSeen(now func() time.Time) ServerOption {
	return func(c *serverConfig) { c.connectedSeen = now }
}

// WithPolicyFile reads the policy from path, and watches it as a server does.
func WithPolicyFile(path string) ServerOption {
	return func(c *serverConfig) { c.policyFile = path }
}

// WithBatchDelay sets the batcher's change coalescing delay.
func WithBatchDelay(d time.Duration) ServerOption {
	return func(c *serverConfig) { c.batchDelay = d }
}

// WithBufferedChanSize sets the per-node map session channel buffer.
func WithBufferedChanSize(n int) ServerOption {
	return func(c *serverConfig) { c.bufferedChanSize = n }
}

// WithBatcherWorkers sets the number of batcher worker goroutines.
// Defaults to 1 for deterministic tests; pass
// [types.DefaultBatcherWorkers] to match production concurrency.
func WithBatcherWorkers(n int) ServerOption {
	return func(c *serverConfig) { c.batcherWorkers = n }
}

// WithNodeStoreBatchTimeout overrides the server's default write-batch wait.
func WithNodeStoreBatchTimeout(d time.Duration) ServerOption {
	return func(c *serverConfig) { c.nodeStoreBatchTimeout = d }
}

// WithRegisterCacheExpiration sets how long an auth request waits for an
// answer.
func WithRegisterCacheExpiration(d time.Duration) ServerOption {
	return func(c *serverConfig) { c.registerCacheExpiry = d }
}

// WithEphemeralTimeout sets the ephemeral node inactivity timeout.
func WithEphemeralTimeout(d time.Duration) ServerOption {
	return func(c *serverConfig) { c.ephemeralTimeout = d }
}

// WithNodeExpiry sets the default node key expiry duration.
func WithNodeExpiry(d time.Duration) ServerOption {
	return func(c *serverConfig) { c.nodeExpiry = d }
}

// WithRevokedRetention sets credentials.revoked_retention; 0 keeps the
// record of a revoked credential for ever.
func WithRevokedRetention(d time.Duration) ServerOption {
	return func(c *serverConfig) { c.revokedRetention = &d }
}

// WithRealListener binds the HTTP API to a real loopback TCP port instead of
// the in-process memnet, so external processes — the Tailscale SDK over a real
// socket, tscli, OpenTofu — can reach the API. The Noise/[TestClient] control
// path still uses memnet, so this is for REST/API tests only.
func WithRealListener() ServerOption {
	return func(c *serverConfig) { c.realListener = true }
}

// WithTaildropEnabled toggles the Taildrop file-sharing feature.
// Defaults to true to match production. Pass false to verify
// behaviour when an operator has switched the toggle off — e.g.
// that [tailcfg.CapabilityFileSharing] is withheld from the
// always-on baseline.
func WithTaildropEnabled(enabled bool) ServerOption {
	return func(c *serverConfig) { c.taildropEnabled = enabled }
}

// WithMagicDNS enables MagicDNS under domain.
func WithMagicDNS(domain string) ServerOption {
	return func(c *serverConfig) { c.magicDNSDomain = domain }
}

// WithPrefixV4 sets prefixes.v4, the range node IPv4 addresses come from.
func WithPrefixV4(p netip.Prefix) ServerOption {
	return func(c *serverConfig) { c.prefixV4 = p }
}

// WithCertificates enables node certificates (dns.certificates) with
// provider publishing the challenges. It needs [WithMagicDNS]; the
// propagation check is off because the provider is not real DNS.
func WithCertificates(provider hsdns.Provider) ServerOption {
	return func(c *serverConfig) { c.certProvider = provider }
}

// WithDNSResolvers sets the global DNS resolvers, overriding the nodes'
// local DNS.
func WithDNSResolvers(addrs ...string) ServerOption {
	return func(c *serverConfig) { c.dnsResolvers = addrs }
}

// WithLogTailEnabled sets logtail.enabled, so the server leaves client log
// uploads alone instead of telling clients to disable them.
func WithLogTailEnabled() ServerOption {
	return func(c *serverConfig) { c.logTailEnabled = true }
}

// NewServer creates and starts a Headscale test server.
// The server is fully functional and accepts real Tailscale control
// protocol connections over Noise.
func NewServer(tb testing.TB, opts ...ServerOption) *TestServer {
	tb.Helper()

	sc := defaultServerConfig()
	for _, o := range opts {
		o(sc)
	}

	tmpDir := tb.TempDir()

	prefixV4 := sc.prefixV4
	prefixV6 := netip.MustParsePrefix("fd7a:115c:a1e0::/48")

	cfg := config.Default()
	// Placeholder; updated below once the in-memory server starts.
	cfg.ServerURL = "http://localhost:0"
	cfg.Noise.PrivateKeyPath = tmpDir + "/noise_private.key"
	cfg.Node.Expiry = sc.nodeExpiry
	cfg.Prefixes.V4 = &prefixV4
	cfg.Prefixes.V6 = &prefixV6
	cfg.Database.Type = types.DatabaseSqlite
	cfg.Database.Sqlite.Path = tmpDir + "/headscale_test.db"
	cfg.Policy.Mode = types.PolicyModeDB
	// Tests never reach pkgs.tailscale.com.
	cfg.AutoUpdate.CheckClientVersions = false
	// Tests poll the API faster than a client may; hscontrol tests the limit.
	cfg.API.RateLimit.Requests = 0
	cfg.Taildrop.Enabled = sc.taildropEnabled
	cfg.LogTail.Enabled = sc.logTailEnabled
	cfg.Tuning.BatchChangeDelay = sc.batchDelay
	cfg.Tuning.BatcherWorkers = sc.batcherWorkers
	cfg.Tuning.NodeMapSessionBufferedChanSize = sc.bufferedChanSize

	if sc.revokedRetention != nil {
		cfg.Credentials.RevokedRetention = *sc.revokedRetention
	}

	if sc.policyFile != "" {
		cfg.Policy = types.PolicyConfig{Mode: types.PolicyModeFile, Path: sc.policyFile}
	}

	if sc.registerCacheExpiry > 0 {
		cfg.Tuning.RegisterCacheExpiration = sc.registerCacheExpiry
	}

	if sc.nodeStoreBatchTimeout > 0 {
		cfg.Tuning.NodeStoreBatchTimeout = sc.nodeStoreBatchTimeout
	}

	// Off unless an option sets them: tests get no DNS they did not ask
	// for.
	cfg.DNSConfig.MagicDNS = false
	cfg.DNSConfig.OverrideLocalDNS = false
	cfg.DNSConfig.BaseDomain = ""

	if sc.magicDNSDomain != "" {
		cfg.DNSConfig.MagicDNS = true
		cfg.DNSConfig.BaseDomain = sc.magicDNSDomain
	}

	if sc.certProvider != nil {
		cfg.DNSConfig.Certificates = types.CertificatesConfig{
			Enabled: true,
			Zone:    cfg.DNSConfig.BaseDomain,
		}
		cfg.DNSConfig.Challenge.Provider = sc.certProvider
		cfg.DNSConfig.Challenge.PropagationTimeout = 0
	}

	if len(sc.dnsResolvers) > 0 {
		cfg.DNSConfig.OverrideLocalDNS = true
		cfg.DNSConfig.Nameservers.Global = sc.dnsResolvers
	}

	return start(tb, cfg, sc.ephemeralTimeout, sc.realListener, sc.connectedSeen)
}

// NewServerFromConfig starts cfg, as loaded, as a test server. Only the
// server URL, set to the in-memory listener, and the DERP map, set
// in-process, differ from serving cfg; the DERP map is never fetched.
// [hscontrol.Headscale.Serve] never runs: no configured listeners, no
// scheduled tasks, and the unix socket is a temporary one, not
// cfg.UnixSocket, so this is not `headscale serve`.
func NewServerFromConfig(tb testing.TB, cfg types.Config) *TestServer {
	tb.Helper()

	return start(tb, cfg, cfg.Node.Ephemeral.InactivityTimeout, false, nil)
}

// start runs cfg through [hscontrol.NewHeadscale], then sets the ephemeral
// timeout and starts the server's subsystems and listener.
func start(
	tb testing.TB,
	cfg types.Config,
	ephemeralTimeout time.Duration,
	realListener bool,
	connectedSeen func() time.Time,
) *TestServer {
	tb.Helper()

	app, err := hscontrol.NewHeadscale(tb.Context(), &cfg)
	if err != nil {
		tb.Fatalf("servertest: NewHeadscale: %v", err)
	}

	if connectedSeen != nil {
		app.SetConnectedSeenForTest(tb, connectedSeen)
	}

	// Validate's floor is for clients that reconnect over real networks;
	// tests shorten it once the configuration has been validated.
	cfg.Node.Ephemeral.InactivityTimeout = ephemeralTimeout

	// Registered first so clients, HTTP, and background subsystems stop first.
	tb.Cleanup(func() {
		err := app.GetState().Close()
		if err != nil {
			tb.Errorf("servertest: close state: %v", err)
		}
	})

	// A DERP and a STUN server on loopback, so a real client finds its
	// endpoints at once and reaches its peers on the first handshake instead
	// of waiting out its retries. Its sockets must not be bound to the
	// interface of the default route, or nothing reaches 127.0.0.1, and it
	// must not wait for a port mapper on the gateway either.
	clientNetOnce.Do(func() {
		netns.SetEnabled(false)
		envknob.Setenv("TS_DISABLE_PORTMAPPER", "true")
	})

	derpNode := startDERP(tb)

	app.GetState().SetDERPMap(&tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			900: {
				RegionID:   900,
				RegionCode: "test",
				RegionName: "Test Region",
				Nodes:      []*tailcfg.DERPNode{derpNode},
			},
		},
	})

	// Start subsystems.
	app.StartBatcherForTest(tb)
	app.StartEphemeralGCForTest(tb)
	app.StartPolicyWatchForTest(tb)

	// Start the HTTP server. By default it binds an in-memory network so all
	// TCP connections stay in-process; WithRealListener swaps in a real loopback
	// port so external binaries can connect.
	var (
		memNetwork memnet.Network
		ln         net.Listener
	)

	if realListener {
		var lc net.ListenConfig

		ln, err = lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	} else {
		ln, err = memNetwork.Listen("tcp", "127.0.0.1:443")
	}

	if err != nil {
		tb.Fatalf("servertest: Listen: %v", err)
	}

	httpServer := &http.Server{
		Handler:           app.HTTPHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go httpServer.Serve(ln) //nolint:errcheck // will return on Close

	// Not tb.TempDir: a socket path is limited to about 100 bytes, and a test
	// name can be longer.
	socketDir, err := os.MkdirTemp("", "hs-sock-") //nolint:usetesting // see above
	if err != nil {
		tb.Fatalf("servertest: socket dir: %v", err)
	}

	tb.Cleanup(func() { _ = os.RemoveAll(socketDir) })

	socketPath := filepath.Join(socketDir, "headscale.sock")

	socketLn, err := new(
		net.ListenConfig,
	).Listen(context.Background(), "unix", socketPath)
	if err != nil {
		tb.Fatalf("servertest: socket: %v", err)
	}

	socketServer := &http.Server{
		Handler:           app.SocketHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go socketServer.Serve(socketLn) //nolint:errcheck // will return on Close

	serverURL := "http://" + ln.Addr().String()

	ts := &TestServer{
		App:          app,
		URL:          serverURL,
		SocketPath:   socketPath,
		memNet:       &memNetwork,
		ln:           ln,
		httpServer:   httpServer,
		socketServer: socketServer,
		socketClient: &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "unix", socketPath)
			},
		}},
		st:  app.GetState(),
		cfg: &cfg,
	}

	tb.Cleanup(ts.Close)

	// Now update the config to point at the real URL so that
	// MapResponse.ControlURL etc. are correct.
	app.SetServerURLForTest(tb, serverURL)

	return ts
}

// State returns the server's state manager for creating users,
// nodes, and pre-auth keys.
func (s *TestServer) State() *state.State {
	return s.st
}

// Close shuts down the in-memory HTTP server and listener.
// Subsystem cleanup (batcher, ephemeral GC) is handled by
// [testing.TB.Cleanup] callbacks registered in [hscontrol.Headscale.StartBatcherForTest] and
// [hscontrol.Headscale.StartEphemeralGCForTest].
func (s *TestServer) Close() {
	s.httpServer.Close()
	s.ln.Close()
	s.socketServer.Close()
	s.socketClient.CloseIdleConnections()
}

// SocketClient is an HTTP client that reaches the server through
// SocketPath, whatever host a URL names.
func (s *TestServer) SocketClient() *http.Client {
	return s.socketClient
}

// MemNet returns the in-memory network used by this server,
// so that [TestClient] dialers can be wired to it.
func (s *TestServer) MemNet() *memnet.Network {
	return s.memNet
}

// SetExtraRecords replaces the extra DNS records and sends them to every
// node, as a reload of dns.extra_records_path does.
func (s *TestServer) SetExtraRecords(records []tailcfg.DNSRecord) {
	s.cfg.SetExtraRecords(records)
	s.App.Change(change.ExtraRecords())
}

// CreateUser creates a test user and returns it.
func (s *TestServer) CreateUser(tb testing.TB, name string) *types.User {
	tb.Helper()

	u, _, err := s.st.CreateUser(types.User{Name: name})
	if err != nil {
		tb.Fatalf("servertest: CreateUser(%q): %v", name, err)
	}

	return u
}

// ApproveAuth registers the pending login authID to user through the v1
// API, as `headscale auth register` does.
//
// TODO(0.33): remove with /api/v1: register through API v0.
func (s *TestServer) ApproveAuth(ctx context.Context, authID, user string) error {
	apiKey, _, err := s.st.CreateAPIKey(nil)
	if err != nil {
		return fmt.Errorf("servertest: ApproveAuth: %w", err)
	}

	body, err := json.Marshal(map[string]string{"authId": authID, "user": user})
	if err != nil {
		return fmt.Errorf("servertest: ApproveAuth: %w", err)
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		s.URL+"/api/v1/auth/register",
		bytes.NewReader(body),
	)
	if err != nil {
		return fmt.Errorf("servertest: ApproveAuth: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Transport: &http.Transport{DialContext: s.memNet.Dial}}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("servertest: ApproveAuth: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(resp.Body)

		//nolint:err113
		return fmt.Errorf(
			"servertest: ApproveAuth: %d: %s",
			resp.StatusCode,
			bytes.TrimSpace(msg),
		)
	}

	return nil
}

// CreateAPIKey mints an API key string (the Bearer/Basic credential). When
// owner is non-nil the key is owned by that user, so the v2 API mints
// user-owned (untagged) auth keys on its behalf.
func (s *TestServer) CreateAPIKey(tb testing.TB, owner *types.User) string {
	tb.Helper()

	keyStr, key, err := s.st.CreateAPIKey(nil)
	if err != nil {
		tb.Fatalf("servertest: CreateAPIKey: %v", err)
	}

	if owner != nil {
		err := s.st.SetAPIKeyUser(key.ID, types.UserID(owner.ID))
		if err != nil {
			tb.Fatalf("servertest: SetAPIKeyUser: %v", err)
		}
	}

	return keyStr
}

// CreateRegisteredNode mints a registered node (allocated IPs, registered
// method) in BOTH the database and the in-memory NodeStore, then returns its
// view. The v2 device endpoints resolve nodes via State.GetNodeByID, which reads
// the NodeStore, so a DB-only node would be invisible to them.
func (s *TestServer) CreateRegisteredNode(
	tb testing.TB,
	owner *types.User,
	hostname ...string,
) types.NodeView {
	tb.Helper()

	node := s.st.CreateRegisteredNodeForTest(owner, hostname...)
	// CreateRegisteredNodeForTest sets UserID and AuthKeyID but leaves the
	// associations unloaded; the device response renders the owner login and,
	// once tagged, the login that made its key, so attach both.
	node.User = owner

	pak, err := s.st.GetPreAuthKeyByID(*node.AuthKeyID)
	if err != nil {
		tb.Fatalf("servertest: GetPreAuthKeyByID: %v", err)
	}

	node.AuthKey = pak.AsCredential()

	return s.st.PutNodeInStoreForTest(*node)
}

// CreatePreAuthKey creates a reusable pre-auth key for the given user.
func (s *TestServer) CreatePreAuthKey(tb testing.TB, userID types.UserID) string {
	tb.Helper()
	return s.createPreAuthKey(tb, userID, true, false, nil)
}

// CreateTaggedPreAuthKey creates a reusable pre-auth key with ACL tags.
func (s *TestServer) CreateTaggedPreAuthKey(
	tb testing.TB,
	userID types.UserID,
	tags []string,
) string {
	tb.Helper()
	return s.createPreAuthKey(tb, userID, true, false, tags)
}

// CreateEphemeralPreAuthKey creates an ephemeral pre-auth key.
func (s *TestServer) CreateEphemeralPreAuthKey(
	tb testing.TB,
	userID types.UserID,
) string {
	tb.Helper()
	return s.createPreAuthKey(tb, userID, false, true, nil)
}

func (s *TestServer) createPreAuthKey(
	tb testing.TB,
	userID types.UserID,
	reusable, ephemeral bool,
	tags []string,
) string {
	tb.Helper()

	pak, err := s.st.CreatePreAuthKey(&userID, reusable, ephemeral, nil, tags)
	if err != nil {
		tb.Fatalf("servertest: createPreAuthKey: %v", err)
	}

	return pak.Key
}

// clientNetOnce sets the process-wide switches of real clients once: the
// clients of a test running in parallel read them.
var clientNetOnce sync.Once

// startDERP runs a DERP and a STUN server on loopback for the life of tb and
// returns the node of the DERP map that points at them.
func startDERP(tb testing.TB) *tailcfg.DERPNode {
	tb.Helper()

	var lc net.ListenConfig

	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("servertest: DERP listen: %v", err)
	}

	d := derpserver.New(key.NewNode(), logger.Discard)
	srv := httptest.NewUnstartedServer(derpserver.Handler(d))
	srv.Listener.Close()
	srv.Listener = ln
	// DERP upgrades an HTTP/1.1 connection; HTTP/2 would refuse it.
	srv.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	srv.StartTLS()

	stunAddr, stopSTUN := stuntest.Serve(tb)

	tb.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
		d.Close()
		stopSTUN()
	})

	tcp, _ := ln.Addr().(*net.TCPAddr)

	return &tailcfg.DERPNode{
		Name:             "test0",
		RegionID:         900,
		HostName:         "127.0.0.1",
		IPv4:             "127.0.0.1",
		IPv6:             "none",
		DERPPort:         tcp.Port,
		STUNPort:         stunAddr.Port,
		STUNTestIP:       "127.0.0.1",
		InsecureForTests: true,
	}
}
