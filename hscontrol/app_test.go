package hscontrol

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/libdns/cloudflare"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewHeadscaleDNSProvider pins that startup builds the provider
// dns.challenge.provider names, reading its secrets, unless Go set one, and
// refuses one that cannot keep node certificates apart.
func TestNewHeadscaleDNSProvider(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(token, []byte("from-file\n"), 0o600))

	oneAccount := map[string]any{
		"name": "acmedns", "username": "u", "password": "p",
		"subdomain": "s", "server_url": "https://auth.acme-dns.io",
	}
	goOnly := &cloudflare.Provider{APIToken: "go-only"}
	goOnlyAcmeDNS, err := dns.NewProvider("acmedns", oneAccount,
		func(string) (any, bool) { return nil, false },
		func(_, v string) (string, error) { return v, nil })
	require.NoError(t, err)

	tests := []struct {
		name         string
		challenge    types.DNSChallengeConfig
		certificates bool
		wantToken    string
		wantErr      string
	}{
		{
			name: "built from settings",
			challenge: types.DNSChallengeConfig{
				ProviderSettings: map[string]any{
					"name":      "cloudflare",
					"api_token": "file:" + token,
				},
			},
			wantToken: "from-file",
		},
		{
			name: "go-only provider wins",
			challenge: types.DNSChallengeConfig{
				ProviderSettings: map[string]any{
					"name":      "cloudflare",
					"api_token": "settings",
				},
				Provider: goOnly,
			},
			wantToken: "go-only",
		},
		{
			name: "unreadable secret",
			//nolint:gosec // a missing file, not a credential
			challenge: types.DNSChallengeConfig{
				ProviderSettings: map[string]any{
					"name":      "cloudflare",
					"api_token": "file:/nonexistent",
				},
			},
			wantErr: "dns.challenge.provider.api_token: ",
		},
		{
			name:         "one acme-dns account for node certificates",
			challenge:    types.DNSChallengeConfig{ProviderSettings: oneAccount},
			certificates: true,
			wantErr:      "for acmedns: ",
		},
		{
			name:         "go-only provider named by its type",
			challenge:    types.DNSChallengeConfig{Provider: goOnlyAcmeDNS},
			certificates: true,
			wantErr:      "for *dns.acmeDNS: ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validConfig(t)
			cfg.DNSConfig.MagicDNS = true
			cfg.DNSConfig.BaseDomain = "ts.example.com"
			cfg.DNSConfig.Certificates.Enabled = tt.certificates
			cfg.DNSConfig.Challenge = tt.challenge

			app, err := NewHeadscale(t.Context(), &cfg)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)
			t.Cleanup(func() { _ = app.state.Close() })

			provider, ok := cfg.DNSProvider().(*cloudflare.Provider)
			require.True(t, ok, "provider is %T", cfg.DNSProvider())
			assert.Equal(t, tt.wantToken, provider.APIToken)
		})
	}
}

// TestNewHeadscaleSecrets pins that startup reads a file: secret only where
// it is used, and that one it cannot read stops startup, even when OIDC may
// be unavailable.
func TestNewHeadscaleSecrets(t *testing.T) {
	missing := types.Secret("file:" + filepath.Join(t.TempDir(), "missing"))

	tests := []struct {
		name    string
		set     func(*types.Config)
		wantErr string
		noFiles bool // fails before startup writes anything
	}{
		{
			name: "oidc client secret file missing, fallback allowed",
			set: func(c *types.Config) {
				// Unreachable, so discovery would fail and fall back, were the
				// secret read only there.
				c.OIDC.Issuer = "http://127.0.0.1:1"
				c.OIDC.ClientID = "headscale"
				c.OIDC.ClientSecret = missing
				c.OIDC.RequireProviderAtStartup = false
			},
			wantErr: "oidc.client_secret: ",
			noFiles: true,
		},
		{
			name: "oidc client secret file missing, oidc required",
			set: func(c *types.Config) {
				c.OIDC.Issuer = "http://127.0.0.1:1"
				c.OIDC.ClientID = "headscale"
				c.OIDC.ClientSecret = missing
				c.OIDC.RequireProviderAtStartup = true
			},
			wantErr: "oidc.client_secret: ",
			noFiles: true,
		},
		{
			name: "postgres pass file missing",
			set: func(c *types.Config) {
				c.Database.Type = types.DatabasePostgres
				c.Database.Postgres = types.PostgresConfig{
					Host: "127.0.0.1",
					Port: 1,
					Name: "headscale",
					Pass: missing,
				}
			},
			wantErr: "database.postgres.pass: ",
		},
		{
			name: "inactive consumers read nothing",
			set: func(c *types.Config) {
				c.Database.Postgres.Pass = missing
				c.OIDC.ClientSecret = missing
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validConfig(t)
			tmpDir := filepath.Dir(cfg.Noise.PrivateKeyPath)
			tt.set(&cfg)

			app, err := NewHeadscale(t.Context(), &cfg)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				require.ErrorContains(t, err, "readable by the user running headscale")
				// Read before connecting: a connection error would not name the key.
				assert.NotContains(t, err.Error(), "connect")

				if tt.noFiles {
					entries, err := os.ReadDir(tmpDir)
					require.NoError(t, err)
					assert.Empty(
						t,
						entries,
						"no noise key or database before the secret is read",
					)
				}

				return
			}

			require.NoError(t, err)
			t.Cleanup(func() { _ = app.state.Close() })
		})
	}
}

// validConfig is config.Default with a local server URL, its files under a
// fresh temp dir, the policy in the database, DNS off, and the batcher
// quick and single-threaded, and the node store batching briefly, for
// tests.
func validConfig(t *testing.T) types.Config {
	t.Helper()

	dir := t.TempDir()
	v4 := netip.MustParsePrefix("100.64.0.0/10")
	v6 := netip.MustParsePrefix("fd7a:115c:a1e0::/48")

	cfg := config.Default()
	cfg.ServerURL = "http://localhost:8080"
	cfg.AutoUpdate.CheckClientVersions = false
	cfg.Noise.PrivateKeyPath = filepath.Join(dir, "noise_private.key")
	cfg.Database.Type = types.DatabaseSqlite
	cfg.Database.Sqlite.Path = filepath.Join(dir, "headscale_test.db")
	cfg.Prefixes.V4 = &v4
	cfg.Prefixes.V6 = &v6
	cfg.Policy.Mode = types.PolicyModeDB
	cfg.DNSConfig.MagicDNS = false
	cfg.DNSConfig.OverrideLocalDNS = false
	cfg.DNSConfig.BaseDomain = ""
	cfg.Tuning.BatchChangeDelay = 100 * time.Millisecond
	cfg.Tuning.BatcherWorkers = 1
	cfg.Tuning.NodeStoreBatchSize = state.TestBatchSize
	cfg.Tuning.NodeStoreBatchTimeout = state.TestBatchTimeout

	return cfg
}

// TestNewHeadscaleRejectsInvalidConfig: a configuration Validate rejects
// stops startup before anything is written.
func TestNewHeadscaleRejectsInvalidConfig(t *testing.T) {
	for _, tt := range []struct {
		name string
		set  func(*types.Config)
		key  string
	}{
		{name: "derp url", set: func(c *types.Config) { c.DERP.URLs = []types.HTTPURL{"ftp://h/map"} }, key: "derp.urls[0]"},
		{name: "zero prefix", set: func(c *types.Config) { c.Prefixes.V4 = &netip.Prefix{} }, key: "prefixes.v4"},
		{name: "zero trusted proxy", set: func(c *types.Config) { c.TrustedProxies = []netip.Prefix{{}} }, key: "trusted_proxies[0]"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validConfig(t)
			tt.set(&cfg)

			_, err := NewHeadscale(t.Context(), &cfg)
			require.ErrorContains(t, err, tt.key)
			require.ErrorIs(t, err, types.ErrConfig)

			entries, err := os.ReadDir(filepath.Dir(cfg.Noise.PrivateKeyPath))
			require.NoError(t, err)
			assert.Empty(t, entries, "no noise key or database")
		})
	}
}

// TestNewHeadscaleRejectsSharedKey: noise and DERP keys that resolve to
// one file stop startup before anything is written, set from Go or loaded.
func TestNewHeadscaleRejectsSharedKey(t *testing.T) {
	shared := func(t *testing.T) (types.Config, string) {
		t.Helper()

		cfg := validConfig(t)
		dir := filepath.Dir(cfg.Database.Sqlite.Path)
		cfg.ConfigDir = dir
		cfg.Noise.PrivateKeyPath = "shared.key"
		cfg.DERP.Server.Enabled = true
		cfg.DERP.Server.RegionID = 999
		cfg.DERP.Server.STUNAddr = ":3478"
		cfg.DERP.Server.PrivateKeyPath = filepath.Join(dir, "shared.key")

		return cfg, dir
	}

	t.Run("go", func(t *testing.T) {
		cfg, dir := shared(t)

		_, err := NewHeadscale(t.Context(), &cfg)
		require.ErrorContains(
			t,
			err,
			"derp.server.private_key_path must differ from noise.private_key_path",
		)

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Empty(t, entries, "no key or database")
	})

	t.Run("go without config dir", func(t *testing.T) {
		cfg, dir := shared(t)
		cfg.ConfigDir = ""

		t.Chdir(dir)

		_, err := NewHeadscale(t.Context(), &cfg)
		require.ErrorContains(
			t,
			err,
			"derp.server.private_key_path must differ from noise.private_key_path",
		)

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Empty(t, entries, "no key or database")
	})

	t.Run("loaded", func(t *testing.T) {
		cfg, dir := shared(t)

		out, err := config.Marshal(&cfg, ".yaml")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "config.yaml"), out, 0o600))

		l, err := config.Load(filepath.Join(dir, "config.yaml"), true, nil)
		require.NoError(t, err)

		_, err = NewHeadscale(t.Context(), l.Config)
		require.ErrorContains(
			t,
			err,
			"derp.server.private_key_path must differ from noise.private_key_path",
		)

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, entries, 1, "no key or database")
		assert.Equal(t, "config.yaml", entries[0].Name())
	})
}

// TestNewHeadscaleWarnsBeforeRejecting: the advisories are logged even when
// the configuration is rejected; one may explain the error.
func TestNewHeadscaleWarnsBeforeRejecting(t *testing.T) {
	buf := captureLog(t, zerolog.WarnLevel)

	cfg := validConfig(t)
	cfg.DNSConfig.Nameservers.Global = []string{"https://dns.example.com:port"}
	cfg.Tuning.BatchChangeDelay = 0

	warnings := config.Warnings(&cfg)
	require.NotEmpty(t, warnings)

	_, err := NewHeadscale(t.Context(), &cfg)
	require.ErrorContains(t, err, "tuning.batch_change_delay must be positive")
	assert.Len(t, buf.entries(t, warnings[0]), 1)
}

// TestNewHeadscaleGoOnlyProvider: an embedder's provider serves node
// certificates without a provider name.
func TestNewHeadscaleGoOnlyProvider(t *testing.T) {
	provider := &cloudflare.Provider{APIToken: "go-only"}

	cfg := validConfig(t)
	cfg.DNSConfig.MagicDNS = true
	cfg.DNSConfig.BaseDomain = "ts.example.com"
	cfg.DNSConfig.Certificates.Enabled = true
	cfg.DNSConfig.Challenge.Provider = provider

	app, err := NewHeadscale(t.Context(), &cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = app.state.Close() })

	assert.Same(t, provider, cfg.DNSProvider())
}

// openFiles counts this process's descriptors open on path or its SQLite
// side files. Linux only.
func openFiles(t *testing.T, path string) int {
	t.Helper()

	if runtime.GOOS != "linux" {
		t.Skip("reads /proc/self/fd")
	}

	fds, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)

	n := 0

	for _, fd := range fds {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", fd.Name()))
		if err == nil && strings.HasPrefix(target, path) {
			n++
		}
	}

	return n
}

// TestNewHeadscaleClosesTheDatabaseOnError: a startup that fails after the
// database opened closes it, so nothing keeps the file or its lock.
// https://github.com/juanfont/headscale/issues/1747
func TestNewHeadscaleClosesTheDatabaseOnError(t *testing.T) {
	tests := []struct {
		name string
		edit func(t *testing.T, cfg *types.Config)
	}{
		{
			// Fails in NewState, after migrations.
			name: "invalid policy",
			edit: func(t *testing.T, cfg *types.Config) {
				t.Helper()

				path := filepath.Join(t.TempDir(), "policy.hujson")
				require.NoError(
					t,
					os.WriteFile(path, []byte(`{"acls": [{"action": "nope"}]}`), 0o600),
				)

				cfg.Policy.Mode = types.PolicyModeFile
				cfg.Policy.Path = path
			},
		},
		{
			// Fails in NewHeadscale, after NewState.
			name: "unavailable OIDC",
			edit: func(t *testing.T, cfg *types.Config) {
				t.Helper()

				issuer := httptest.NewServer(http.NotFoundHandler())
				t.Cleanup(issuer.Close)

				cfg.OIDC.Issuer = types.HTTPURL(issuer.URL)
				cfg.OIDC.ClientID = "id"
				cfg.OIDC.ClientSecret = "secret"
				cfg.OIDC.RequireProviderAtStartup = true
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validConfig(t)
			tt.edit(t, &cfg)

			_, err := NewHeadscale(t.Context(), &cfg)
			require.Error(t, err)

			assert.Zero(t, openFiles(t, cfg.Database.Sqlite.Path), "database still open")
		})
	}
}

// TestNewHeadscaleTwiceWithVerifyClients: the derpverify scheme lives on the
// process-wide default transport; a second server in one process, as an
// embedder or a test makes, must not panic registering it again.
func TestNewHeadscaleTwiceWithVerifyClients(t *testing.T) {
	for range 2 {
		cfg := serveTestConfig(t, "127.0.0.1:0")
		cfg.DERP.Server.VerifyClients = true

		require.NotPanics(t, func() {
			_, err := NewHeadscale(t.Context(), cfg)
			require.NoError(t, err)
		})
	}
}

// TestNewHeadscaleStopsOnCancel: a stop signal during startup ends a held
// OIDC discovery at once, rather than after its timeout or by falling back
// to CLI login and starting anyway.
func TestNewHeadscaleStopsOnCancel(t *testing.T) {
	issuer := httptest.NewServer(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}),
	)
	t.Cleanup(issuer.Close)

	cfg := validConfig(t)
	cfg.OIDC.Issuer = types.HTTPURL(issuer.URL)
	cfg.OIDC.ClientID = "id"
	cfg.OIDC.ClientSecret = "secret"
	cfg.OIDC.RequireProviderAtStartup = false

	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)

	start := time.Now()
	_, err := NewHeadscale(ctx, &cfg)

	require.ErrorIs(t, err, context.Canceled)
	assert.Less(t, time.Since(start), 10*time.Second)
	assert.Zero(t, openFiles(t, cfg.Database.Sqlite.Path), "database still open")
}

// TestNewHeadscaleCancelledBeforeStart: a stop that comes before startup
// is reported as the stop, and leaves the database closed.
func TestNewHeadscaleCancelledBeforeStart(t *testing.T) {
	cfg := validConfig(t)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := NewHeadscale(ctx, &cfg)
	require.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, openFiles(t, cfg.Database.Sqlite.Path), "database still open")
}
