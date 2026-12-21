package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errTestSentinel = errors.New("sentinel")

// OK
// server_url: headscale.com, base: clients.headscale.com
// server_url: headscale.com, base: headscale.net
//
// NOT OK
// server_url: server.headscale.com, base: headscale.com.
func TestSafeServerURL(t *testing.T) {
	tests := []struct {
		serverURL, baseDomain,
		wantErr string
	}{
		{
			serverURL:  "https://example.com",
			baseDomain: "example.org",
		},
		{
			serverURL:  "https://headscale.com",
			baseDomain: "headscale.com",
			wantErr:    errServerURLSame.Error(),
		},
		{
			serverURL:  "https://headscale.com",
			baseDomain: "clients.headscale.com",
		},
		{
			serverURL:  "https://headscale.com",
			baseDomain: "clients.subdomain.headscale.com",
		},
		{
			serverURL:  "https://headscale.kristoffer.com",
			baseDomain: "mybase",
		},
		{
			serverURL:  "https://server.headscale.com",
			baseDomain: "headscale.com",
			wantErr:    errServerURLSuffix.Error(),
		},
		{
			serverURL:  "https://server.subdomain.headscale.com",
			baseDomain: "headscale.com",
			wantErr:    errServerURLSuffix.Error(),
		},
		{
			serverURL: "http://foo\x00",
			wantErr:   `parse "http://foo\x00": net/url: invalid control character in URL`,
		},
	}

	for _, tt := range tests {
		testName := fmt.Sprintf("server=%s domain=%s", tt.serverURL, tt.baseDomain)
		t.Run(testName, func(t *testing.T) {
			err := isSafeServerURL(tt.serverURL, tt.baseDomain)
			if tt.wantErr != "" {
				assert.EqualError(t, err, tt.wantErr)

				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestSafeServerURLWithPort(t *testing.T) {
	tests := []struct {
		serverURL, baseDomain,
		wantErr string
	}{
		{
			serverURL:  "https://server.headscale.com:443",
			baseDomain: "headscale.com",
			wantErr:    errServerURLSuffix.Error(),
		},
		{
			serverURL:  "https://server.subdomain.headscale.com:8080",
			baseDomain: "headscale.com",
			wantErr:    errServerURLSuffix.Error(),
		},
		{
			serverURL:  "https://headscale.com:443",
			baseDomain: "headscale.com",
			wantErr:    errServerURLSame.Error(),
		},
		{
			serverURL:  "https://example.com:8080",
			baseDomain: "example.org",
		},
	}

	for _, tt := range tests {
		testName := fmt.Sprintf("server=%s domain=%s", tt.serverURL, tt.baseDomain)
		t.Run(testName, func(t *testing.T) {
			err := isSafeServerURL(tt.serverURL, tt.baseDomain)
			if tt.wantErr != "" {
				assert.EqualError(t, err, tt.wantErr)

				return
			}

			assert.NoError(t, err)
		})
	}
}

// TestNameserverWarningsHideCredentials: a nameserver that does not parse
// is reported without the userinfo it may hold.
func TestNameserverWarningsHideCredentials(t *testing.T) {
	cfg := &types.Config{DNSConfig: types.DNSConfig{Nameservers: types.Nameservers{
		Global: []string{"https://alice:marker-pass@dns.example.com:port"},
		Split: map[string][]string{
			"corp.example.com": {"https://marker-user@dns.example.com/%zz"},
		},
	}}}

	warnings := Warnings(cfg)
	require.Len(t, warnings, 2)

	for _, w := range warnings {
		assert.Contains(t, w, "invalid nameserver")
		assert.NotContains(t, w, "marker")
	}
}

func TestListenersOverlap(t *testing.T) {
	tests := []struct {
		name        string
		aHost       string
		aPort       int
		bHost       string
		bPort       int
		wantOverlap bool
	}{
		{
			"different-ports",
			"",
			80,
			"",
			443,
			false,
		},
		{
			"same-port-wildcard",
			"",
			80,
			"",
			80,
			true,
		},
		{
			"wildcard-vs-loopback-same-port",
			"0.0.0.0",
			80,
			"127.0.0.1",
			80,
			true,
		},
		{
			"loopback-vs-wildcard-same-port",
			"127.0.0.1",
			80,
			"0.0.0.0",
			80,
			true,
		},
		{
			"ipv6-wildcard-vs-numeric",
			"[::]",
			80,
			"0.0.0.0",
			80,
			true,
		},
		{
			"different-specific-hosts-same-port",
			"192.168.1.1",
			80,
			"192.168.1.2",
			80,
			false,
		},
		{
			"same-specific-host-same-port",
			"127.0.0.1",
			80,
			"127.0.0.1",
			80,
			true,
		},
		{
			"same-specific-host-different-port",
			"127.0.0.1",
			80,
			"127.0.0.1",
			81,
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := listenersOverlap(tt.aHost, tt.aPort, tt.bHost, tt.bPort)
			assert.Equal(t, tt.wantOverlap, got)
		})
	}
}

// TestValidateListenerCollisions_BlamesParseFailure pins one error per
// malformed address, on its own key, even when paired with a well-formed
// sibling.
func TestValidateListenerCollisions_BlamesParseFailure(t *testing.T) {
	tests := []struct {
		name    string
		bad     string // YAML key whose addr is malformed
		good    string // sibling key with a valid addr
		badAddr string
	}{
		{"bad-listen_addr", "listen_addr", "metrics_listen_addr", "garbage"},
		{"bad-metrics_listen_addr", "metrics_listen_addr", "listen_addr", "no-port"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Decoding rejects these; Go data reaches the rule as is.
			cfg := &types.Config{}
			for _, f := range types.ConfigFields(cfg) {
				switch f.Path {
				case tt.bad:
					f.Value.SetString(tt.badAddr)
				case tt.good:
					f.Value.SetString(":9999")
				}
			}

			var blamed []*types.ConfigError

			for _, e := range types.ConfigErrors(Validate(cfg)) {
				if len(e.Current) > 0 &&
					(e.Current[0].Key == tt.bad || e.Current[0].Key == tt.good) {
					blamed = append(blamed, e)
				}
			}

			require.Len(t, blamed, 1, "expected exactly one parse error")
			assert.Equal(t, tt.bad+" is not a host:port address", blamed[0].Reason)
			require.Len(t, blamed[0].Current, 1)
			assert.Equal(t, tt.bad, blamed[0].Current[0].Key)
			assert.Equal(t, tt.badAddr, blamed[0].Current[0].Value)
		})
	}
}

func TestIsWildcardHost(t *testing.T) {
	wildcards := []string{"", "0.0.0.0", "::", "[::]"}
	for _, h := range wildcards {
		t.Run("wildcard-"+h, func(t *testing.T) {
			assert.True(t, isWildcardHost(h))
		})
	}

	specifics := []string{"127.0.0.1", "192.168.1.1", "::1", "example.com"}
	for _, h := range specifics {
		t.Run("specific-"+h, func(t *testing.T) {
			assert.False(t, isWildcardHost(h))
		})
	}
}

func TestConfigValidator_NilWhenEmpty(t *testing.T) {
	v := &configValidator{}
	assert.False(t, v.HasErrors())
	assert.NoError(t, v.Err())
}

func TestConfigValidator_JoinsWithBlankLine(t *testing.T) {
	v := &configValidator{}
	v.Add(&types.ConfigError{Reason: "first"})
	v.Add(&types.ConfigError{Reason: "second"})

	want := "Fatal config error: first\n" +
		"\n" +
		"Fatal config error: second\n"
	assert.Equal(t, want, v.Err().Error())
}

func TestConfigValidator_JoinedErrorsIs(t *testing.T) {
	v := &configValidator{}
	v.Add(&types.ConfigError{Reason: "first"})
	v.Add(&types.ConfigError{Reason: "second", Cause: errTestSentinel})
	err := v.Err()

	require.ErrorIs(t, err, types.ErrConfig)
	require.ErrorIs(t, err, errTestSentinel)
}

func TestConfigValidator_JoinedErrorsAs(t *testing.T) {
	v := &configValidator{}
	v.Add(&types.ConfigError{Reason: "first"})
	v.Add(&types.ConfigError{Reason: "second"})
	err := v.Err()

	var got *types.ConfigError
	require.ErrorAs(t, err, &got)
	assert.Equal(t, "first", got.Reason)
}

func TestConfigValidator_AddErrSkipsNil(t *testing.T) {
	v := &configValidator{}
	v.AddErr(nil)
	assert.False(t, v.HasErrors())
	assert.NoError(t, v.Err())
}

// TestValidatePrefixesInsideTailscaleRanges: node ranges must lie inside
// the ranges the Tailscale client assumes; a range wholly in the block
// Tailscale reserves for ChromeOS VMs holds no address to hand out.
func TestValidatePrefixesInsideTailscaleRanges(t *testing.T) {
	for _, tt := range []struct {
		name    string
		v4, v6  string // "" leaves the family unset
		wantErr string // "" validates
	}{
		{name: "v4 subnet", v4: "100.64.0.0/24"},
		{name: "v6 subnet", v6: "fd7a:115c:a1e0::/64"},
		{name: "both whole ranges", v4: "100.64.0.0/10", v6: "fd7a:115c:a1e0::/48"},
		{name: "v4 over the ChromeOS block", v4: "100.115.0.0/16"},
		{name: "v4 outside", v4: "10.0.0.0/8", wantErr: "prefixes.v4 is outside 100.64.0.0/10"},
		{name: "v4 wider", v4: "100.0.0.0/8", wantErr: "prefixes.v4 is outside 100.64.0.0/10"},
		{name: "v4 in the ChromeOS block", v4: "100.115.92.0/24", wantErr: "prefixes.v4 is inside 100.115.92.0/23"},
		{name: "v6 outside", v6: "fd00::/48", wantErr: "prefixes.v6 is outside fd7a:115c:a1e0::/48"},
		{name: "v6 wider", v6: "fd7a:115c::/32", wantErr: "prefixes.v6 is outside fd7a:115c:a1e0::/48"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.Prefixes.V4, cfg.Prefixes.V6 = nil, nil

			if tt.v4 != "" {
				cfg.Prefixes.V4 = new(netip.MustParsePrefix(tt.v4))
			}

			if tt.v6 != "" {
				cfg.Prefixes.V6 = new(netip.MustParsePrefix(tt.v6))
			}

			err := Validate(&cfg)
			if tt.wantErr == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorContains(t, err, tt.wantErr)
			require.ErrorIs(t, err, types.ErrPrefixOutsideTailscaleRanges)
			assert.Len(t, types.ConfigErrors(err), 1, err.Error())
		})
	}
}

func TestValidateCORS(t *testing.T) {
	for _, tt := range []struct {
		origin string
		ok     bool
	}{
		{"https://admin.example.com", true},
		{"http://localhost:3000", true},
		{"https://[2001:db8::1]:8443", true},
		{"*", false},
		{"admin.example.com", false},
		{"https://admin.example.com/", false},
		{"https://admin.example.com/ui", false},
		{"https://admin.example.com?", false},
		{"https://u:secret@admin.example.com", false},
		{"ftp://admin.example.com", false},
		{"https://*.example.com", false},
		{"https://*", false},
		{"https://admin.example.com:99999", false},
		{"https://admin.example.com:", false},
		{"https://admin.example.com#", false},
		// A browser keeps the dot, and the origin is another one.
		{"https://admin.example.com.", true},
		// An address only as a browser serializes it, or it never matches.
		{"http://[::1]:4444", true},
		{"http://[0:0:0:0:0:0:0:1]:4444", false},
		{"http://[::FFFF:7F00:1]", false},
		{"http://[::102:304]", true},
		{"http://[::ffff:127.0.0.1]", false},
		{"http://[2001:db8:0:0:1::1]", false},
		{"http://[2001:db8::1:0:0:1]", true},
		{"http://[2001:db8:0:0:1:0:0:1]", false},
		{"http://[fe80::1%25eth0]", false},
		{"http://127.0.0.1:8080", true},
		{"http://127.1", false},
		{"http://0x7f.0.0.1", false},
		{"http://127.0.0.01", false},
		{"http://127.0.0.1.", false},
		{"http://1.2.3.4.5", false},
		{"http://host.1a", true},
		// WHATWG "ends in a number": a last label of digits, or 0x and hex
		// digits, is IPv4; a hex-like word is a domain. A row names the
		// published validator's verdict where this one keeps it.
		{"https://lab.0xray", true},  // published: accepted
		{"https://lab.0xg", true},    // published: accepted
		{"https://lab.0x1g", true},   // published: accepted
		{"https://lab.0xray.", true}, // published: refused (trailing dot, V6-27)
		{"https://lab.0x", false},    // 0x alone is the number 0
		{"https://lab.0xab", false},
		{"https://lab.0XAB", false},
		{"https://lab.0xab.", false},
		{"https://lab.010", false}, // octal-looking
		{"https://lab.08", false},  // digits, not octal: the URL fails
		{"https://0x7f000001", false},
		{"https://127.0.0.1", true}, // published: accepted
		{"https://.", false},        // published: refused
		{"https://admin.example.com:443", false},
		{"http://admin.example.com:80", false},
		{"http://admin.example.com:443", true},
		{"https://admin.example.com:08443", false},
		{"https://bücher.example", false},
		{"https://xn--bcher-kva.example", true},
	} {
		t.Run(tt.origin, func(t *testing.T) {
			c := Default()
			c.API.CORS.AllowedOrigins = []string{tt.origin}

			v := &configValidator{}
			validateCORS(&c, v)

			if tt.ok {
				require.NoError(t, v.Err())
			} else {
				require.ErrorContains(
					t,
					v.Err(),
					"api.cors.allowed_origins[0] is not an origin",
				)
				require.NotContains(t, v.Err().Error(), "secret")
			}
		})
	}
}

// TestValidateRefusesARedactedCopy: a configuration printed with its
// secrets removed, then loaded again, is refused for each secret, so serve
// exits 78 on it and is not restarted for ever.
func TestValidateRefusesARedactedCopy(t *testing.T) {
	const file = `server_url: https://headscale.example.com
oidc:
  issuer: https://sso.example.com
  client_id: headscale
  client_secret: marker-client-secret
database:
  type: postgres
  postgres:
    host: db.example.com
    name: headscale
    user: headscale
    pass: marker-pass
dns:
  base_domain: tailnet.example.com
  challenge:
    provider:
      name: rfc2136
      server: ns.example.com:53
      key_name: marker-key-name
      key_alg: hmac-sha256
      key: marker-key
cli:
  api_key: marker-api-key
`

	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(file), 0o600))

	l, err := Load(path, true, nil)
	require.NoError(t, err)
	require.NotContains(t, fmt.Sprint(Validate(l.Config)), redactedValue, "the original")

	out, err := GenerateExample(
		l.Config,
		ExampleOptions{Redact: true, OmitClientOnly: true},
	)
	require.NoError(t, err)
	require.NotContains(t, string(out), "marker")
	require.NoError(t, os.WriteFile(path, out, 0o600))

	l, err = Load(path, true, nil)
	require.NoError(t, err)

	err = Validate(l.Config)
	require.ErrorIs(t, err, types.ErrConfig)

	for _, key := range []string{
		"oidc.client_secret", "database.postgres.pass",
		"dns.challenge.provider.key", "dns.challenge.provider.key_alg", "dns.challenge.provider.key_name", "dns.challenge.provider.server",
	} {
		require.ErrorContains(
			t,
			err,
			key+" is <redacted>: this is a redacted copy of a configuration\n  hint: set "+key+" to its real value, or to file:<path>",
		)
	}

	require.NotContains(t, err.Error(), "dns.challenge.provider.name")
}

func TestValidateWebUI(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mod    func(*types.Config)
		reason string
	}{
		{"off", func(c *types.Config) { c.WebUI.Enabled = false }, ""},
		{"ok", func(*types.Config) {}, ""},
		{"loopback http", func(c *types.Config) { c.ServerURL = "http://127.0.0.1:8080" }, ""},
		{"localhost http", func(c *types.Config) { c.ServerURL = "http://localhost:8080" }, ""},
		{"no oidc", func(c *types.Config) { c.OIDC.Issuer = "" }, "web_ui.enabled needs oidc.issuer"},
		{"nobody allowed", func(c *types.Config) { c.WebUI.AdminEmails = nil }, "needs web_ui.admin_emails or web_ui.admin_groups"},
		{"groups only", func(c *types.Config) { c.WebUI.AdminEmails, c.WebUI.AdminGroups = nil, []string{"ops"} }, ""},
		{"plain http", func(c *types.Config) { c.ServerURL = "http://headscale.example.com" }, "needs an https server_url"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := Default()
			c.ServerURL = "https://headscale.example.com"
			c.OIDC.Issuer = "https://idp.example.com"
			c.WebUI = types.WebUIConfig{
				Enabled:     true,
				AdminEmails: []string{"alice@example.com"},
			}
			tt.mod(&c)

			v := &configValidator{}
			validateWebUI(&c, v)

			if tt.reason == "" {
				require.NoError(t, v.Err())
			} else {
				require.ErrorContains(t, v.Err(), tt.reason)
			}
		})
	}
}
