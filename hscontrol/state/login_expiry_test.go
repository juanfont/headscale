package state

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestLoginExpiryIsCutToTheSetting: a login takes the expiry its client asks
// for, but no later than the configured node expiry from now, as on Tailscale
// SaaS. A tagged node's is cut too, for the day its expiry is turned on. An
// expiry the server gives (an OIDC token's) is not cut.
func TestLoginExpiryIsCutToTheSetting(t *testing.T) {
	const day = 24 * time.Hour

	tenYears := 10 * 365 * day

	for _, tc := range []struct {
		name    string
		login   string
		setting time.Duration
		asked   time.Duration
		server  time.Duration
		tagged  bool
		want    time.Duration
	}{
		{
			name:    "key",
			login:   "key",
			setting: 90 * day,
			asked:   tenYears,
			want:    90 * day,
		},
		{
			name:    "key-again",
			login:   "key-again",
			setting: 90 * day,
			asked:   tenYears,
			want:    90 * day,
		},
		{
			name:    "browser",
			login:   "browser",
			setting: 90 * day,
			asked:   tenYears,
			want:    90 * day,
		},
		{
			name:    "browser-again",
			login:   "browser-again",
			setting: 90 * day,
			asked:   tenYears,
			want:    90 * day,
		},
		{
			name:    "server-expiry",
			login:   "browser",
			setting: 90 * day,
			asked:   tenYears,
			server:  tenYears,
			want:    tenYears,
		},
		{
			name:    "earlier",
			login:   "key",
			setting: 90 * day,
			asked:   time.Hour,
			want:    time.Hour,
		},
		{
			name:  "no-setting",
			login: "key",
			asked: tenYears,
			want:  tenYears,
		},
		{
			name:    "tagged",
			login:   "key",
			setting: 90 * day,
			asked:   tenYears,
			tagged:  true,
			want:    90 * day,
		},
		{
			name:    "tagged-again",
			login:   "key-then-tagged",
			setting: 90 * day,
			asked:   tenYears,
			tagged:  true,
			want:    90 * day,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")
			cfg.Node.Expiry = tc.setting

			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			user := s.CreateUserForTest("alice")

			var tags []string
			if tc.tagged {
				tags = []string{"tag:server"}

				_, err = s.SetPolicy([]byte(`{
					"tagOwners": {"tag:server": ["alice@"]},
					"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
				}`))
				require.NoError(t, err)
			}

			pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, tags)
			require.NoError(t, err)

			mk := key.NewMachine().Public()
			asked := time.Now().Add(tc.asked)

			byKeyOf := func(authKey string, expiry time.Time) types.NodeView {
				nv, _, err := s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: authKey},
						NodeKey:  key.NewNode().Public(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: "laptop"},
						Expiry:   expiry,
					},
					mk,
				)
				require.NoError(t, err)

				return nv
			}
			byKey := func(expiry time.Time) types.NodeView { return byKeyOf(pak.Key, expiry) }

			byBrowser := func(expiry *time.Time) types.NodeView {
				var server *time.Time
				if tc.server > 0 {
					server = new(time.Now().Add(tc.server))
				}

				id := types.MustAuthID()
				require.NoError(t, s.SetAuthCacheEntry(
					id,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: mk,
						NodeKey:    key.NewNode().Public(),
						Hostname:   "laptop",
						Hostinfo:   &tailcfg.Hostinfo{Hostname: "laptop"},
						Expiry:     expiry,
					}),
				))

				nv, _, err := s.HandleNodeFromAuthPath(
					id,
					types.UserID(user.ID),
					server,
					util.RegisterMethodOIDC,
				)
				require.NoError(t, err)

				return nv
			}

			var nv types.NodeView

			switch tc.login {
			case "key":
				nv = byKey(asked)
			case "key-again":
				first := byKey(time.Time{})
				nv = byKey(asked)
				require.Equal(t, first.ID(), nv.ID())
			case "key-then-tagged":
				// The tagged key takes over a user's node, so the login sets
				// the expiry.
				userKey, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
				require.NoError(t, err)

				first := byKeyOf(userKey.Key, time.Time{})
				nv = byKey(asked)
				require.Equal(t, first.ID(), nv.ID())
				require.True(t, nv.IsTagged())
			case "browser":
				nv = byBrowser(&asked)
			case "browser-again":
				first := byBrowser(nil)
				nv = byBrowser(&asked)
				require.Equal(t, first.ID(), nv.ID())
			}

			require.True(t, nv.Expiry().Valid())
			assert.WithinDuration(
				t,
				time.Now().Add(tc.want),
				nv.Expiry().Get(),
				time.Minute,
			)
		})
	}
}
