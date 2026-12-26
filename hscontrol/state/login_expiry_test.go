package state

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestLoginExpiryLimit: a login with an auth key that asks for a later
// expiry than node.expiry gets node.expiry, a new node and an expired one
// that logs in again alike. An earlier one is taken, and without node.expiry
// the asked one.
func TestLoginExpiryLimit(t *testing.T) {
	const limit = 180 * 24 * time.Hour

	for _, tc := range []struct {
		name   string
		expiry time.Duration
		ask    time.Duration
		want   time.Duration
	}{
		{name: "later", expiry: limit, ask: 4800 * time.Hour, want: limit},
		{name: "earlier", expiry: limit, ask: time.Hour, want: time.Hour},
		{name: "no-limit", ask: 4800 * time.Hour, want: 4800 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")
			cfg.Node.Expiry = tc.expiry

			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			user := s.CreateUserForTest("alice")
			pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			machine := key.NewMachine().Public()
			login := func() types.NodeView {
				t.Helper()

				nv, _, err := s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
						NodeKey:  key.NewNode().Public(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: "laptop"},
						Expiry:   time.Now().Add(tc.ask),
					},
					machine,
				)
				require.NoError(t, err)
				require.True(t, nv.Expiry().Valid())

				return nv
			}

			check := func(got time.Time, what string) {
				t.Helper()

				assert.WithinDuration(t, time.Now().Add(tc.want), got, time.Minute, what)
			}

			node := login()
			check(node.Expiry().Get(), "new node")

			past := time.Now().Add(-time.Minute)
			_, _, err = s.SetNodeExpiry(node.ID(), &past)
			require.NoError(t, err)

			again := login()
			require.Equal(t, node.ID(), again.ID())
			check(again.Expiry().Get(), "expired node that logs in again")
		})
	}
}

// TestLoginExpiryFromToken: with the expiry of an OIDC token as the base, an
// earlier asked time is taken and a later one is not.
func TestLoginExpiryFromToken(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	cfg.Node.Expiry = 180 * 24 * time.Hour

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	token := time.Now().Add(time.Hour)
	earlier := time.Now().Add(time.Minute)
	later := time.Now().Add(4800 * time.Hour)

	assert.Equal(t, earlier, *s.loginExpiry(&token, &earlier))
	assert.Equal(t, token, *s.loginExpiry(&token, &later))
	assert.Equal(t, token, *s.loginExpiry(&token, nil))
	assert.Nil(t, s.loginExpiry(nil, nil), "nothing asked: the default comes later")
}
