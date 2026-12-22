package hscontrol

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

var errDB = errors.New("db")

func TestRegisterResult(t *testing.T) {
	for _, tt := range []struct {
		name string
		resp *tailcfg.RegisterResponse
		err  error
		want string
	}{
		{"answered", &tailcfg.RegisterResponse{}, nil, "ok"},
		{"refused in the response", &tailcfg.RegisterResponse{Error: "rejected"}, nil, "refused"},
		{"client error", nil, NewHTTPError(http.StatusUnauthorized, "no", nil), "refused"},
		{"server error", nil, NewHTTPError(http.StatusServiceUnavailable, "down", nil), "error"},
		{"HTTPError without code is a 500", nil, HTTPError{Msg: "x"}, "error"},
		{"plain error", nil, errDB, "error"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, registerResult(tt.resp, tt.err))
		})
	}
}

// A key the client got wrong is no failure of headscale, however wrong it is.
func TestRegisterRefusesBadAuthKey(t *testing.T) {
	app := createTestApp(t)

	victim := key.NewNode().Public()

	register := func(authKey string, nodeKey key.NodePublic) error {
		_, err := app.handleRegister(
			t.Context(),
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: authKey},
				NodeKey:  nodeKey,
				Hostinfo: &tailcfg.Hostinfo{Hostname: "node"},
			},
			key.NewMachine().Public(),
		)

		return err
	}

	user := app.state.CreateUserForTest("user")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)
	require.NoError(t, register(pak.Key, victim))

	for _, tt := range []struct {
		name    string
		authKey string
		nodeKey key.NodePublic
		code    int
	}{
		{"malformed", "hskey-auth-short", key.NewNode().Public(), http.StatusUnauthorized},
		{"unknown", strings.Repeat("a", 48), key.NewNode().Public(), http.StatusUnauthorized},
		{"node key of another machine", pak.Key, victim, http.StatusConflict},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := register(tt.authKey, tt.nodeKey)

			var httpErr HTTPError
			require.ErrorAs(t, err, &httpErr)
			assert.Equal(t, tt.code, httpErr.Code)
			assert.Equal(t, "refused", registerResult(nil, err))
		})
	}
}
