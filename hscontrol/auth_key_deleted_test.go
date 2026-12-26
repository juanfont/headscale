package hscontrol

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"zombiezen.com/go/postgrestest"
)

// TestLoginWithKeyDeletedMeanwhile: an auth key deleted after the login read
// it is refused as a key that is gone, not answered with an internal error.
func TestLoginWithKeyDeletedMeanwhile(t *testing.T) {
	srv, err := postgrestest.Start(t.Context())
	if err != nil {
		t.Skipf("start postgres: %s", err)
	}

	t.Cleanup(srv.Cleanup)

	dsn, err := srv.CreateDatabase(t.Context())
	require.NoError(t, err)

	u, err := url.Parse(dsn)
	require.NoError(t, err)

	pass, _ := u.User.Password()
	port, err := strconv.Atoi(u.Port())
	require.NoError(t, err)

	app := createTestApp(t, func(cfg *types.Config) {
		cfg.Database = types.DatabaseConfig{
			Type: types.DatabasePostgres,
			Postgres: types.PostgresConfig{
				Host: u.Hostname(),
				Port: port,
				Name: strings.TrimLeft(u.Path, "/"),
				User: u.User.Username(),
				Pass: types.Secret(pass),
				Ssl:  "disable",
			},
		}
	})

	user := app.state.CreateUserForTest("key-deleted-user")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	// The admin deletes the key as the login writes the node.
	var once sync.Once

	require.NoError(t, app.state.DB().DB.Callback().Create().Before("gorm:create").
		Register("delete-key", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				once.Do(func() { require.NoError(t, app.state.DeletePreAuthKey(pak.ID)) })
			}
		}))

	_, err = app.handleRegister(
		context.Background(),
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "laptop"},
		},
		key.NewMachine().Public(),
	)

	herr, ok := errors.AsType[HTTPError](err)
	require.True(t, ok, "got %v", err)
	assert.Equal(t, http.StatusUnauthorized, herr.Code)
}
