package hscontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"zombiezen.com/go/postgrestest"
)

// TestNULInHostnameIsDropped: PostgreSQL refuses a NUL in text. A host name
// that a client reports with one must not keep the node's row from being
// written, an admin's later change included.
func TestNULInHostnameIsDropped(t *testing.T) {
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

	user := app.state.CreateUserForTest("nul-user")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	machine := key.NewMachine().Public()
	ns := &noiseServer{headscale: app, machineKey: machine}
	post := func(path string, handler http.HandlerFunc, req any) int {
		body, err := json.Marshal(req)
		require.NoError(t, err)

		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequestWithContext(
			context.Background(),
			http.MethodPost,
			path,
			bytes.NewReader(body),
		))

		return rec.Code
	}

	nodeKey := key.NewNode().Public()
	code := post("/machine/register", ns.RegistrationHandler, tailcfg.RegisterRequest{
		Version:  tailcfg.CurrentCapabilityVersion,
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  nodeKey,
		Hostinfo: &tailcfg.Hostinfo{Hostname: "lap\x00top"},
	})
	require.Equal(t, http.StatusOK, code)

	node, ok := app.state.GetNodeByNodeKey(nodeKey)
	require.True(t, ok, "the registration is stored")
	assert.Equal(t, "laptop", node.Hostname())

	code = post("/machine/map", ns.PollNetMapHandler, tailcfg.MapRequest{
		Version:   tailcfg.CurrentCapabilityVersion,
		NodeKey:   nodeKey,
		DiscoKey:  node.DiscoKey(),
		OmitPeers: true,
		Hostinfo:  &tailcfg.Hostinfo{Hostname: "desk\x00top"},
	})
	require.Equal(t, http.StatusOK, code)

	expiry := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	_, _, err = app.state.SetNodeExpiry(node.ID(), &expiry)
	require.NoError(t, err)

	row, err := app.state.DB().GetNodeByID(node.ID())
	require.NoError(t, err)
	assert.Equal(t, "desktop", row.Hostname)
	require.NotNil(t, row.Expiry)
	assert.True(t, row.Expiry.Equal(expiry), "the admin's expiry is stored")
}
