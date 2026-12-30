package hscontrol

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

var errNodeWriteRefused = errors.New("the database refuses the write")

// TestAnExpiredAnswerIsStored: the database refuses the row of an expiry,
// which memory has all the same. A client that is then told its key is
// expired, on a logout or on an expiry it asks for, with or without its auth
// key, asks no more: the answer must be stored, or the next start lets the
// old node key in again.
func TestAnExpiredAnswerIsStored(t *testing.T) {
	for name, tt := range map[string]struct {
		expiry  time.Time
		authKey bool
	}{
		"logout":                     {expiry: time.Unix(123, 0)},
		"an expiry asked for":        {expiry: time.Now().Add(time.Hour)},
		"an expiry asked for, keyed": {expiry: time.Now().Add(time.Hour), authKey: true},
	} {
		t.Run(name, func(t *testing.T) {
			app := createTestApp(t)

			var refuses atomic.Bool

			require.NoError(
				t,
				app.state.DB().DB.Callback().Update().Before("gorm:update").
					Register("refuse_node_writes", func(tx *gorm.DB) {
						if _, ok := tx.Statement.Model.(*types.Node); ok &&
							refuses.Load() {
							_ = tx.AddError(errNodeWriteRefused)
						}
					}),
			)

			machine := key.NewMachine().Public()
			pak, err := app.state.CreatePreAuthKey(
				app.state.CreateUserForTest("alice").TypedID(),
				true,
				false,
				nil,
				nil,
			)
			require.NoError(t, err)

			node, _, err := app.state.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey:  key.NewNode().Public(),
					Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
				},
				machine,
			)
			require.NoError(t, err)

			refuses.Store(true)

			_, _, err = app.state.ExpireNodeAt(node.ID(), time.Now().Add(-time.Hour))
			require.ErrorIs(t, err, errNodeWriteRefused)

			refuses.Store(false)

			req := tailcfg.RegisterRequest{
				NodeKey:  node.NodeKey(),
				Expiry:   tt.expiry,
				Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
			}
			if tt.authKey {
				req.Auth = &tailcfg.RegisterResponseAuth{AuthKey: pak.Key}
			}

			resp, err := app.handleRegister(t.Context(), req, machine)
			require.NoError(t, err)
			require.True(t, resp.NodeKeyExpired)

			// What a start reads if the server stops now.
			var row types.Node
			require.NoError(t, app.state.DB().DB.First(&row, node.ID()).Error)
			require.True(t, row.View().IsExpired(), "an expired answer is not stored")
		})
	}
}
