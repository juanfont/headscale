// TODO(0.33): remove with /api/v1.

package apiv1

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

// TestListNodesOnePrimaryPerPrefix: a listing shows one moment, so a prefix
// two routers share is served by exactly one of them, however often the
// primary fails over while the list is built.
func TestListNodesOnePrimaryPerPrefix(t *testing.T) {
	cfg := config.Default()
	cfg.Database.Type = types.DatabaseSqlite
	cfg.Database.Sqlite.Path = t.TempDir() + "/headscale.db"
	cfg.Policy.Mode = types.PolicyModeDB
	cfg.Tuning.NodeStoreBatchTimeout = time.Millisecond

	st, err := state.NewState(t.Context(), &cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	key, _, err := st.CreateAPIKey(nil)
	require.NoError(t, err)

	router := chi.NewMux()
	NewAPI(router, Backend{State: st, Change: func(...change.Change) {}, Cfg: &cfg})

	user := st.CreateUserForTest("alice")
	prefix := netip.MustParsePrefix("10.0.0.0/24")

	for _, id := range []types.NodeID{1, 2} {
		st.PutNodeInStoreForTest(types.Node{
			ID:             id,
			Hostname:       "router" + id.String(),
			UserID:         new(user.ID),
			User:           user,
			IsOnline:       new(true),
			Approved:       true,
			Hostinfo:       &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{prefix}},
			ApprovedRoutes: []netip.Prefix{prefix},
		})
	}

	done := make(chan struct{})
	stopped := make(chan struct{})

	go func() {
		defer close(stopped)

		// Taking the current primary out moves the prefix to the other
		// router; restoring it leaves the prefix there.
		for id := types.NodeID(1); ; id = 3 - id {
			select {
			case <-done:
				return
			default:
			}

			st.SetNodeHealth(id, false)
			st.SetNodeHealth(id, true)
		}
	}()

	defer func() {
		close(done)
		<-stopped
	}()

	for range 2000 {
		req := httptest.NewRequestWithContext(
			t.Context(),
			http.MethodGet,
			"/api/v1/node",
			nil,
		)
		req.Header.Set("Authorization", "Bearer "+key)

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

		var body struct {
			Nodes []struct {
				SubnetRoutes []string `json:"subnetRoutes"`
			} `json:"nodes"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))

		served := 0
		for _, n := range body.Nodes {
			served += len(n.SubnetRoutes)
		}

		require.Equal(t, 1, served, "routers serving %s: %s", prefix, rec.Body.String())
	}
}
