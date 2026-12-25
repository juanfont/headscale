package hscontrol

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/derp"
	"github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
)

func TestInitialDERPMapFollowsNoiseKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "noise.key")

	region := &tailcfg.DERPRegion{RegionID: 1}
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		region.Nodes = append(region.Nodes, &tailcfg.DERPNode{Name: name, RegionID: 1})
	}

	start := func(domain string) *tailcfg.DERPMap {
		t.Helper()
		app := createTestApp(t, func(c *types.Config) {
			c.Noise.PrivateKeyPath = path
			c.DNSConfig.BaseDomain = domain
			c.DERP.URLs = nil
			c.DERP.DERPMap = &tailcfg.DERPMap{
				Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: region},
			}
		})
		require.NoError(t, app.loadInitialDERPMap(t.Context()))
		want, err := derp.GetDERPMap(
			t.Context(),
			app.cfg.DERP,
			app.NoisePublicKey().String(),
		)
		require.NoError(t, err)

		got := app.state.DERPMap().AsStruct()
		require.Equal(t, want, got)

		return got
	}

	require.Equal(t, start(""), start("example.com"))
}

// TestDERPRefreshDoesNotBlockScheduledTasks: a DERP refresh stuck on an
// unreachable source leaves the other scheduled tasks running.
func TestDERPRefreshDoesNotBlockScheduledTasks(t *testing.T) {
	requested := make(chan struct{}, 1)
	release := make(chan struct{})
	stuck := httptest.NewServer(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			select {
			case requested <- struct{}{}:
			default:
			}

			select {
			case <-release:
			case <-r.Context().Done():
			}
		}),
	)
	t.Cleanup(stuck.Close)

	app := createTestApp(t, func(c *types.Config) {
		c.DERP.URLs = []types.HTTPURL{types.HTTPURL(stuck.URL)}
		c.DERP.RefreshInterval = time.Millisecond
	})

	records := filepath.Join(t.TempDir(), "records.json")
	require.NoError(t, os.WriteFile(records, []byte("[]"), 0o600))

	var err error

	app.extraRecordMan, err = dns.NewExtraRecordsManager(records)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())

	// Both log and touch app, so they end before the next test or the
	// state's own cleanup.
	var tasks sync.WaitGroup

	tasks.Go(app.extraRecordMan.Run)
	tasks.Go(func() { app.scheduledTasks(ctx) })

	t.Cleanup(func() {
		cancel()
		close(release)
		app.extraRecordMan.Close()
		tasks.Wait()
	})

	select {
	case <-requested:
	case <-time.After(10 * time.Second):
		t.Fatal("no DERP refresh started")
	}

	require.NoError(
		t,
		os.WriteFile(
			records,
			[]byte(`[{"name":"a.example.com","type":"A","value":"100.64.0.1"}]`),
			0o600,
		),
	)

	assert.Eventually(
		t,
		func() bool { return app.cfg.HasExtraRecord("a.example.com") },
		10*time.Second,
		50*time.Millisecond,
		"extra records not reloaded while the DERP refresh is stuck",
	)
}

var errTickWriteDown = errors.New("database down")

// TestExpiryRetryRunsOnTheTick: the periodic task stores an expiry whose
// write failed, once the database takes writes again.
func TestExpiryRetryRunsOnTheTick(t *testing.T) {
	app := createTestApp(t)
	user := app.state.CreateUserForTest("tick-user")
	node := app.state.CreateRegisteredNodeForTest(user, "tick-node")
	node.User = user
	nv := app.state.PutNodeInStoreForTest(*node)

	var down atomic.Bool

	db := app.state.DB().DB
	require.NoError(t, db.Callback().Update().Before("gorm:update").
		Register("tick_fail_node_writes", func(tx *gorm.DB) {
			if _, ok := tx.Statement.Model.(*types.Node); ok && down.Load() {
				_ = tx.AddError(errTickWriteDown)
			}
		}))

	down.Store(true)

	past := time.Now().Add(-time.Hour).UTC()
	_, _, err := app.state.ExpireNodeAt(nv.ID(), past)
	require.Error(t, err)

	down.Store(false)

	ctx, cancel := context.WithCancel(t.Context())

	var tasks sync.WaitGroup

	tasks.Go(func() { app.scheduledTasks(ctx) })
	t.Cleanup(func() {
		cancel()
		tasks.Wait()
	})

	assert.Eventually(t, func() bool {
		var row types.Node
		if db.First(&row, nv.ID()).Error != nil || row.Expiry == nil {
			return false
		}

		return row.Expiry.Sub(past).Abs() < time.Millisecond
	}, 3*updateInterval, 100*time.Millisecond, "the tick stores the expiry")
}
