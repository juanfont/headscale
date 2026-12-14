package ha

import (
	"context"
	"database/sql"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"zombiezen.com/go/postgrestest"
)

func TestResolveHolderID(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "hs-custom-1", ResolveHolderID("  hs-custom-1  "))

	a := ResolveHolderID("")
	b := ResolveHolderID("")
	assert.NotEmpty(t, a)
	assert.NotEmpty(t, b)
	assert.NotEqual(t, a, b, "auto-generated holder IDs must include random suffix")
}

func TestComputeSafetyMargin(t *testing.T) {
	t.Parallel()

	tests := []struct {
		ttl, renew time.Duration
	}{
		{12 * time.Second, 3 * time.Second},
		{3 * time.Second, 1 * time.Second},
		{600 * time.Millisecond, 150 * time.Millisecond},
		{30 * time.Second, 5 * time.Second},
	}

	for _, tt := range tests {
		m := computeSafetyMargin(tt.ttl, tt.renew)
		assert.Positive(t, m, "ttl=%s renew=%s", tt.ttl, tt.renew)
		assert.Less(t, m, tt.ttl, "ttl=%s renew=%s", tt.ttl, tt.renew)
		assert.Greater(t, tt.ttl-m, tt.renew, "safe window must exceed renew interval (ttl=%s renew=%s margin=%s)", tt.ttl, tt.renew, m)
	}
}

func TestMonotonicWatchdogSelfFences(t *testing.T) {
	t.Parallel()

	var fakeMono atomic.Int64

	mgr := NewPostgresLeaseManager(nil, PostgresLeaseOptions{
		LeaseName:     DefaultLeaseName,
		HolderID:      "watchdog-node",
		LeaseTTL:      1200 * time.Millisecond,
		RenewInterval: 300 * time.Millisecond,
		RetryInterval: 100 * time.Millisecond,
		MonoNow: func() time.Duration {
			return time.Duration(fakeMono.Load())
		},
	})

	// Construct lease directly (skipping DB acquire) to deterministically test
	// the monotonic clock watchdog without wall-clock flakiness.
	ctx := context.Background()
	leaseCtx, cancelLease := context.WithCancelCause(ctx)
	loopCtx, cancelLoop := context.WithCancel(context.Background())

	margin := computeSafetyMargin(mgr.leaseTTL, mgr.renewInterval)
	l := &postgresLease{
		mgr:         mgr,
		epoch:       1,
		safeWindow:  mgr.leaseTTL - margin,
		leaseCtx:    leaseCtx,
		cancelLease: cancelLease,
		loopCtx:     loopCtx,
		cancelLoop:  cancelLoop,
	}
	l.lastRenewed.Store(0)

	// Start ONLY the watchdog goroutine (no DB renewal) and verify it stays
	// alive before safeWindow, then self-fences immediately once fakeMono passes safeWindow.
	l.loopWG.Add(1)
	go l.watchdogLoop(10 * time.Millisecond)
	t.Cleanup(l.Close)

	require.NoError(t, l.CheckLocal())
	assert.False(t, l.Lost())

	// Advance half the safe window: still valid.
	fakeMono.Store(int64(l.safeWindow / 2))
	time.Sleep(30 * time.Millisecond)
	require.NoError(t, l.CheckLocal())
	assert.False(t, l.Lost())

	// Advance past safe window (simulating docker pause / GC freeze / partition).
	fakeMono.Store(int64(l.safeWindow + 10*time.Millisecond))

	select {
	case <-l.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("monotonic watchdog did not self-fence after safe window elapsed")
	}

	assert.True(t, l.Lost())
	assert.ErrorIs(t, context.Cause(l.Context()), ErrLeaseLost)
	assert.ErrorIs(t, l.CheckLocal(), ErrLeaseLost)
}

func TestPostgresLeaseManagerEndToEnd(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("postgres"); err != nil {
		t.Skip("postgres binary not on PATH; skipping real PostgreSQL lease integration test")
	}

	srv, err := postgrestest.Start(t.Context())
	require.NoError(t, err)
	t.Cleanup(srv.Cleanup)

	dsn, err := srv.CreateDatabase(t.Context())
	require.NoError(t, err)

	openSQL := func() *sql.DB {
		gdb, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
		require.NoError(t, err)
		sqlDB, err := gdb.DB()
		require.NoError(t, err)
		t.Cleanup(func() { _ = sqlDB.Close() })
		return sqlDB
	}

	mgr1 := NewPostgresLeaseManager(openSQL(), PostgresLeaseOptions{
		HolderID:      "node-1",
		AdvertiseAddr: "http://10.0.0.1:8080",
		LeaseTTL:      3 * time.Second,
		RenewInterval: 500 * time.Millisecond,
		RetryInterval: 100 * time.Millisecond,
	})
	mgr2 := NewPostgresLeaseManager(openSQL(), PostgresLeaseOptions{
		HolderID:      "node-2",
		AdvertiseAddr: "http://10.0.0.2:8080",
		LeaseTTL:      3 * time.Second,
		RenewInterval: 500 * time.Millisecond,
		RetryInterval: 100 * time.Millisecond,
	})

	require.NoError(t, mgr1.EnsureSchema(t.Context()))
	require.NoError(t, mgr2.EnsureSchema(t.Context()))

	// Node 1 acquires epoch 1; Node 2 cannot acquire while lease is valid.
	l1, ok, err := mgr1.TryAcquire(t.Context())
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, int64(1), l1.Epoch())
	t.Cleanup(l1.Close)

	_, ok2, err := mgr2.TryAcquire(t.Context())
	require.NoError(t, err)
	require.False(t, ok2)

	cur, found, err := mgr2.Current(t.Context())
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "node-1", cur.HolderID)
	assert.Equal(t, int64(1), cur.Epoch)
	assert.Equal(t, "http://10.0.0.1:8080", cur.PeerAddr)

	// Open a GORM DB fenced to l1, verify writes work.
	fencedDB, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	fencedSQL, err := fencedDB.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = fencedSQL.Close() })
	require.NoError(t, fencedDB.Use(NewFencingPlugin(l1)))

	require.NoError(t, fencedDB.Exec(`CREATE TABLE IF NOT EXISTS ha_fence_check (id serial PRIMARY KEY, val text NOT NULL)`).Error)
	require.NoError(t, fencedDB.Exec(`INSERT INTO ha_fence_check (val) VALUES ('from-epoch-1')`).Error)

	// Graceful release by node-1 lets node-2 immediately take epoch 2.
	require.NoError(t, l1.Release(t.Context()))

	l2, ok2, err := mgr2.TryAcquire(t.Context())
	require.NoError(t, err)
	require.True(t, ok2)
	require.Equal(t, int64(2), l2.Epoch())
	t.Cleanup(l2.Close)

	// Stale write through l1's fencedDB MUST be rejected by PostgreSQL FOR SHARE fencing!
	err = fencedDB.Exec(`INSERT INTO ha_fence_check (val) VALUES ('stale-epoch-1')`).Error
	require.ErrorIs(t, err, ErrFenced)
	assert.True(t, l1.Lost(), "fencing violation must trigger immediate local self-fencing")

	var count int64
	require.NoError(t, fencedDB.Raw(`SELECT count(*) FROM ha_fence_check`).Scan(&count).Error)
	assert.Equal(t, int64(1), count)
}

func TestPostgresEnsureSchemaConcurrent(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("postgres"); err != nil {
		t.Skip("postgres binary not on PATH; skipping concurrent EnsureSchema test")
	}

	srv, err := postgrestest.Start(t.Context())
	require.NoError(t, err)
	t.Cleanup(srv.Cleanup)

	dsn, err := srv.CreateDatabase(t.Context())
	require.NoError(t, err)

	const workers = 8
	start := make(chan struct{})
	errs := make(chan error, workers)

	var wg sync.WaitGroup
	for range workers {
		gdb, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
		require.NoError(t, err)
		sqlDB, err := gdb.DB()
		require.NoError(t, err)
		t.Cleanup(func() { _ = sqlDB.Close() })

		mgr := NewPostgresLeaseManager(sqlDB, PostgresLeaseOptions{LeaseTTL: 3 * time.Second})

		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- mgr.EnsureSchema(t.Context())
		}()
	}

	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}
}
