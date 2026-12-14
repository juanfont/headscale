package ha

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog/log"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// haSchemaLockKey serializes concurrent cold-start CREATE TABLE IF NOT EXISTS
// calls on ha_leases so PostgreSQL does not raise SQLSTATE 23505 on pg_type.
const haSchemaLockKey int64 = 0x68615f6c65617365 // "ha_lease"

const createHALeasesTableSQL = `
CREATE TABLE IF NOT EXISTS ha_leases (
	name text PRIMARY KEY,
	holder_id text NOT NULL,
	epoch bigint NOT NULL DEFAULT 1,
	acquired_at timestamptz NOT NULL,
	expires_at timestamptz NOT NULL,
	peer_addr text NOT NULL DEFAULT ''
);`

const tryAcquireLeaseSQL = `
INSERT INTO ha_leases (name, holder_id, epoch, acquired_at, expires_at, peer_addr)
VALUES ($1, $2, 1, now(), now() + $3 * interval '1 microsecond', $4)
ON CONFLICT (name) DO UPDATE
SET holder_id   = EXCLUDED.holder_id,
    epoch       = ha_leases.epoch + 1,
    acquired_at = now(),
    expires_at  = now() + $3 * interval '1 microsecond',
    peer_addr   = EXCLUDED.peer_addr
WHERE ha_leases.expires_at <= now()
RETURNING epoch, acquired_at, expires_at;`

const renewLeaseSQL = `
UPDATE ha_leases
SET expires_at = now() + $4 * interval '1 microsecond',
    peer_addr  = $5
WHERE name = $1
  AND holder_id = $2
  AND epoch = $3
  AND expires_at > now()
RETURNING expires_at;`

const releaseLeaseSQL = `
UPDATE ha_leases
SET expires_at = now()
WHERE name = $1
  AND holder_id = $2
  AND epoch = $3;`

const currentLeaseSQL = `
SELECT name, holder_id, epoch, acquired_at, expires_at, peer_addr
FROM ha_leases
WHERE name = $1;`

// PostgresLeaseOptions configures [PostgresLeaseManager].
type PostgresLeaseOptions struct {
	LeaseName     string
	HolderID      string
	AdvertiseAddr string
	LeaseTTL      time.Duration
	RenewInterval time.Duration
	RetryInterval time.Duration

	// MonoNow optionally overrides monotonic elapsed nanoseconds for tests.
	// When nil, time.Since(origin) is used.
	MonoNow func() time.Duration
}

// PostgresLeaseManager implements [LeaseManager] using a dedicated PostgreSQL
// connection pool and the ha_leases table.
type PostgresLeaseManager struct {
	db            *sql.DB
	ownsDB        bool
	leaseName     string
	holderID      string
	advertiseAddr string
	leaseTTL      time.Duration
	renewInterval time.Duration
	retryInterval time.Duration
	origin        time.Time
	monoNowFn     func() time.Duration
}

// OpenPostgresLeaseManager opens a dedicated PostgreSQL pool for HA lease
// coordination using cfg's database and HA settings. Using a separate pool
// isolates lease heartbeats from Headscale's main GORM pool and fencing hooks.
func OpenPostgresLeaseManager(cfg *types.Config) (*PostgresLeaseManager, error) {
	if cfg.Database.Type != types.DatabasePostgres {
		return nil, fmt.Errorf("ha: postgres lease manager requires database.type postgres, got %q", cfg.Database.Type)
	}

	pg := cfg.Database.Postgres
	pass, err := types.ResolveSecret("database.postgres.pass", string(pg.Pass))
	if err != nil {
		return nil, err
	}

	pg.Pass = types.Secret(pass)

	gormDB, err := gorm.Open(postgres.Open(pg.DSN()), &gorm.Config{
		Logger:         logger.Discard,
		TranslateError: true,
	})
	if err != nil {
		return nil, fmt.Errorf("ha: opening postgres lease connection: %w", err)
	}

	sqlDB, err := gormDB.DB()
	if err != nil {
		return nil, fmt.Errorf("ha: extracting postgres sql.DB: %w", err)
	}

	// Dedicated small pool so lease renewals and /health pings never starve.
	sqlDB.SetMaxOpenConns(4)
	sqlDB.SetMaxIdleConns(2)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)

	mgr := NewPostgresLeaseManager(sqlDB, PostgresLeaseOptions{
		LeaseName:     DefaultLeaseName,
		HolderID:      ResolveHolderID(cfg.HA.HolderID),
		AdvertiseAddr: string(cfg.HA.AdvertiseAddr),
		LeaseTTL:      cfg.HA.LeaseTTL,
		RenewInterval: cfg.HA.RenewInterval,
		RetryInterval: cfg.HA.RetryInterval,
	})
	mgr.ownsDB = true

	return mgr, nil
}

// NewPostgresLeaseManager wraps an existing *sql.DB (caller retains ownership
// unless opened via [OpenPostgresLeaseManager]).
func NewPostgresLeaseManager(sqlDB *sql.DB, opts PostgresLeaseOptions) *PostgresLeaseManager {
	if opts.LeaseName == "" {
		opts.LeaseName = DefaultLeaseName
	}

	opts.HolderID = ResolveHolderID(opts.HolderID)

	if opts.LeaseTTL <= 0 {
		opts.LeaseTTL = 12 * time.Second
	}

	if opts.RenewInterval <= 0 {
		opts.RenewInterval = 3 * time.Second
	}

	if opts.RetryInterval <= 0 {
		opts.RetryInterval = 2 * time.Second
	}

	origin := time.Now()
	monoFn := opts.MonoNow
	if monoFn == nil {
		monoFn = func() time.Duration { return time.Since(origin) }
	}

	return &PostgresLeaseManager{
		db:            sqlDB,
		leaseName:     opts.LeaseName,
		holderID:      opts.HolderID,
		advertiseAddr: opts.AdvertiseAddr,
		leaseTTL:      opts.LeaseTTL,
		renewInterval: opts.RenewInterval,
		retryInterval: opts.RetryInterval,
		origin:        origin,
		monoNowFn:     monoFn,
	}
}

func (m *PostgresLeaseManager) HolderID() string {
	return m.holderID
}

// EnsureSchema idempotently creates the PostgreSQL ha_leases table without
// touching Headscale's SQLite schema.sql or squibble validation.
// A transaction-scoped advisory lock serializes concurrent cold-starting
// replicas against a fresh database because PostgreSQL's CREATE TABLE IF NOT
// EXISTS can otherwise race on pg_type_typname_nsp_index (SQLSTATE 23505).
func (m *PostgresLeaseManager) EnsureSchema(ctx context.Context) error {
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("ha: starting schema transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, haSchemaLockKey); err != nil {
		return fmt.Errorf("ha: acquiring schema lock: %w", err)
	}

	if _, err := tx.ExecContext(ctx, createHALeasesTableSQL); err != nil {
		return fmt.Errorf("ha: ensuring ha_leases table: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("ha: committing schema transaction: %w", err)
	}

	return nil
}

// Ping verifies connectivity to PostgreSQL with a bounded 1s timeout.
func (m *PostgresLeaseManager) Ping(ctx context.Context) error {
	pingCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()

	return m.db.PingContext(pingCtx)
}

// Current reads the current ha_leases row, if any.
func (m *PostgresLeaseManager) Current(ctx context.Context) (LeaseState, bool, error) {
	var st LeaseState

	err := m.db.QueryRowContext(ctx, currentLeaseSQL, m.leaseName).Scan(
		&st.Name,
		&st.HolderID,
		&st.Epoch,
		&st.AcquiredAt,
		&st.ExpiresAt,
		&st.PeerAddr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return LeaseState{}, false, nil
	}

	if err != nil {
		return LeaseState{}, false, fmt.Errorf("ha: querying current lease: %w", err)
	}

	return st, true, nil
}

// TryAcquire attempts one atomic lease acquisition. On success it starts the
// background renewal loop and monotonic self-fencing watchdog.
func (m *PostgresLeaseManager) TryAcquire(ctx context.Context) (Lease, bool, error) {
	// Record monotonic timestamp BEFORE issuing SQL so our local safe window
	// is guaranteed conservative relative to PostgreSQL's server-side now().
	attemptStart := m.monoNowFn()

	queryCtx, cancel := context.WithTimeout(ctx, min(m.leaseTTL, 5*time.Second))
	defer cancel()

	var (
		epoch      int64
		acquiredAt time.Time
		expiresAt  time.Time
	)

	err := m.db.QueryRowContext(
		queryCtx,
		tryAcquireLeaseSQL,
		m.leaseName,
		m.holderID,
		m.leaseTTL.Microseconds(),
		m.advertiseAddr,
	).Scan(&epoch, &acquiredAt, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}

	if err != nil {
		return nil, false, fmt.Errorf("ha: acquiring lease: %w", err)
	}

	l := newPostgresLease(ctx, m, epoch, attemptStart)
	setEpochMetric(epoch)

	log.Info().
		Str("lease", m.leaseName).
		Str("holder_id", m.holderID).
		Int64("epoch", epoch).
		Time("expires_at", expiresAt.UTC()).
		Msg("ha: acquired leader lease")

	return l, true, nil
}

// AcquireOrWait polls until leadership is acquired or ctx is cancelled.
func (m *PostgresLeaseManager) AcquireOrWait(ctx context.Context, onObserved func(LeaseState)) (Lease, error) {
	ticker := time.NewTicker(m.retryInterval)
	defer ticker.Stop()

	for {
		lease, acquired, err := m.TryAcquire(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}

			log.Warn().Err(err).Str("holder_id", m.holderID).Msg("ha: lease acquisition attempt failed, will retry")
		} else if acquired {
			return lease, nil
		}

		// Refresh observed leader state while standby so /health, /ready,
		// metrics, and standby proxy stay accurate.
		if cur, ok, curErr := m.Current(ctx); curErr == nil && ok {
			setEpochMetric(cur.Epoch)

			if onObserved != nil {
				onObserved(cur)
			}
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

// Close closes the underlying *sql.DB if owned by this manager.
func (m *PostgresLeaseManager) Close() error {
	if m.ownsDB && m.db != nil {
		return m.db.Close()
	}

	return nil
}

// postgresLease holds an active lease epoch with background renewal and a
// monotonic-clock watchdog that self-fences before PostgreSQL expiry.
type postgresLease struct {
	mgr        *PostgresLeaseManager
	epoch      int64
	safeWindow time.Duration

	leaseCtx    context.Context //nolint:containedctx
	cancelLease context.CancelCauseFunc

	loopCtx    context.Context //nolint:containedctx
	cancelLoop context.CancelFunc
	loopWG     sync.WaitGroup

	// lastRenewed holds monotonic nanoseconds (via mgr.monoNowFn()) recorded
	// BEFORE the most recent successful acquire/renew SQL statement.
	lastRenewed atomic.Int64

	lost        atomic.Bool
	fenceOnce   sync.Once
	closeOnce   sync.Once
	releaseOnce sync.Once
}

func newPostgresLease(
	parentCtx context.Context,
	mgr *PostgresLeaseManager,
	epoch int64,
	acquiredMono time.Duration,
) *postgresLease {
	margin := computeSafetyMargin(mgr.leaseTTL, mgr.renewInterval)
	safeWindow := mgr.leaseTTL - margin

	leaseCtx, cancelLease := context.WithCancelCause(parentCtx)
	loopCtx, cancelLoop := context.WithCancel(context.Background())

	l := &postgresLease{
		mgr:         mgr,
		epoch:       epoch,
		safeWindow:  safeWindow,
		leaseCtx:    leaseCtx,
		cancelLease: cancelLease,
		loopCtx:     loopCtx,
		cancelLoop:  cancelLoop,
	}
	l.lastRenewed.Store(int64(acquiredMono))

	// Check immediately in case Acquire itself already exceeded safeWindow.
	if mgr.monoNowFn()-acquiredMono >= safeWindow {
		l.selfFence(fmt.Errorf("%w: acquisition latency exceeded safe lease window (%s)", ErrLeaseLost, safeWindow))
		return l
	}

	watchTick := max(min(margin/4, 250*time.Millisecond), 10*time.Millisecond)

	l.loopWG.Add(2)
	go l.renewLoop()
	go l.watchdogLoop(watchTick)

	return l
}

func (l *postgresLease) Name() string     { return l.mgr.leaseName }
func (l *postgresLease) HolderID() string { return l.mgr.holderID }
func (l *postgresLease) Epoch() int64     { return l.epoch }

func (l *postgresLease) Context() context.Context { return l.leaseCtx }
func (l *postgresLease) Lost() bool               { return l.lost.Load() }

// CheckLocal verifies using the monotonic clock that leadership has not been
// lost or exceeded the local safety margin. Called inline before every DB write.
func (l *postgresLease) CheckLocal() error {
	if l.lost.Load() {
		return ErrLeaseLost
	}

	elapsed := l.mgr.monoNowFn() - time.Duration(l.lastRenewed.Load())
	if elapsed >= l.safeWindow {
		l.selfFence(fmt.Errorf("%w: monotonic watchdog elapsed %s >= safe window %s", ErrLeaseLost, elapsed, l.safeWindow))
		return ErrLeaseLost
	}

	return nil
}

// OnFenceViolation immediately triggers self-fencing when the database rejects
// a write due to an expired or superseded epoch.
func (l *postgresLease) OnFenceViolation(err error) {
	l.selfFence(fmt.Errorf("%w: %w", ErrLeaseLost, err))
}

func (l *postgresLease) selfFence(cause error) {
	l.fenceOnce.Do(func() {
		l.lost.Store(true)
		setIsLeaderMetric(false)
		recordTransition("fenced")

		log.Error().
			Err(cause).
			Str("lease", l.mgr.leaseName).
			Str("holder_id", l.mgr.holderID).
			Int64("epoch", l.epoch).
			Msg("ha: self-fencing leader replica")

		l.cancelLoop()
		l.cancelLease(cause)
	})
}

func (l *postgresLease) watchdogLoop(tick time.Duration) {
	defer l.loopWG.Done()

	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-l.loopCtx.Done():
			return
		case <-ticker.C:
			elapsed := l.mgr.monoNowFn() - time.Duration(l.lastRenewed.Load())
			if elapsed >= l.safeWindow {
				l.selfFence(fmt.Errorf("%w: local monotonic watchdog expired (%s >= %s)", ErrLeaseLost, elapsed, l.safeWindow))
				return
			}
		}
	}
}

func (l *postgresLease) renewLoop() {
	defer l.loopWG.Done()

	normalInterval := l.mgr.renewInterval
	retryInterval := max(min(l.mgr.renewInterval/3, 500*time.Millisecond), 25*time.Millisecond)

	timer := time.NewTimer(normalInterval)
	defer timer.Stop()

	for {
		select {
		case <-l.loopCtx.Done():
			return
		case <-timer.C:
			err := l.renewOnce()
			if err == nil {
				timer.Reset(normalInterval)
				continue
			}

			if errors.Is(err, ErrLeaseLost) {
				l.selfFence(err)
				return
			}

			// Transient DB/network error: retry faster until either renewal
			// succeeds or the monotonic watchdog triggers self-fencing.
			if l.CheckLocal() != nil {
				return
			}

			timer.Reset(retryInterval)
		}
	}
}

func (l *postgresLease) renewOnce() error {
	attemptStart := l.mgr.monoNowFn()
	remaining := l.safeWindow - (attemptStart - time.Duration(l.lastRenewed.Load()))
	if remaining <= 0 {
		recordRenewal("lost")
		return fmt.Errorf("%w: safe window already exhausted before renewal", ErrLeaseLost)
	}

	timeout := max(min(l.mgr.renewInterval, remaining), 250*time.Millisecond)

	queryCtx, cancel := context.WithTimeout(l.loopCtx, timeout)
	defer cancel()

	var expiresAt time.Time

	err := l.mgr.db.QueryRowContext(
		queryCtx,
		renewLeaseSQL,
		l.mgr.leaseName,
		l.mgr.holderID,
		l.epoch,
		l.mgr.leaseTTL.Microseconds(),
		l.mgr.advertiseAddr,
	).Scan(&expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		recordRenewal("lost")
		return fmt.Errorf("%w: lease expired or superseded in database", ErrLeaseLost)
	}

	if err != nil {
		if l.loopCtx.Err() != nil {
			return l.loopCtx.Err()
		}

		recordRenewal("error")
		log.Warn().
			Err(err).
			Str("lease", l.mgr.leaseName).
			Str("holder_id", l.mgr.holderID).
			Int64("epoch", l.epoch).
			Msg("ha: lease renewal failed, will retry before watchdog deadline")

		return err
	}

	// Only advance lastRenewed if the query finished within our safe window.
	if l.mgr.monoNowFn()-attemptStart >= l.safeWindow {
		recordRenewal("lost")
		return fmt.Errorf("%w: renewal RTT exceeded safe window", ErrLeaseLost)
	}

	l.lastRenewed.Store(int64(attemptStart))
	recordRenewal("ok")

	return nil
}

// Release stops renewal and immediately sets expires_at = now() in PostgreSQL
// so a standby replica can acquire leadership within ~1-2 seconds.
func (l *postgresLease) Release(ctx context.Context) error {
	var releaseErr error

	l.releaseOnce.Do(func() {
		// Stop renewal goroutines FIRST so no concurrent renewal can race Release.
		l.stopLoops()

		if l.lost.Load() {
			return
		}

		_, err := l.mgr.db.ExecContext(ctx, releaseLeaseSQL, l.mgr.leaseName, l.mgr.holderID, l.epoch)
		if err != nil {
			releaseErr = fmt.Errorf("ha: releasing lease: %w", err)
			return
		}

		log.Info().
			Str("lease", l.mgr.leaseName).
			Str("holder_id", l.mgr.holderID).
			Int64("epoch", l.epoch).
			Msg("ha: gracefully released leader lease")
	})

	return releaseErr
}

func (l *postgresLease) stopLoops() {
	l.closeOnce.Do(func() {
		l.cancelLoop()
		l.loopWG.Wait()
	})
}

// Close stops all background goroutines and cancels the lease context.
func (l *postgresLease) Close() {
	l.stopLoops()
	l.cancelLease(context.Canceled)
}
