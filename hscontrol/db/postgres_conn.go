package db

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
	"tailscale.com/net/ktimeout"
)

// deadConnTimeout bounds how long a connection stays in use whose other end
// does not acknowledge what it is sent. A database that is slow to answer does,
// so its statements are not cut short.
const deadConnTimeout = 10 * time.Second

// txBounds are the settings of each transaction of the server. If the network is
// cut, PostgreSQL would else keep the session of a transaction that never goes
// on, with its locks, until TCP gives it up, by default hours later; whoever
// needs one of its rows waits as long, and others wait for them.
var txBounds = map[string]time.Duration{
	"idle_in_transaction_session_timeout": 10 * time.Second,
	// Longer, so that who waits for a cut session gets the row.
	"lock_timeout": 15 * time.Second,
}

// pgConns opens the connections of a pool.
type pgConns struct {
	driver.Connector

	// begin starts a transaction, and is nil until [boundTransactions]: a migration
	// may hold and wait for locks as long as it needs.
	begin atomic.Pointer[string]
}

// Name and Initialize make it a gorm plugin, by which [boundTransactions] finds
// it.
func (*pgConns) Name() string { return "headscale:postgres-connections" }

func (*pgConns) Initialize(*gorm.DB) error { return nil }

func newPGConns(dsn string) (*pgConns, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("reading the PostgreSQL settings: %w", err)
	}

	unanswered := ktimeout.UserTimeout(deadConnTimeout)
	dialer := net.Dialer{
		// For a connection that waits for an answer, with nothing on its way.
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     deadConnTimeout / 2,
			Interval: deadConnTimeout / 2,
			Count:    2,
		},
		Control: func(network, address string, c syscall.RawConn) error {
			if !strings.HasPrefix(network, "tcp") {
				return nil
			}

			return unanswered(network, address, c)
		},
	}
	cfg.DialFunc = dialer.DialContext

	return &pgConns{Connector: stdlib.GetConnector(*cfg)}, nil
}

// boundTransactions has every transaction from here on begin with [txBounds],
// but for a setting that the administrator of the database has set. They come
// with the BEGIN: that costs no round trip, a pooler takes them, and they leave
// nothing in a session that the pooler gives to another client.
func boundTransactions(db *gorm.DB) error {
	conns, ok := db.Plugins[(*pgConns)(nil).Name()].(*pgConns)
	if !ok {
		return nil
	}

	var unset []string

	err := db.Raw(
		"SELECT name FROM pg_settings WHERE source = 'default' AND name IN ? ORDER BY name",
		slices.Collect(maps.Keys(txBounds)),
	).Scan(&unset).Error
	if _, refused := errors.AsType[*pgconn.PgError](err); refused {
		log.Info().Err(err).
			Msg("the database cannot tell its timeouts: a transaction whose connection breaks may hold its locks for long")

		return nil
	}

	if err != nil {
		return fmt.Errorf("asking PostgreSQL for its timeouts: %w", err)
	}

	if len(unset) == 0 {
		return nil
	}

	query := []byte("begin")

	for _, name := range unset {
		limit := txBounds[name].Milliseconds()
		query = fmt.Appendf(query, "; set local %s = %d", name, limit)
	}

	begin := string(query)
	conns.begin.Store(&begin)

	return nil
}

func (c *pgConns) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}

	pg, ok := conn.(*stdlib.Conn)
	if !ok {
		return conn, nil
	}

	return &pgConn{Conn: pg, begin: &c.begin}, nil
}

type pgConn struct {
	*stdlib.Conn

	begin *atomic.Pointer[string]
}

func (c *pgConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	begin := c.begin.Load()
	if begin == nil || opts != (driver.TxOptions{}) || c.Conn.Conn().IsClosed() {
		return c.Conn.BeginTx(ctx, opts)
	}

	tx, err := c.Conn.Conn().BeginTx(ctx, pgx.TxOptions{BeginQuery: *begin})
	if err != nil {
		return nil, err
	}

	return pgTx{ctx: ctx, tx: tx}, nil
}

type pgTx struct {
	ctx context.Context //nolint:containedctx // as pgx's own; driver.Tx takes none
	tx  pgx.Tx
}

func (t pgTx) Commit() error   { return t.tx.Commit(t.ctx) }
func (t pgTx) Rollback() error { return t.tx.Rollback(t.ctx) }
