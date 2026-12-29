package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"
)

// ErrDatabaseInUse is a database another headscale server holds. Two servers
// on one database each keep their own NodeStore and overwrite each other.
var ErrDatabaseInUse = errors.New("database is in use by another headscale server")

// postgresLockKey names headscale's advisory lock in its database.
const postgresLockKey int64 = 0x68656164736361 // "headsca"

// lockPostgres holds a session advisory lock on a connection of its own,
// taken from sqlDB and released when the returned closer closes it.
// shortcut: a lost connection drops the lock without telling the server;
// reacquire on reconnect if that ever matters.
func lockPostgres(ctx context.Context, sqlDB *sql.DB) (io.Closer, error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("connection for the database lock: %w", err)
	}

	var locked bool

	err = conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", postgresLockKey).
		Scan(&locked)
	if err != nil {
		_ = conn.Close()

		return nil, fmt.Errorf("taking the database lock: %w", err)
	}

	if !locked {
		_ = conn.Close()

		return nil, ErrDatabaseInUse
	}

	return postgresLock{conn}, nil
}

// postgresLock is the connection that holds the lock.
type postgresLock struct{ *sql.Conn }

// Close gives the lock up before the connection goes: PostgreSQL frees what a
// closed connection held only some time later, and refuses a server that starts
// in between.
func (l postgresLock) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := l.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", postgresLockKey)

	return errors.Join(err, l.Conn.Close())
}
