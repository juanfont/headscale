package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

var errSQLiteDriver = errors.New("the SQLite driver lacks a method")

// openSQLite is [sqlite.Open] with connections that end a transaction whose
// COMMIT fails. A COMMIT that has to wait for a reader too long leaves it open,
// and [sql.Tx] does not roll back after a COMMIT: every later BEGIN on the
// connection would fail.
func openSQLite(url string) (gorm.Dialector, error) {
	// Connects to nothing; the driver package does not export its driver.
	db, err := sql.Open(sqlite.DriverName, url)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	return &sqlite.Dialector{
		Conn: sql.OpenDB(&sqliteConnector{driver: db.Driver(), url: url}),
	}, nil
}

type sqliteConnector struct {
	driver driver.Driver
	url    string
}

func (c *sqliteConnector) Driver() driver.Driver { return c.driver }

func (c *sqliteConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.driver.Open(c.url)
	if err != nil {
		return nil, err
	}

	full, ok := conn.(sqliteDriverConn)
	if !ok {
		_ = conn.Close()

		return nil, errSQLiteDriver
	}

	return sqliteConn{full}, nil
}

// sqliteDriverConn is what [database/sql] uses of a connection of the driver.
type sqliteDriverConn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.QueryerContext
	driver.Pinger
}

type sqliteConn struct{ sqliteDriverConn }

func (c sqliteConn) BeginTx(
	ctx context.Context,
	opts driver.TxOptions,
) (driver.Tx, error) {
	tx, err := c.sqliteDriverConn.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}

	return sqliteTx{tx}, nil
}

type sqliteTx struct{ driver.Tx }

func (t sqliteTx) Commit() error {
	err := t.Tx.Commit()
	if err != nil {
		// Fails if SQLite did it already.
		_ = t.Rollback()
	}

	return err
}
