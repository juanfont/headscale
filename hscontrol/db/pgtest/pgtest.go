// Package pgtest starts a PostgreSQL server for a test.
package pgtest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"

	"zombiezen.com/go/postgrestest"
)

// startTries is how often [Start] begins again: another server can take a port again.
const startTries = 4

// errNotOurs: another server answers on the port that ours was to have.
var errNotOurs = errors.New("another server has the port")

// Start is [postgrestest.Start] that never hands out the server of another test.
// postgrestest finds a free port, lets go of it and starts the server on it; if another
// server takes the port meanwhile, ours exits and the other answers the ping. Such a
// server lets any password in, so the test would run on it and lose its database when
// the other test ends.
func Start(ctx context.Context) (*postgrestest.Server, error) {
	for range startTries - 1 {
		srv, err := start(ctx)
		if !errors.Is(err, errNotOurs) {
			return srv, err
		}
	}

	return start(ctx)
}

func start(ctx context.Context) (*postgrestest.Server, error) {
	srv, err := postgrestest.Start(ctx)
	if err != nil {
		return nil, err
	}

	err = checkOurs(ctx, srv.DefaultDatabase())
	if err != nil {
		srv.Cleanup()

		return nil, err
	}

	return srv, nil
}

// checkOurs reports [errNotOurs] unless each loopback address that answers at the port
// of dsn has the server that was started with its password, which is in a file beside
// the data. The server listens on "localhost": it starts with 127.0.0.1 or ::1 alone,
// and a client may reach either, so each is asked by itself. An address where nothing
// listens, as ::1 on a machine without IPv6, is passed over.
func checkOurs(ctx context.Context, dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return err
	}

	want, _ := u.User.Password()
	answered := false

	for _, host := range []string{"127.0.0.1", "::1"} {
		at := *u
		at.Host = net.JoinHostPort(host, u.Port())

		var d net.Dialer

		c, err := d.DialContext(ctx, "tcp", at.Host)
		if err != nil {
			continue
		}

		_ = c.Close()
		answered = true

		err = hasPassword(ctx, at.String(), want)
		if err != nil {
			return fmt.Errorf("%s: %w", at.Host, err)
		}
	}

	if !answered {
		return errNotOurs
	}

	return nil
}

// hasPassword reports [errNotOurs] unless the password file beside the data of the
// server at dsn holds want.
func hasPassword(ctx context.Context, dsn, want string) error {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	var ours bool

	err = db.QueryRowContext(
		ctx,
		`SELECT pg_read_file(current_setting('data_directory') || '/../password') = $1`,
		want,
	).Scan(&ours)
	if err != nil {
		return fmt.Errorf("%w: %w", errNotOurs, err)
	}

	if !ours {
		return errNotOurs
	}

	return nil
}
