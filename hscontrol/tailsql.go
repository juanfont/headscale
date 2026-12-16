package hscontrol

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/juanfont/headscale/hscontrol/db/sqliteconfig"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/rs/zerolog/log"
	"github.com/tailscale/tailsql/authorizer"
	"github.com/tailscale/tailsql/server/tailsql"
	"golang.org/x/sync/errgroup"
	"tailscale.com/net/memnet"
	"tailscale.com/net/netx"
)

const (
	tailsqlHostname = "tailsql"
	tailsqlTag      = "tag:tailsql"
)

var errTailSQLStatementDenied = errors.New("statement not allowed")

// tailsqlDenied matches statements that write despite a read-only connection:
// ATTACH and VACUUM INTO create files, PRAGMA can lift query_only. Table-valued
// pragma_* functions stay allowed; \b does not split on "_".
var tailsqlDenied = regexp.MustCompile(`(?i)\b(attach|vacuum|pragma)\b`)

func checkTailSQLQuery(q tailsql.Query) (tailsql.Query, error) {
	q, err := tailsql.DefaultCheckQuery(q)
	if err != nil {
		return q, err
	}

	if m := tailsqlDenied.FindString(q.Query); m != "" {
		return q, fmt.Errorf("%w: %s", errTailSQLStatementDenied, m)
	}

	return q, nil
}

// runTailSQLService serves a read-only SQL UI over the database at dbPath as
// a tagged node on headscale's own tailnet, until ctx ends.
func runTailSQLService(
	ctx context.Context,
	st *state.State,
	dial netx.DialFunc,
	controlURL, stateDir, dbPath string,
) error {
	logf := util.TSLogfWrapper()

	dsn, err := sqliteconfig.ReadOnly(dbPath).ToURL()
	if err != nil {
		return fmt.Errorf("tailsql database url: %w", err)
	}

	ts, wait, err := newEmbeddedNode(
		ctx,
		st,
		dial,
		controlURL,
		stateDir,
		tailsqlHostname,
		tailsqlTag,
	)
	if err != nil {
		return err
	}
	defer ts.Close()
	defer wait()

	lc, err := ts.LocalClient()
	if err != nil {
		return fmt.Errorf("tailsql local client: %w", err)
	}

	tsql, err := tailsql.NewServer(tailsql.Options{
		LocalClient: lc,
		Authorize:   authorizer.ACLGrants(logf),
		CheckQuery:  checkTailSQLQuery,
		Sources: []tailsql.DBSpec{{
			Source: "headscale",
			Label:  "headscale - sqlite",
			Driver: "sqlite",
			URL:    dsn,
			Named: map[string]string{
				"schema": `select * from sqlite_schema`,
			},
		}},
	})
	if err != nil {
		return fmt.Errorf("creating tailsql server: %w", err)
	}
	defer tsql.Close()

	ln80, err := ts.Listen("tcp", ":80")
	if err != nil {
		return fmt.Errorf("tailsql listen :80: %w", err)
	}

	var (
		ln  = ln80
		url = "http://" + tailsqlHostname
	)

	// Closed and waited for before returning: they read the database.
	var (
		servers []*http.Server
		serving sync.WaitGroup
	)

	serve := func(ln net.Listener, h http.Handler) {
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, srv)

		serving.Go(func() { _ = srv.Serve(ln) })
	}

	// Headscale sends cert domains only with MagicDNS and dns.certificates.
	if domains := ts.CertDomains(); len(domains) > 0 {
		url = "https://" + domains[0]

		ln, err = ts.ListenTLS("tcp", ":443")
		if err != nil {
			return fmt.Errorf("tailsql listen :443: %w", err)
		}

		serve(ln80, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			//nolint:gosec // G710: url is a trusted cert domain
			http.Redirect(w, r, url+r.RequestURI, http.StatusPermanentRedirect)
		}))
	}

	serve(ln, tsql.NewMux())

	ip4, ip6 := ts.TailscaleIPs()
	log.Info().
		Str("url", url).
		Stringer("ipv4", ip4).
		Stringer("ipv6", ip6).
		Msgf("tailsql ready; grant %s the app capability tailscale.com/cap/tailsql to use it", tailsqlTag)

	<-ctx.Done()

	for _, srv := range servers {
		_ = srv.Close()
	}

	serving.Wait()

	return nil
}

// startTailSQL runs tailsql as a node of headscale's own tailnet, reaching
// control through srv on an in-memory listener. The returned stop cancels
// it and waits until it has returned.
func (h *Headscale) startTailSQL(
	ctx context.Context,
	eg *errgroup.Group,
	srv *http.Server,
) (func(), error) {
	if !h.cfg.TailSQL.Enabled {
		return func() {}, nil
	}

	// Embedded nodes reach control in memory: no port, and no TLS or
	// proxy between them and the server. Noise encrypts the stream.
	var controlNet memnet.Network

	controlLn, err := controlNet.Listen("tcp", embeddedControlAddr)
	if err != nil {
		return nil, fmt.Errorf("embedded control listener: %w", err)
	}

	// Shares the main server: its Shutdown ends this Serve too.
	eg.Go((&httpListener{name: "embedded control", srv: srv, ln: controlLn}).serve)

	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == embeddedControlAddr {
			return controlNet.Dial(ctx, network, addr)
		}

		return new(net.Dialer).DialContext(ctx, network, addr)
	}

	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})

	eg.Go(func() error {
		defer close(done)

		err := runTailSQLService(
			ctx,
			h.state,
			dial,
			"http://"+embeddedControlAddr,
			h.cfg.AbsPath(h.cfg.TailSQL.StateDir),
			h.cfg.SQLitePath(),
		)
		if err != nil {
			log.Error().Err(err).Msg("tailsql stopped")
		}

		return nil
	})

	return sync.OnceFunc(func() {
		log.Info().Msg("shutting down tailsql")
		cancel()
		<-done
	}), nil
}
