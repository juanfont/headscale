package state

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// commitFault is what happens to one COMMIT on its way.
type commitFault struct {
	// drop leaves the COMMIT out: the server never gets it.
	drop bool
	// late passes it on only after the client's side is closed.
	late time.Duration
	// answers passes the server's answer on. Else the connection breaks.
	answers bool
	// down has the database out of reach from then on.
	down bool
	// seen runs before all that.
	seen func()
}

// commitProxy is a PostgreSQL server whose connections can break at COMMIT.
type commitProxy struct {
	back string

	mu    sync.Mutex
	next  *commitFault
	down  bool
	conns map[net.Conn]bool
}

// newCommitProxy puts a proxy in front of the server of cfg.
func newCommitProxy(t *testing.T, cfg *types.Config) *commitProxy {
	t.Helper()

	pg := &cfg.Database.Postgres
	p := &commitProxy{
		back:  net.JoinHostPort(pg.Host, strconv.Itoa(pg.Port)),
		conns: map[net.Conn]bool{},
	}

	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = l.Close()

		p.reach(false)
	})

	addr, err := netip.ParseAddrPort(l.Addr().String())
	require.NoError(t, err)

	pg.Host, pg.Port = addr.Addr().String(), int(addr.Port())

	go func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}

			go p.serve(client)
		}
	}()

	return p
}

// fault has f happen to the next COMMIT.
func (p *commitProxy) fault(f commitFault) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.next = &f
}

// happened reports whether the fault was met.
func (p *commitProxy) happened() bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.next == nil
}

func (p *commitProxy) take(message []byte) (commitFault, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.next == nil || !bytes.Contains(message, []byte("commit\x00")) {
		return commitFault{}, false
	}

	f := *p.next
	p.next = nil

	return f, true
}

// reach has the database within reach or not. Out of reach its connections
// break, but for keep, and it takes no more.
func (p *commitProxy) reach(ok bool, keep ...net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.down = !ok
	if ok {
		return
	}

	for c := range p.conns {
		if !slices.Contains(keep, c) {
			_ = c.Close()
		}
	}
}

func (p *commitProxy) add(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.down {
		return false
	}

	p.conns[c] = true

	return true
}

func (p *commitProxy) serve(client net.Conn) {
	defer client.Close()

	if !p.add(client) {
		return
	}

	server, err := new(net.Dialer).DialContext(context.Background(), "tcp", p.back)
	if err != nil {
		return
	}
	defer server.Close()

	answers := make(chan []byte)

	go func() {
		defer close(answers)

		for {
			buf := make([]byte, 1<<16)

			n, err := server.Read(buf)
			if err != nil {
				return
			}

			answers <- buf[:n]
		}
	}()

	// The client may have more to say while the server answers.
	asks := make(chan []byte)

	go func() {
		defer close(asks)

		for {
			buf := make([]byte, 1<<16)

			n, err := client.Read(buf)
			if err != nil {
				return
			}

			asks <- buf[:n]
		}
	}()

	for {
		select {
		case answer, ok := <-answers:
			if !ok {
				go drain(asks)

				return
			}

			_, _ = client.Write(answer)
		case ask, ok := <-asks:
			if !ok {
				go drain(answers)

				return
			}

			f, hit := p.take(ask)
			if !hit {
				_, _ = server.Write(ask)

				continue
			}

			p.breakAt(f, ask, client, server, answers)

			go drain(asks)
			go drain(answers)

			return
		}
	}
}

func (p *commitProxy) breakAt(
	f commitFault,
	ask []byte,
	client, server net.Conn,
	answers <-chan []byte,
) {
	if f.seen != nil {
		f.seen()
	}

	if f.late > 0 {
		_ = client.Close()

		<-time.After(f.late)
	}

	// Before the answer: with it the test goes on, and may want the database back.
	if f.down {
		p.reach(false, client)
	}

	if !f.drop {
		_, _ = server.Write(ask)

		// The answer ends with the server ready for more.
		for answer := range answers {
			if f.answers {
				_, _ = client.Write(answer)
			}

			if bytes.HasSuffix(answer, []byte("Z\x00\x00\x00\x05I")) {
				break
			}
		}
	}
}

func drain(c <-chan []byte) {
	for range c { //nolint:revive // lets the reader end
	}
}

// lostCommitState is a State behind a commitProxy, with one connection for
// queries: the question after a lost COMMIT must not need a second.
func lostCommitState(
	t *testing.T,
	change func(*types.Config),
) (*State, *commitProxy, *types.Config) {
	t.Helper()

	cfg := postgresTestConfig(t)
	cfg.Database.Postgres.MaxOpenConnections = 1
	cfg.Database.Postgres.MaxIdleConnections = 1

	if change != nil {
		change(cfg)
	}

	p := newCommitProxy(t, cfg)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	return s, p, cfg
}

// TestWriteLearnsHowItsCommitEnded: a write whose COMMIT got no answer reports
// what the database holds.
func TestWriteLearnsHowItsCommitEnded(t *testing.T) {
	s, p, _ := lostCommitState(t, nil)

	require.NoError(t, s.db.DB.Exec(
		`CREATE TABLE twins (id int UNIQUE DEFERRABLE INITIALLY DEFERRED)`,
	).Error)

	add := func(name string) func(*gorm.DB) error {
		return func(tx *gorm.DB) error {
			return tx.Create(&types.User{Name: name}).Error
		}
	}

	cancelled, cancel := context.WithCancel(t.Context())
	defer cancel()

	for _, tt := range []struct {
		name    string
		fault   commitFault
		ctx     context.Context //nolint:containedctx
		write   func(*gorm.DB) error
		stored  bool
		fails   bool
		unknown bool
	}{
		{
			name:   "answer-lost",
			stored: true,
		},
		{
			name:  "commit-lost",
			fault: commitFault{drop: true},
			fails: true,
		},
		{
			name:   "commit-late",
			fault:  commitFault{late: 300 * time.Millisecond},
			stored: true,
		},
		{
			name:   "caller-gone",
			fault:  commitFault{seen: cancel},
			ctx:    cancelled,
			stored: true,
		},
		{
			name:    "database-gone",
			fault:   commitFault{down: true},
			stored:  true,
			fails:   true,
			unknown: true,
		},
		// The database is gone in the last two as well: no question is asked.
		{
			name:  "refused",
			fault: commitFault{answers: true, down: true},
			write: func(tx *gorm.DB) error {
				return tx.Exec("INSERT INTO twins VALUES (1), (1)").Error
			},
			fails: true,
		},
		{
			name:  "nothing-written",
			fault: commitFault{down: true},
			write: func(*gorm.DB) error { return nil },
			fails: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn := s.db.DB
			if tt.ctx != nil {
				conn = conn.WithContext(tt.ctx)
			}

			write := tt.write
			if write == nil {
				write = add(tt.name)
			}

			p.fault(tt.fault)

			_, err := db.Write(conn, func(tx *gorm.DB) (struct{}, error) {
				return struct{}{}, write(tx)
			})

			require.True(t, p.happened())
			p.reach(true)

			assert.Equal(t, tt.fails, err != nil, "%v", err)
			assert.Equal(t, tt.unknown, errorIsUnknown(err), "%v", err)

			var users int64

			require.Eventually(t, func() bool {
				return s.db.DB.Model(&types.User{}).
					Where("name = ?", tt.name).
					Count(&users).Error == nil
			}, 5*time.Second, 10*time.Millisecond)
			assert.Equal(t, tt.stored, users == 1)
		})
	}
}

func errorIsUnknown(err error) bool { return errors.Is(err, db.ErrCommitUnknown) }

// TestWritesWithoutCommitStatus: a server without the functions that tell how a
// transaction ended works, and the outcome of a lost COMMIT is unknown there.
func TestWritesWithoutCommitStatus(t *testing.T) {
	t.Parallel()

	s, p, cfg := lostCommitState(t, nil)

	s = withoutCommitStatus(t, s, cfg)

	_, _, err := s.CreateUser(types.User{Name: "alice"})
	require.NoError(t, err)

	p.fault(commitFault{})

	_, _, err = s.CreateUser(types.User{Name: "bobby"})
	require.Error(t, err)
	require.True(t, p.happened())
	assert.True(t, errorIsUnknown(err))
}

// withoutCommitStatus is s started again on a server that cannot tell how a
// transaction ended.
func withoutCommitStatus(t *testing.T, s *State, cfg *types.Config) *State {
	t.Helper()

	require.NoError(t, s.db.DB.Exec(
		`ALTER FUNCTION pg_catalog.txid_status(bigint) RENAME TO txid_status_gone`,
	).Error)
	require.NoError(t, s.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	return s
}

// TestUnknownWithdrawalIsPublishedByARetry: an administrator who withdraws an
// approval again, after an answer that did not say if it is stored, has it
// withdrawn, though the row says so already.
func TestUnknownWithdrawalIsPublishedByARetry(t *testing.T) {
	t.Parallel()

	s, p, cfg := lostCommitState(t, nil)
	s = withoutCommitStatus(t, s, cfg)
	l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	node, err := l.join(key.NewMachine().Public(), l.key(true))
	require.NoError(t, err)

	p.fault(commitFault{})

	_, _, err = s.SetNodeApproval(node.ID(), "", false)

	require.True(t, p.happened())
	require.True(t, errorIsUnknown(err), "%v", err)

	node, _, err = s.SetNodeApproval(node.ID(), "", false)
	require.NoError(t, err)
	assert.False(t, node.Approved(), "the answer")

	held, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.False(t, held.Approved(), "in memory")
}

// lostCommitLogins logs devices of user in on s.
type lostCommitLogins struct {
	t    *testing.T
	s    *State
	user *types.User
}

func (l lostCommitLogins) key(reusable bool) string {
	l.t.Helper()

	pak, err := l.s.CreatePreAuthKey(l.user.TypedID(), reusable, false, nil, nil)
	require.NoError(l.t, err)

	return pak.Key
}

// join logs machine in with a new node key, as a client does on every try.
func (l lostCommitLogins) join(
	machine key.MachinePublic,
	authKey string,
) (types.NodeView, error) {
	node, _, err := l.s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			NodeKey:  key.NewNode().Public(),
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: authKey},
			Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
		},
		machine,
	)

	return node, err
}

func (l lostCommitLogins) browser(machine key.MachinePublic) error {
	l.t.Helper()

	id := types.MustAuthID()
	require.NoError(l.t, l.s.SetAuthCacheEntry(
		id,
		types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: machine,
			NodeKey:    key.NewNode().Public(),
			Hostname:   "device",
			Hostinfo:   &tailcfg.Hostinfo{Hostname: "device"},
		}),
	))

	_, _, err := l.s.HandleNodeFromAuthPath(id, types.UserID(l.user.ID), nil, "oidc")

	return err
}

// TestLostCommitKeepsServerAndRowsAlike: what the server holds in memory is
// what its rows hold after each write that stores the row first, though the
// answer to its COMMIT got lost.
func TestLostCommitKeepsServerAndRowsAlike(t *testing.T) {
	s, p, _ := lostCommitState(t, nil)
	user := s.CreateUserForTest("alice")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	l := lostCommitLogins{t: t, s: s, user: user}
	first, second := key.NewMachine().Public(), key.NewMachine().Public()
	single, again := l.key(false), l.key(false)

	// The device of the logins with a key, 0 if the server missed it.
	id := func() types.NodeID {
		for _, n := range s.ListNodes().All() {
			if n.MachineKey() == first {
				return n.ID()
			}
		}

		return 0
	}

	for _, tt := range []struct {
		name  string
		write func() error
	}{
		{
			"join-with-key",
			func() error { _, err := l.join(first, single); return err },
		},
		{
			"join-in-browser",
			func() error { return l.browser(second) },
		},
		{
			"login-with-key",
			func() error { _, err := l.join(first, again); return err },
		},
		{
			"login-in-browser",
			func() error { return l.browser(second) },
		},
		{
			"withdraw-approval",
			func() error {
				_, _, err := s.SetNodeApproval(id(), "", false)

				return err
			},
		},
		{
			"rename-user",
			func() error {
				_, _, err := s.RenameUser(types.UserID(user.ID), "alicia")

				return err
			},
		},
		{
			"create-user",
			func() error {
				_, _, err := s.CreateUser(types.User{Name: "bobby"})

				return err
			},
		},
		{
			"create-local-user",
			func() error {
				_, _, err := s.CreateLocalUser(types.User{Name: "carol"})

				return err
			},
		},
		{
			"delete-node",
			func() error { _, err := s.DeleteNodeIf(id(), ""); return err },
		},
		{
			"delete-user",
			func() error {
				_, _, err := s.DeleteUserIf(types.UserID(user.ID), true, false, "")

				return err
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p.fault(commitFault{})

			err := tt.write()

			require.True(t, p.happened(), "no COMMIT was lost")
			require.NoError(t, err)

			rows, err := s.db.ListNodes()
			require.NoError(t, err)

			stored := make([]string, 0, len(rows))
			for _, n := range rows {
				stored = append(stored, lostCommitNode(n.View()))
			}

			held := make([]string, 0, len(rows))
			for _, n := range s.ListNodes().All() {
				held = append(held, lostCommitNode(n))
			}

			slices.Sort(stored)
			slices.Sort(held)
			assert.Equal(t, stored, held)
		})
	}
}

func lostCommitNode(n types.NodeView) string {
	owner := ""
	if n.User().Valid() {
		owner = n.User().Name()
	}

	return fmt.Sprint(
		n.ID(),
		" ",
		n.NodeKey(),
		" ",
		n.IPs(),
		" approved=",
		n.Approved(),
		" ",
		owner,
	)
}

// TestLostCommitLeavesNoSharedAddress: a node whose row is stored though its
// login failed keeps its addresses. With another node on one of them the server
// would not start again.
func TestLostCommitLeavesNoSharedAddress(t *testing.T) {
	t.Parallel()

	for name, fault := range map[string]commitFault{
		"answer-lost":   {},
		"database-gone": {down: true},
		"cannot-tell":   {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Two addresses, so that a freed one is given out next.
			s, p, cfg := lostCommitState(t, func(cfg *types.Config) {
				cfg.Prefixes.V4 = new(netip.MustParsePrefix("100.64.0.0/30"))
			})
			if name == "cannot-tell" {
				s = withoutCommitStatus(t, s, cfg)
			}

			l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			authKey, machine := l.key(true), key.NewMachine().Public()

			p.fault(fault)

			_, err := l.join(machine, authKey)

			require.True(t, p.happened())
			assert.Equal(t, name != "answer-lost", errorIsUnknown(err), "%v", err)
			p.reach(true)

			// The client tries again, and another device joins.
			_, _ = l.join(machine, authKey)
			_, _ = l.join(key.NewMachine().Public(), authKey)

			require.NoError(t, s.Close())

			s, err = NewState(t.Context(), cfg)
			require.NoError(t, err)
			require.NoError(t, s.Close())
		})
	}
}
