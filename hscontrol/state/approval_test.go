package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/puzpuzpuz/xsync/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestDeviceApproval runs each scenario on one State per database, with
// device approval on when it starts. A scenario makes its own users and
// machines, so none sees another's.
func TestDeviceApproval(t *testing.T) {
	scenarios := []struct {
		name string
		test func(*testing.T, *State)
	}{
		{"new device", approvalNewDevice},
		{"known device", approvalKnownDevice},
		{"profiles share the decision", approvalProfiles},
		{"registration change", approvalRegistrationChange},
		{"concurrent writes", approvalConcurrentWrites},
		{"guarded write", approvalGuardedWrite},
		{"expired node", approvalExpiredNode},
		{"router", approvalRouter},
		{"unapprove waits for a registration", approvalWaitsForRegistration},
		{"registration rolls back", approvalRollsBack},
	}

	eachDatabaseWith(
		t,
		func(cfg *types.Config) { cfg.Node.DeviceApproval = true },
		func(t *testing.T, s *State) {
			t.Helper()

			for _, sc := range scenarios {
				t.Run(sc.name, func(t *testing.T) {
					s.SetDeviceApprovalForTesting(true)
					sc.test(t, s)
				})
			}
		},
	)
}

// approvalLogin is one way a device logs in.
type approvalLogin int

const (
	loginKey approvalLogin = iota
	loginPreapprovedKey
	loginOIDC
	loginManual
)

// approvalNewDevice holds who decides for a device no profile exists of.
func approvalNewDevice(t *testing.T, s *State) {
	t.Helper()

	tests := []struct {
		name    string
		setting bool
		login   approvalLogin
		want    bool
	}{
		{"auth key waits when on", true, loginKey, false},
		{"oidc waits when on", true, loginOIDC, false},
		{"pre-approved key approves when on", true, loginPreapprovedKey, true},
		{"manual registration approves when on", true, loginManual, true},
		{"auth key is approved when off", false, loginKey, true},
		{"oidc is approved when off", false, loginOIDC, true},
		{"pre-approved key approves when off", false, loginPreapprovedKey, true},
		{"manual registration approves when off", false, loginManual, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s.SetDeviceApprovalForTesting(tt.setting)

			node := approvalLoginAs(
				t,
				s,
				approvalUser(t, s),
				tt.login,
				key.NewMachine().Public(),
				key.NewNode().Public(),
			)

			require.Equal(t, tt.want, node.Approved())
			requireApproval(t, s, tt.want, node.ID())

			// The setting decides at registration only.
			s.SetDeviceApprovalForTesting(!tt.setting)
			requireApproval(t, s, tt.want, node.ID())
		})
	}
}

// approvalKnownDevice holds what a later login of the same profile does to
// a decision already made.
func approvalKnownDevice(t *testing.T, s *State) {
	t.Helper()

	tests := []struct {
		name string
		// first is the login that makes the profile, and unapprove revokes
		// what it gave.
		first     approvalLogin
		unapprove bool
		// again is the second login; rotate gives it a new node key, which
		// makes it a re-authentication rather than a restart.
		again  approvalLogin
		rotate bool
		want   bool
	}{
		{
			name:   "re-auth with a pre-approved key approves",
			first:  loginKey,
			again:  loginPreapprovedKey,
			rotate: true,
			want:   true,
		},
		{
			name:   "re-auth with an ordinary key stays pending",
			first:  loginKey,
			again:  loginKey,
			rotate: true,
		},
		{
			name:  "restart with a pre-approved key stays pending",
			first: loginKey,
			again: loginPreapprovedKey,
		},
		{
			name:   "oidc login again stays pending",
			first:  loginOIDC,
			again:  loginOIDC,
			rotate: true,
		},
		{
			name:   "manual registration approves a pending profile",
			first:  loginOIDC,
			again:  loginManual,
			rotate: true,
			want:   true,
		},
		{
			name:      "re-auth of a revoked device with an ordinary key stays revoked",
			first:     loginPreapprovedKey,
			unapprove: true,
			again:     loginKey,
			rotate:    true,
		},
		{
			name:      "re-auth of a revoked device with a pre-approved key approves",
			first:     loginPreapprovedKey,
			unapprove: true,
			again:     loginPreapprovedKey,
			rotate:    true,
			want:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := approvalUser(t, s)
			machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()

			first := approvalLoginAs(t, s, user, tt.first, machine, nodeKey)
			if tt.unapprove {
				_, _, err := s.SetNodeApproval(first.ID(), "", false)
				require.NoError(t, err)
			}

			if tt.rotate {
				nodeKey = key.NewNode().Public()
			}

			again := approvalLoginAs(t, s, user, tt.again, machine, nodeKey)
			require.Equal(t, first.ID(), again.ID(), "the profile logs in again")
			require.Equal(t, tt.want, again.Approved())
			requireApproval(t, s, tt.want, again.ID())
		})
	}

	// A container sends its one-shot key on every start. Spent, it must not
	// undo an administrator's revocation.
	t.Run("restart with its used pre-approved key stays revoked", func(t *testing.T) {
		uid := types.UserID(approvalUser(t, s).ID)
		secret := approvalKey(t, s, hsdb.NewPreAuthKey{User: &uid, Preapproved: true})
		machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()

		node := approvalEnroll(t, s, secret, machine, nodeKey)
		requireApproval(t, s, true, node.ID())

		_, _, err := s.SetNodeApproval(node.ID(), "", false)
		require.NoError(t, err)

		again := approvalEnroll(t, s, secret, machine, nodeKey)
		require.Equal(t, node.ID(), again.ID())
		requireApproval(t, s, false, node.ID())
	})
}

// approvalProfiles holds that the profiles of one machine key are one
// device: they are approved and unapproved together, in the database and in
// the NodeStore, and nothing else is.
func approvalProfiles(t *testing.T, s *State) {
	t.Helper()

	owner := approvalUser(t, s)
	machine := key.NewMachine().Public()

	a := approvalLoginAs(
		t,
		s,
		owner,
		loginKey,
		machine,
		key.NewNode().Public(),
	)
	b := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginOIDC,
		machine,
		key.NewNode().Public(),
	)
	other := approvalLoginAs(
		t,
		s,
		owner,
		loginKey,
		key.NewMachine().Public(),
		key.NewNode().Public(),
	)

	require.NotEqual(t, a.ID(), b.ID(), "a second user gets a profile of their own")
	requireApproval(t, s, false, a.ID(), b.ID(), other.ID())

	// Approving through either profile approves the device.
	got, c, err := s.SetNodeApproval(b.ID(), b.Revision(), true)
	require.NoError(t, err)
	require.True(t, got.Approved())
	require.True(t, c.IsFull())
	requireApproval(t, s, true, a.ID(), b.ID())
	requireApproval(t, s, false, other.ID())

	// A profile made now takes the decision of the device, not the setting's.
	third := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginKey,
		machine,
		key.NewNode().Public(),
	)
	requireApproval(t, s, true, third.ID())

	_, _, err = s.SetNodeApproval(other.ID(), "", true)
	require.NoError(t, err)

	_, c, err = s.SetNodeApproval(a.ID(), "", false)
	require.NoError(t, err)
	require.True(t, c.IsFull())
	requireApproval(t, s, false, a.ID(), b.ID(), third.ID())
	requireApproval(t, s, true, other.ID())

	// And a pending device takes it too, however the setting stands.
	s.SetDeviceApprovalForTesting(false)

	fourth := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginOIDC,
		machine,
		key.NewNode().Public(),
	)
	requireApproval(t, s, false, fourth.ID())

	// A pre-approved key approves the device it logs in from, not only the
	// profile it makes.
	s.SetDeviceApprovalForTesting(true)

	fifth, c, err := s.HandleNodeFromPreAuthKey(
		approvalRegisterRequest(
			approvalKey(t, s, hsdb.NewPreAuthKey{
				User: new(types.UserID(approvalUser(t, s).ID)), Preapproved: true,
			}),
			key.NewNode().Public(),
		),
		machine,
	)
	require.NoError(t, err)
	require.True(t, c.IsFull(), "peers learn of the profiles approved with it")
	requireApproval(t, s, true, a.ID(), b.ID(), third.ID(), fourth.ID(), fifth.ID())
	requireApproval(t, s, true, other.ID())
}

// approvalRegistrationChange holds what a login tells the peers. A device
// that stops waiting needs a full update: its profiles become visible to
// every peer they have. A device approved as it joins is an ordinary new
// node, and a login that changes no approval is an ordinary login.
func approvalRegistrationChange(t *testing.T, s *State) {
	t.Helper()

	user := approvalUser(t, s)
	login := func(preapproved bool, machine key.MachinePublic) (types.NodeView, change.Change) {
		t.Helper()

		secret := approvalKey(t, s, hsdb.NewPreAuthKey{
			User: new(types.UserID(user.ID)), Reusable: true, Preapproved: preapproved,
		})

		nv, c, err := s.HandleNodeFromPreAuthKey(
			approvalRegisterRequest(secret, key.NewNode().Public()),
			machine,
		)
		require.NoError(t, err)

		return nv, c
	}

	joined := key.NewMachine().Public()
	nv, c := login(true, joined)
	requireApproval(t, s, true, nv.ID())
	require.False(t, c.IsFull(), "a device approved as it joins is a new node")
	require.False(t, c.IsEmpty(), "the peers still learn of the new node")

	_, c = login(true, joined)
	require.False(
		t,
		c.IsFull(),
		"an approved device that logs in again changes no approval",
	)

	waiting := key.NewMachine().Public()
	nv, c = login(false, waiting)
	requireApproval(t, s, false, nv.ID())
	require.False(t, c.IsFull(), "a device that starts to wait is a new node")

	_, c = login(false, waiting)

	requireApproval(t, s, false, nv.ID())
	require.False(t, c.IsFull(), "a device that keeps waiting changes no approval")

	_, c = login(true, waiting)

	requireApproval(t, s, true, nv.ID())
	require.True(t, c.IsFull(), "a device that stops waiting becomes visible")

	// With the setting off no device waits, so no login is a full update.
	s.SetDeviceApprovalForTesting(false)

	for _, preapproved := range []bool{false, true} {
		nv, c = login(preapproved, key.NewMachine().Public())
		requireApproval(t, s, true, nv.ID())
		require.False(t, c.IsFull())
	}
}

// approvalConcurrentWrites holds that the decision survives the other
// writers of a node: sessions that come and go, renames, route approvals
// and expiry all persist the node while approval flips, and none of them
// may write a stale decision back. The profiles of the device agree, in
// the database and in the NodeStore, with the last decision written.
func approvalConcurrentWrites(t *testing.T, s *State) {
	t.Helper()

	machine := key.NewMachine().Public()
	a := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginKey,
		machine,
		key.NewNode().Public(),
	)
	b := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginKey,
		machine,
		key.NewNode().Public(),
	)
	ids := []types.NodeID{a.ID(), b.ID()}

	const rounds = 40

	var wg sync.WaitGroup

	writer := func(write func(round int, id types.NodeID)) {
		wg.Go(func() {
			for round := range rounds {
				write(round, ids[round%len(ids)])
			}
		})
	}

	writer(func(_ int, id types.NodeID) {
		_, epoch := s.Connect(id)
		_, _ = s.Disconnect(id, epoch)
	})
	writer(func(round int, id types.NodeID) {
		_, _, _ = s.RenameNode(id, fmt.Sprintf("device-%d-%d", id, round))
	})
	writer(func(round int, id types.NodeID) {
		var routes []netip.Prefix
		if round%2 == 0 {
			routes = []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}
		}

		_, _, _ = s.SetApprovedRoutes(id, routes)
	})
	writer(func(round int, id types.NodeID) {
		_, _, _ = s.SetNodeExpiry(
			id,
			new(time.Now().Add(time.Duration(round+1)*time.Hour)),
		)
	})

	// One writer decides, so the last decision is known.
	var last bool

	wg.Go(func() {
		for round := range rounds {
			last = round%2 == 0

			_, _, err := s.SetNodeApproval(ids[round%len(ids)], "", last)
			assert.NoError(t, err)
		}
	})

	wg.Wait()

	requireApproval(t, s, last, ids...)
}

// approvalGuardedWrite holds the answers of [State.SetNodeApproval] that
// change nothing.
func approvalGuardedWrite(t *testing.T, s *State) {
	t.Helper()

	node := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginKey,
		key.NewMachine().Public(),
		key.NewNode().Public(),
	)

	_, _, err := s.SetNodeApproval(node.ID(), "stale", true)
	require.ErrorIs(t, err, ErrNodeRevisionChanged)
	requireApproval(t, s, false, node.ID())

	_, _, err = s.SetNodeApproval(node.ID()+1000, "", true)
	require.ErrorIs(t, err, ErrNodeNotInNodeStore)

	// Writing the decision the device has is not a change, nor a new
	// revision for a client holding the old one.
	got, c, err := s.SetNodeApproval(node.ID(), node.Revision(), false)
	require.NoError(t, err)
	require.True(t, c.IsEmpty())
	require.Equal(t, node.Revision(), got.Revision())

	got, c, err = s.SetNodeApproval(node.ID(), node.Revision(), true)
	require.NoError(t, err)
	require.True(t, c.IsFull())
	require.True(t, got.Approved())
	require.NotEqual(t, node.Revision(), got.Revision())

	_, _, err = s.SetNodeApproval(node.ID(), node.Revision(), false)
	require.ErrorIs(t, err, ErrNodeRevisionChanged, "the approval is a new revision")
	requireApproval(t, s, true, node.ID())
}

// approvalExpiredNode holds that approval and key expiry do not stand in for
// each other.
func approvalExpiredNode(t *testing.T, s *State) {
	t.Helper()

	node := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginKey,
		key.NewMachine().Public(),
		key.NewNode().Public(),
	)

	expired, _, err := s.ExpireNodeAt(node.ID(), time.Now().Add(-time.Hour))
	require.NoError(t, err)
	require.True(t, expired.IsExpired())
	requireApproval(t, s, false, node.ID())

	approved, _, err := s.SetNodeApproval(node.ID(), "", true)
	require.NoError(t, err)
	require.True(t, approved.Approved())
	require.True(t, approved.IsExpired(), "approval does not renew the key")
	require.Empty(t, cmp.Diff(expired.Expiry().Get(), approved.Expiry().Get()))

	row, err := s.db.GetNodeByID(node.ID())
	require.NoError(t, err)
	require.True(t, row.Approved)
	require.True(t, row.IsExpired())
}

// approvalRouter holds that a pending device serves no route: its approved
// routes wait with it.
func approvalRouter(t *testing.T, s *State) {
	t.Helper()

	route := netip.MustParsePrefix("192.0.2.0/24")
	uid := types.UserID(approvalUser(t, s).ID)

	req := approvalRegisterRequest(
		approvalKey(t, s, hsdb.NewPreAuthKey{User: &uid}),
		key.NewNode().Public(),
	)
	req.Hostinfo.RoutableIPs = []netip.Prefix{route}

	node, _, err := s.HandleNodeFromPreAuthKey(req, key.NewMachine().Public())
	require.NoError(t, err)

	_, _, err = s.SetApprovedRoutes(node.ID(), []netip.Prefix{route})
	require.NoError(t, err)

	_, epoch := s.Connect(node.ID())
	require.NotZero(t, epoch)
	require.Empty(
		t,
		s.GetNodePrimaryRoutes(node.ID()),
		"a pending router is not elected",
	)

	_, _, err = s.SetNodeApproval(node.ID(), "", true)
	require.NoError(t, err)
	require.Equal(t, []netip.Prefix{route}, s.GetNodePrimaryRoutes(node.ID()))

	_, _, err = s.SetNodeApproval(node.ID(), "", false)
	require.NoError(t, err)
	require.Empty(
		t,
		s.GetNodePrimaryRoutes(node.ID()),
		"an unapproved router stops serving",
	)
}

// approvalWaitsForRegistration holds a new profile between its row and its
// place in the NodeStore, where an unapproval that did not wait would reach
// the row and miss the NodeStore, leaving the profile approved in memory.
func approvalWaitsForRegistration(t *testing.T, s *State) {
	t.Helper()

	machine := key.NewMachine().Public()
	a := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginPreapprovedKey,
		machine,
		key.NewNode().Public(),
	)
	uid := types.UserID(approvalUser(t, s).ID)
	secret := approvalKey(t, s, hsdb.NewPreAuthKey{User: &uid})

	inserted, release := make(chan struct{}), make(chan struct{})

	s.SetNodeInsertedHookForTesting(func() { close(inserted); <-release })
	defer s.SetNodeInsertedHookForTesting(nil)

	var (
		wg                  sync.WaitGroup
		b                   types.NodeView
		enrollErr, unappErr error
	)

	wg.Go(func() {
		b, _, enrollErr = s.HandleNodeFromPreAuthKey(
			approvalRegisterRequest(secret, key.NewNode().Public()),
			machine,
		)
	})
	<-inserted

	wg.Go(func() { _, _, unappErr = s.SetNodeApproval(a.ID(), "", false) })

	// The registration holds the device; the unapproval queues behind it.
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var refs int

		s.registerLocks.Compute(
			machine,
			func(l *registerLock, loaded bool) (*registerLock, xsync.ComputeOp) {
				if loaded {
					refs = l.refs
				}

				return l, xsync.CancelOp
			},
		)
		assert.Equal(c, 2, refs)
	}, 10*time.Second, time.Millisecond)

	close(release)
	wg.Wait()

	require.NoError(t, enrollErr)
	require.NoError(t, unappErr)
	require.True(t, b.Approved(), "the registration saw the device approved")
	requireApproval(t, s, false, a.ID(), b.ID())
}

var errApprovalInsert = errors.New("reject registration insert")

// approvalRollsBack holds that the approval a pre-approved key gives the
// other profiles of its device is part of its registration: neither survives
// without the other, and the key is not spent.
func approvalRollsBack(t *testing.T, s *State) {
	t.Helper()

	machine := key.NewMachine().Public()
	a := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginKey,
		machine,
		key.NewNode().Public(),
	)

	uid := types.UserID(approvalUser(t, s).ID)
	stored, secret, err := s.CreateAuthKeyIf(
		hsdb.NewPreAuthKey{User: &uid, Preapproved: true},
		func(TagPolicy) error { return nil },
	)
	require.NoError(t, err)

	const failInsert = "test:approval_fail_insert"

	require.NoError(t, s.db.DB.Callback().Create().Before("gorm:create").
		Register(failInsert, func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				_ = tx.AddError(errApprovalInsert)
			}
		}))

	req := approvalRegisterRequest(secret.Key, key.NewNode().Public())
	_, _, err = s.HandleNodeFromPreAuthKey(req, machine)

	require.NoError(t, s.db.DB.Callback().Create().Remove(failInsert))
	require.ErrorIs(t, err, errApprovalInsert)
	requireApproval(t, s, false, a.ID())

	pak, err := s.GetPreAuthKeyByID(stored.ID)
	require.NoError(t, err)
	require.False(t, pak.Used)

	b, _, err := s.HandleNodeFromPreAuthKey(req, machine)
	require.NoError(t, err)
	requireApproval(t, s, true, a.ID(), b.ID())
}

// TestDeviceApprovalSurvivesSettingAndRestart turns the setting off under
// pending devices: they wait for an administrator all the same, also once
// the server starts without it.
func TestDeviceApprovalSurvivesSettingAndRestart(t *testing.T) {
	eachDatabaseWith(
		t,
		func(cfg *types.Config) { cfg.Node.DeviceApproval = true },
		func(t *testing.T, s *State) {
			t.Helper()

			require.True(t, s.DeviceApproval())

			user := approvalUser(t, s)
			pending := approvalLoginAs(
				t,
				s,
				user,
				loginKey,
				key.NewMachine().Public(),
				key.NewNode().Public(),
			)
			approved := approvalLoginAs(
				t,
				s,
				user,
				loginPreapprovedKey,
				key.NewMachine().Public(),
				key.NewNode().Public(),
			)

			s.SetDeviceApprovalForTesting(false)
			requireApproval(t, s, false, pending.ID())

			require.NoError(t, s.Close())

			cfg := *s.cfg
			cfg.Node.DeviceApproval = false

			reopened, err := NewState(t.Context(), &cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = reopened.Close() })

			require.False(t, reopened.DeviceApproval())
			requireApproval(t, reopened, false, pending.ID())
			requireApproval(t, reopened, true, approved.ID())

			for _, want := range []types.NodeView{pending, approved} {
				got, ok := reopened.GetNodeByID(want.ID())
				require.True(t, ok)
				require.Equal(t, want.Revision(), got.Revision())
			}
		},
	)
}

var approvalUsers atomic.Uint64

// approvalUser is a new user, named apart from every other.
func approvalUser(tb testing.TB, s *State) *types.User {
	tb.Helper()

	return s.CreateUserForTest(fmt.Sprintf("approval%d", approvalUsers.Add(1)))
}

// approvalKey makes the key k describes and returns its secret.
func approvalKey(tb testing.TB, s *State, k hsdb.NewPreAuthKey) string {
	tb.Helper()

	_, secret, err := s.CreateAuthKeyIf(k, func(TagPolicy) error { return nil })
	require.NoError(tb, err)

	return secret.Key
}

func approvalRegisterRequest(
	secret string,
	node key.NodePublic,
) tailcfg.RegisterRequest {
	return tailcfg.RegisterRequest{
		NodeKey:  node,
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: secret},
		Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
	}
}

func approvalEnroll(
	tb testing.TB,
	s *State,
	secret string,
	machine key.MachinePublic,
	node key.NodePublic,
) types.NodeView {
	tb.Helper()

	n, _, err := s.HandleNodeFromPreAuthKey(
		approvalRegisterRequest(secret, node),
		machine,
	)
	require.NoError(tb, err)

	return n
}

// approvalLoginAs logs machine in to user the way login names, with a key
// of the user's made for it.
func approvalLoginAs(
	tb testing.TB,
	s *State,
	user *types.User,
	login approvalLogin,
	machine key.MachinePublic,
	node key.NodePublic,
) types.NodeView {
	tb.Helper()

	uid := types.UserID(user.ID)

	if login == loginKey || login == loginPreapprovedKey {
		secret := approvalKey(tb, s, hsdb.NewPreAuthKey{
			User: &uid, Preapproved: login == loginPreapprovedKey,
		})

		return approvalEnroll(tb, s, secret, machine, node)
	}

	method := util.RegisterMethodOIDC
	if login == loginManual {
		method = util.RegisterMethodCLI
	}

	id := types.MustAuthID()
	require.NoError(tb, s.SetAuthCacheEntry(id, types.NewRegisterAuthRequest(
		&types.RegistrationData{
			MachineKey: machine,
			NodeKey:    node,
			Hostname:   "device",
			Hostinfo:   &tailcfg.Hostinfo{Hostname: "device"},
		},
	)))

	n, _, err := s.HandleNodeFromAuthPath(id, uid, nil, method)
	require.NoError(tb, err)

	return n
}

// requireApproval holds the decision of each node to want, in the NodeStore
// and in its row.
func requireApproval(tb testing.TB, s *State, want bool, ids ...types.NodeID) {
	tb.Helper()

	for _, id := range ids {
		n, ok := s.GetNodeByID(id)
		require.True(tb, ok, "node %d", id)
		require.Equal(tb, want, n.Approved(), "node %d in the NodeStore", id)

		row, err := s.db.GetNodeByID(id)
		require.NoError(tb, err)
		require.Equal(tb, want, row.Approved, "node %d in the database", id)
	}
}

// refusedCommits is a connection pool whose transactions roll back at COMMIT.
type refusedCommits struct {
	gorm.ConnPool

	// before runs ahead of the refusal.
	before func()
}

type refusedCommit struct {
	*sql.Tx

	before func()
}

func (p refusedCommits) BeginTx(
	ctx context.Context,
	opts *sql.TxOptions,
) (gorm.ConnPool, error) {
	beginner, ok := p.ConnPool.(gorm.TxBeginner)
	if !ok {
		return nil, gorm.ErrInvalidTransaction
	}

	tx, err := beginner.BeginTx(ctx, opts)

	return &refusedCommit{tx, p.before}, err
}

func (t *refusedCommit) Commit() error {
	t.before()

	return errors.Join(errInjectedNodeUpdate, t.Rollback())
}

// TestApprovalAndRenameWithOneRevision: of a decision on a device and a rename
// that both name the revision they read, only one holds, and none if the
// decision that came first is not stored.
func TestApprovalAndRenameWithOneRevision(t *testing.T) {
	for _, first := range []string{"rename", "decision"} {
		t.Run(first, func(t *testing.T) {
			_, s, id := persistTestSetup(t)

			node, ok := s.GetNodeByID(id)
			require.True(t, ok)

			var (
				renameErr error
				once      sync.Once
			)

			rename := func() {
				once.Do(func() {
					_, renameErr = s.nodeStore.UpdateNodeIf(
						id,
						node.Revision(),
						false,
						func(n *types.Node) error {
							n.GivenName = "other"

							return nil
						},
					)
				})
			}

			pool := s.db.DB.ConnPool

			if first == "rename" {
				// As the decision is stored.
				require.NoError(t, s.db.DB.Callback().Update().After("gorm:update").
					Register("rename", func(*gorm.DB) { rename() }))
			} else {
				refused := refusedCommits{ConnPool: pool, before: rename}
				s.db.DB.ConnPool, s.db.DB.Statement.ConnPool = refused, refused
			}

			_, _, err := s.SetNodeApproval(id, node.Revision(), false)
			s.db.DB.ConnPool, s.db.DB.Statement.ConnPool = pool, pool

			require.Error(t, err)

			after, ok := s.GetNodeByID(id)
			require.True(t, ok)
			assert.True(t, after.Approved())

			if first == "rename" {
				require.ErrorIs(t, err, ErrNodeRevisionChanged)
				require.NoError(t, renameErr)
				assert.Equal(t, "other", after.GivenName())
			} else {
				require.ErrorIs(t, renameErr, ErrNodeRevisionChanged)
				assert.Equal(t, node.GivenName(), after.GivenName())
			}

			row, err := s.db.GetNodeByID(id)
			require.NoError(t, err)
			assert.True(t, row.Approved)
		})
	}
}

// TestRefusedDecisionTellsThePeers: the NodeStore holds a decision until its
// COMMIT, so a map may carry it. Refused at COMMIT, it is taken back, and
// the change tells every node again.
func TestRefusedDecisionTellsThePeers(t *testing.T) {
	_, s, id := persistTestSetup(t)

	node, ok := s.GetNodeByID(id)
	require.True(t, ok)
	require.True(t, node.Approved())

	var heldInCommit bool

	pool := s.db.DB.ConnPool
	refused := refusedCommits{ConnPool: pool, before: func() {
		held, _ := s.GetNodeByID(id)
		heldInCommit = !held.Approved()
	}}
	s.db.DB.ConnPool, s.db.DB.Statement.ConnPool = refused, refused

	_, c, err := s.SetNodeApproval(id, node.Revision(), false)
	s.db.DB.ConnPool, s.db.DB.Statement.ConnPool = pool, pool

	require.Error(t, err)
	require.True(t, heldInCommit, "the NodeStore held the decision at COMMIT")

	after, ok := s.GetNodeByID(id)
	require.True(t, ok)
	assert.True(t, after.Approved(), "the decision is taken back")
	assert.True(t, c.IsFull(), "every node is told again")
}
