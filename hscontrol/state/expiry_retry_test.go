package state

import (
	"bytes"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/types/key"
)

var errNodeWriteDown = errors.New("database down")

// failNodeWrites fails every update of a node row while the returned flag
// is set, as a database out of reach.
func failNodeWrites(t *testing.T, s *State) *atomic.Bool {
	t.Helper()

	var down atomic.Bool

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("fail_node_writes", func(tx *gorm.DB) {
			if _, ok := tx.Statement.Model.(*types.Node); ok && down.Load() {
				_ = tx.AddError(errNodeWriteDown)
			}
		}))
	t.Cleanup(func() { _ = s.db.DB.Callback().Update().Remove("fail_node_writes") })

	return &down
}

// retryNode opens a State on cfg with one registered node.
func retryNode(t *testing.T, cfg *types.Config) (*State, types.NodeID) {
	t.Helper()

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("retry-user")
	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	nv, err := registerWithKey(s, pak.Key)
	require.NoError(t, err)

	return s, nv.ID()
}

func storedExpiry(t *testing.T, s *State, id types.NodeID) *time.Time {
	t.Helper()

	var row types.Node
	require.NoError(t, s.db.DB.First(&row, id).Error)

	return row.Expiry
}

// TestFailedExpiryIsStoredOnceTheDatabaseIsBack: an admin's expire whose
// write fails cuts the node now, and the row follows once the database
// takes writes again, so a restart then does not bring the node back.
func TestFailedExpiryIsStoredOnceTheDatabaseIsBack(t *testing.T) {
	policyStores(t, func(t *testing.T, cfg *types.Config) {
		t.Helper()

		s, id := retryNode(t, cfg)
		down := failNodeWrites(t, s)

		past := time.Now().Add(-time.Hour).UTC()

		down.Store(true)

		_, c, err := s.ExpireNodeAt(id, past)
		require.ErrorIs(t, err, errNodeWriteDown)
		require.False(t, c.IsEmpty(), "the peers are told now")

		nv, ok := s.GetNodeByID(id)
		require.True(t, ok)
		require.True(t, nv.IsExpired(), "the node is cut now")

		s.RetryNodePersists()
		require.Nil(t, storedExpiry(t, s, id), "nothing is stored while down")

		down.Store(false)
		s.RetryNodePersists()

		got := storedExpiry(t, s, id)
		require.NotNil(t, got)
		require.WithinDuration(t, past, *got, time.Millisecond)

		require.NoError(t, s.Close())

		s, err = NewState(t.Context(), cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })

		nv, ok = s.GetNodeByID(id)
		require.True(t, ok)
		require.True(t, nv.IsExpired(), "a restart keeps the node cut")
	})
}

// TestExpiryRetryWritesTheLatest: a change of the expiry after the failed
// one, such as an admin taking it back, is what the retry stores.
func TestExpiryRetryWritesTheLatest(t *testing.T) {
	policyStores(t, func(t *testing.T, cfg *types.Config) {
		t.Helper()

		s, id := retryNode(t, cfg)
		down := failNodeWrites(t, s)

		down.Store(true)

		_, _, err := s.ExpireNodeAt(id, time.Now().Add(-time.Hour))
		require.Error(t, err)

		later := time.Now().Add(time.Hour).UTC()
		_, _, err = s.ExpireNodeAt(id, later)
		require.Error(t, err)

		down.Store(false)
		s.RetryNodePersists()

		got := storedExpiry(t, s, id)
		require.NotNil(t, got)
		require.WithinDuration(t, later, *got, time.Millisecond)
	})
}

// TestExpiryRetrySkipsADeletedNode: a node deleted after its failed expire
// is not written back.
func TestExpiryRetrySkipsADeletedNode(t *testing.T) {
	policyStores(t, func(t *testing.T, cfg *types.Config) {
		t.Helper()

		s, id := retryNode(t, cfg)
		down := failNodeWrites(t, s)

		down.Store(true)

		_, _, err := s.ExpireNodeAt(id, time.Now().Add(-time.Hour))
		require.Error(t, err)

		down.Store(false)

		nv, ok := s.GetNodeByID(id)
		require.True(t, ok)

		_, err = s.DeleteNode(nv)
		require.NoError(t, err)

		s.RetryNodePersists()

		var count int64
		require.NoError(
			t,
			s.db.DB.Model(&types.Node{}).Where("id = ?", id).Count(&count).Error,
		)
		require.Zero(t, count, "the row stays deleted")
		require.Empty(t, s.persistRetry, "nothing is left to retry")
	})
}

// TestExpiryRetryLogsRarely: a database that stays down is reported once
// in a while, not at every retry.
func TestExpiryRetryLogsRarely(t *testing.T) {
	policyStores(t, func(t *testing.T, cfg *types.Config) {
		t.Helper()

		s, id := retryNode(t, cfg)
		down := failNodeWrites(t, s)

		var buf bytes.Buffer

		logger := log.Logger
		log.Logger = zerolog.New(&buf)

		t.Cleanup(func() { log.Logger = logger })

		down.Store(true)

		_, _, err := s.ExpireNodeAt(id, time.Now().Add(-time.Hour))
		require.Error(t, err)

		buf.Reset()

		for range 3 {
			s.RetryNodePersists()
		}

		require.Equal(t, 1, strings.Count(buf.String(), "\n"), buf.String())
	})
}

// TestExpiryRetryHoldsNoLockOverAWrite: while a retry's write hangs, a node
// whose write fails meanwhile is put in the set at once, and stays there.
func TestExpiryRetryHoldsNoLockOverAWrite(t *testing.T) {
	policyStores(t, func(t *testing.T, cfg *types.Config) {
		t.Helper()

		s, id := retryNode(t, cfg)
		down := failNodeWrites(t, s)

		down.Store(true)

		_, _, err := s.ExpireNodeAt(id, time.Now().Add(-time.Hour))
		require.Error(t, err)

		down.Store(false)

		hung, release := make(chan struct{}), make(chan struct{})

		var once atomic.Bool

		require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
			Register("hang_node_write", func(tx *gorm.DB) {
				if _, ok := tx.Statement.Model.(*types.Node); ok &&
					once.CompareAndSwap(false, true) {
					close(hung)
					<-release
				}
			}))
		t.Cleanup(func() { _ = s.db.DB.Callback().Update().Remove("hang_node_write") })

		done := make(chan struct{})

		go func() {
			s.RetryNodePersists()
			close(done)
		}()

		<-hung

		const other = types.NodeID(1 << 20)

		added := make(chan struct{})

		go func() {
			s.retryPersist(other, []string{"Expiry"})
			close(added)
		}()

		select {
		case <-added:
		case <-time.After(5 * time.Second):
			t.Fatal("a failed write waits for the retry's write")
		}

		close(release)
		<-done

		s.persistRetryMu.Lock()
		defer s.persistRetryMu.Unlock()

		require.Contains(t, s.persistRetry, other, "the node that failed meanwhile stays")
		require.NotContains(t, s.persistRetry, id, "the retried node is stored")
	})
}

// TestExpiryRetryWritesItsOwnColumns: the retry writes the expiry, and the
// name a patch changed with it, never a column another write owns.
func TestExpiryRetryWritesItsOwnColumns(t *testing.T) {
	policyStores(t, func(t *testing.T, cfg *types.Config) {
		t.Helper()

		s, id := retryNode(t, cfg)
		down := failNodeWrites(t, s)

		down.Store(true)

		name := "renamed"
		past := time.Now().Add(-time.Hour).UTC()
		_, _, err := s.PatchNode(id, "", NodePatch{Name: &name, Expiry: &past})
		require.ErrorIs(t, err, errNodeWriteDown)

		down.Store(false)

		// A column the expiry write does not own, stored by its own write.
		require.NoError(t, s.db.DB.Model(&types.Node{}).Where("id = ?", id).
			UpdateColumn("hostname", "elsewhere").Error)

		s.RetryNodePersists()

		var row types.Node
		require.NoError(t, s.db.DB.First(&row, id).Error)
		require.NotNil(t, row.Expiry)
		require.WithinDuration(t, past, *row.Expiry, time.Millisecond)
		require.Equal(t, name, row.GivenName, "the name of the same patch")
		require.Equal(t, "elsewhere", row.Hostname, "another write's column")
	})
}

// TestExpiryRetryLeavesAnotherLoginsRow: a login that stored a new node key
// with its own expiry, and was not yet published, decided the row; the
// retry of an older expiry leaves it alone and leaves the queue.
func TestExpiryRetryLeavesAnotherLoginsRow(t *testing.T) {
	policyStores(t, func(t *testing.T, cfg *types.Config) {
		t.Helper()

		s, id := retryNode(t, cfg)
		down := failNodeWrites(t, s)

		down.Store(true)

		_, _, err := s.ExpireNodeAt(id, time.Now().Add(-time.Hour))
		require.ErrorIs(t, err, errNodeWriteDown)

		down.Store(false)

		newKey := key.NewNode().Public().String()
		later := time.Now().Add(time.Hour).UTC()
		require.NoError(t, s.db.DB.Model(&types.Node{}).Where("id = ?", id).
			UpdateColumns(map[string]any{"node_key": newKey, "expiry": later}).Error)

		s.RetryNodePersists()

		var row types.Node
		require.NoError(t, s.db.DB.First(&row, id).Error)
		require.Equal(t, newKey, row.NodeKey.String())
		require.NotNil(t, row.Expiry)
		require.WithinDuration(
			t,
			later,
			*row.Expiry,
			time.Millisecond,
			"the login's expiry",
		)
		require.Empty(t, s.persistRetry, "nothing is left to retry")
	})
}

// TestFailedRenameRetriesNoExpiry: a failed rename puts back the name, not
// the expiry, which another write may have stored since.
func TestFailedRenameRetriesNoExpiry(t *testing.T) {
	policyStores(t, func(t *testing.T, cfg *types.Config) {
		t.Helper()

		s, id := retryNode(t, cfg)
		down := failNodeWrites(t, s)

		down.Store(true)

		name := "renamed"
		_, _, err := s.PatchNode(id, "", NodePatch{Name: &name})
		require.ErrorIs(t, err, errNodeWriteDown)

		down.Store(false)

		later := time.Now().Add(time.Hour).UTC()
		require.NoError(t, s.db.DB.Model(&types.Node{}).Where("id = ?", id).
			UpdateColumn("expiry", later).Error)

		s.RetryNodePersists()

		var row types.Node
		require.NoError(t, s.db.DB.First(&row, id).Error)
		require.Equal(t, name, row.GivenName)
		require.NotNil(t, row.Expiry)
		require.WithinDuration(
			t,
			later,
			*row.Expiry,
			time.Millisecond,
			"the other expiry",
		)
	})
}

// TestExpiryRetryLeavesALoginBeforeItsPublish: a retry between a login's
// COMMIT and its publish compares the row with the node key memory
// published, not the one the login merges in, and leaves the login's row.
func TestExpiryRetryLeavesALoginBeforeItsPublish(t *testing.T) {
	policyStores(t, func(t *testing.T, cfg *types.Config) {
		t.Helper()

		s, id := retryNode(t, cfg)
		down := failNodeWrites(t, s)

		down.Store(true)

		_, _, err := s.ExpireNodeAt(id, time.Now().Add(-time.Hour))
		require.ErrorIs(t, err, errNodeWriteDown)

		down.Store(false)

		// The login's COMMIT; its publish is still to come.
		newKey := key.NewNode().Public()
		later := time.Now().Add(time.Hour).UTC()
		require.NoError(t, s.db.DB.Model(&types.Node{}).Where("id = ?", id).
			UpdateColumns(map[string]any{"node_key": newKey.String(), "expiry": later}).
			Error)

		s.persistMu.Lock()
		s.publishing[id] = func(n *types.Node) { n.NodeKey = newKey }
		s.persistMu.Unlock()

		t.Cleanup(func() {
			s.persistMu.Lock()
			delete(s.publishing, id)
			s.persistMu.Unlock()
		})

		s.RetryNodePersists()

		var row types.Node
		require.NoError(t, s.db.DB.First(&row, id).Error)
		require.NotNil(t, row.Expiry)
		require.WithinDuration(
			t,
			later,
			*row.Expiry,
			time.Millisecond,
			"the login's expiry",
		)
	})
}
