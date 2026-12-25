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
	dbPath, s, id := persistTestSetup(t)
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

	s = persistTestReopen(t, dbPath)
	nv, ok = s.GetNodeByID(id)
	require.True(t, ok)
	require.True(t, nv.IsExpired(), "a restart keeps the node cut")
}

// TestExpiryRetryWritesTheLatest: a change of the expiry after the failed
// one, such as an admin taking it back, is what the retry stores.
func TestExpiryRetryWritesTheLatest(t *testing.T) {
	_, s, id := persistTestSetup(t)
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
}

// TestExpiryRetrySkipsADeletedNode: a node deleted after its failed expire
// is not written back.
func TestExpiryRetrySkipsADeletedNode(t *testing.T) {
	_, s, id := persistTestSetup(t)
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
}

// TestExpiryRetryLogsRarely: a database that stays down is reported once
// in a while, not at every retry.
func TestExpiryRetryLogsRarely(t *testing.T) {
	_, s, id := persistTestSetup(t)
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
}
