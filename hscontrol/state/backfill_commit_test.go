package state

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// backfillState is a State whose node misses its IPv4 address.
func backfillState(t *testing.T) (*State, types.NodeID) {
	t.Helper()

	cfg := persistTestConfig(t.TempDir() + "/headscale.db")

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("bf-user")
	nodes := database.CreateRegisteredNodesForTest(user, 1, "bf-node")
	require.NoError(
		t,
		database.DB.Model(&types.Node{}).
			Where("id = ?", nodes[0].ID).
			Updates(map[string]any{"ipv4": nil, "host_info": "{}"}).
			Error,
	)
	require.NoError(
		t,
		database.Close(),
	)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	return s, nodes[0].ID
}

var errBackfillWrite = errors.New("backfill write refused")

// TestBackfillRolledBackFreesItsAddresses: a backfill whose transaction
// rolls back leaves no address it took in use.
func TestBackfillRolledBackFreesItsAddresses(t *testing.T) {
	s, _ := backfillState(t)

	var taken netip.Addr

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("fail_backfill", func(tx *gorm.DB) {
			if n, ok := tx.Statement.Model.(*types.Node); ok && n.IPv4 != nil {
				taken = *n.IPv4
				_ = tx.AddError(errBackfillWrite)
			}
		}))
	t.Cleanup(func() { _ = s.db.DB.Callback().Update().Remove("fail_backfill") })

	_, _, err := s.BackfillNodeIPs()
	require.ErrorIs(t, err, errBackfillWrite)
	require.True(t, taken.IsValid(), "the backfill took an address")
	require.False(t, s.ipAlloc.InUseForTesting(taken), "the address is free again")
}

// TestBackfillWhoseCommitLostItsAnswer: the addresses landed; the NodeStore
// has them too, so a later persist does not write the old ones back, and the
// allocator keeps them.
func TestBackfillWhoseCommitLostItsAnswer(t *testing.T) {
	s, id := backfillState(t)

	loseNextCommit(t, s, nil)

	_, cs, err := s.BackfillNodeIPs()
	require.Error(t, err)
	require.Contains(t, cs, change.NodeAdded(id), "the node learns its address")

	var row types.Node
	require.NoError(t, s.db.DB.First(&row, id).Error)
	require.NotNil(t, row.IPv4, "the address is stored")

	nv, ok := s.GetNodeByID(id)
	require.True(t, ok)
	require.Equal(t, row.IPs(), nv.IPs(), "the NodeStore has what is stored")
	require.True(t, s.ipAlloc.InUseForTesting(*row.IPv4))
}
