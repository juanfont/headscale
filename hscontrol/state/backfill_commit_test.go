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

// backfillState is a State on cfg whose one node needs a backfill: it misses
// its IPv4 address, or, with drop6, cfg has no IPv6 range and it holds an
// IPv6 address.
func backfillState(t *testing.T, cfg *types.Config, drop6 bool) (*State, types.NodeID) {
	t.Helper()

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("bf-user")
	nodes := database.CreateRegisteredNodesForTest(user, 1, "bf-node")

	fields := map[string]any{"host_info": "{}"}
	if !drop6 {
		fields["ipv4"] = nil
	}

	require.NoError(
		t,
		database.DB.Model(&types.Node{}).
			Where("id = ?", nodes[0].ID).
			Updates(fields).
			Error,
	)
	require.NoError(
		t,
		database.Close(),
	)

	if drop6 {
		cfg.Prefixes.V6 = nil
	}

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	return s, nodes[0].ID
}

var errBackfillWrite = errors.New("backfill write refused")

// TestBackfillRolledBackFreesItsAddresses: a backfill whose transaction
// rolls back leaves no address it took in use.
func TestBackfillRolledBackFreesItsAddresses(t *testing.T) {
	policyStores(t, func(t *testing.T, cfg *types.Config) {
		t.Helper()

		s, _ := backfillState(t, cfg, false)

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
	})
}

// TestBackfillWhoseCommitLostItsAnswer: the addresses landed, added or
// removed; the NodeStore has what is stored too, so a later persist does not
// write the old ones back, the node is told, and the allocator keeps what is
// stored.
func TestBackfillWhoseCommitLostItsAnswer(t *testing.T) {
	for _, drop6 := range []bool{false, true} {
		name := "add"
		if drop6 {
			name = "remove"
		}

		t.Run(name, func(t *testing.T) {
			policyStores(t, func(t *testing.T, cfg *types.Config) {
				t.Helper()

				s, id := backfillState(t, cfg, drop6)

				loseNextCommit(t, s, nil)

				_, cs, err := s.BackfillNodeIPs()
				require.Error(t, err)
				require.Contains(
					t,
					cs,
					change.NodeAdded(id),
					"the node learns its addresses",
				)

				var row types.Node
				require.NoError(t, s.db.DB.First(&row, id).Error)
				require.NotNil(t, row.IPv4)
				require.Equal(t, drop6, row.IPv6 == nil, "the backfill is stored")

				nv, ok := s.GetNodeByID(id)
				require.True(t, ok)
				require.Equal(t, row.IPs(), nv.IPs(), "the NodeStore has what is stored")
				require.True(t, s.ipAlloc.InUseForTesting(*row.IPv4))

				// A later persist writes the NodeStore's addresses.
				_, err = s.persistNode(nv)
				require.NoError(t, err)
				require.NoError(t, s.db.DB.First(&row, id).Error)
				require.Equal(t, drop6, row.IPv6 == nil, "a persist keeps the backfill")
			})
		})
	}
}

// TestBackfillFailedCommitFreesNothing: a COMMIT that failed may still land,
// so the address the backfill took stays taken, though no row holds it.
func TestBackfillFailedCommitFreesNothing(t *testing.T) {
	policyStores(t, func(t *testing.T, cfg *types.Config) {
		t.Helper()

		s, _ := backfillState(t, cfg, false)

		var taken netip.Addr

		require.NoError(t, s.db.DB.Callback().Update().After("gorm:update").
			Register("note_backfill", func(tx *gorm.DB) {
				if n, ok := tx.Statement.Model.(*types.Node); ok && n.IPv4 != nil {
					taken = *n.IPv4
				}
			}))
		t.Cleanup(func() { _ = s.db.DB.Callback().Update().Remove("note_backfill") })

		failNextCommit(t, s)

		_, _, err := s.BackfillNodeIPs()
		require.Error(t, err)
		require.True(t, taken.IsValid(), "the backfill took an address")
		require.True(t, s.ipAlloc.InUseForTesting(taken), "the address stays taken")
	})
}
