package db

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/ha"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestPostgresHAFencingAllWriteTiers verifies that in active_standby HA mode:
//   - HSDatabase skips the session-level advisory lock and attaches GORM
//     transactional fencing (SELECT ... FOR SHARE on ha_leases).
//   - After leadership moves from epoch 1 to epoch 2, ALL write tiers from the
//     stale leader (db.Write[T], direct hsdb.DB.Save/Update, and raw tx.Exec)
//     are rejected with ha.ErrFenced, leaving database state uncorrupted.
func TestPostgresHAFencingAllWriteTiers(t *testing.T) {
	t.Parallel()

	pu := newPostgresDBForTest(t)

	mkCfg := func(holderID string) *types.Config {
		cfg := postgresTestConfig(pu)
		cfg.HA = types.HAConfig{
			Mode:          types.HAModeActiveStandby,
			LeaseTTL:      6 * time.Second,
			RenewInterval: 1 * time.Second,
			RetryInterval: 200 * time.Millisecond,
			HolderID:      holderID,
		}
		return cfg
	}

	cfg1 := mkCfg("leader-1")
	cfg2 := mkCfg("leader-2")

	mgr1, err := ha.OpenPostgresLeaseManager(cfg1)
	require.NoError(t, err)
	t.Cleanup(func() { _ = mgr1.Close() })

	mgr2, err := ha.OpenPostgresLeaseManager(cfg2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = mgr2.Close() })

	require.NoError(t, mgr1.EnsureSchema(t.Context()))

	// Leader 1 acquires epoch 1 and opens a fenced HSDatabase.
	l1, ok, err := mgr1.TryAcquire(t.Context())
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, int64(1), l1.Epoch())
	t.Cleanup(l1.Close)

	hsdb1, err := NewHeadscaleDatabase(ha.WithFencer(l1.Context(), l1), cfg1)
	require.NoError(t, err)
	t.Cleanup(func() { _ = hsdb1.Close() })

	// Tier 1 (db.Write[T]) and Tier 2 (direct hsdb.DB.Save) succeed while active.
	_, err = hsdb1.CreateUser(types.User{Name: "alice"})
	require.NoError(t, err)

	_, _, err = hsdb1.CreateAPIKey(nil)
	require.NoError(t, err)

	// Leader 1 releases lease; Leader 2 takes epoch 2 and writes "bob".
	require.NoError(t, l1.Release(t.Context()))

	l2, ok2, err := mgr2.TryAcquire(t.Context())
	require.NoError(t, err)
	require.True(t, ok2)
	require.Equal(t, int64(2), l2.Epoch())
	t.Cleanup(l2.Close)

	hsdb2, err := NewHeadscaleDatabase(ha.WithFencer(l2.Context(), l2), cfg2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = hsdb2.Close() })

	_, err = hsdb2.CreateUser(types.User{Name: "bob"})
	require.NoError(t, err)

	// Stale Leader 1 attempts all 3 write tiers -> EVERY one must be fenced!
	_, err = hsdb1.CreateUser(types.User{Name: "stale-user"})
	require.ErrorIs(t, err, ha.ErrFenced)

	_, _, err = hsdb1.CreateAPIKey(nil)
	require.ErrorIs(t, err, ha.ErrFenced)

	err = hsdb1.Write(func(tx *gorm.DB) error {
		return tx.Exec("UPDATE users SET name = 'clobbered' WHERE name = 'alice'").Error
	})
	require.ErrorIs(t, err, ha.ErrFenced)

	assert.True(t, l1.Lost(), "fencing rejection must immediately self-fence stale leader")

	// Verify DB state from Leader 2 is completely intact.
	users, err := hsdb2.ListUsers(nil)
	require.NoError(t, err)
	require.Len(t, users, 2)

	names := []string{users[0].Name, users[1].Name}
	assert.ElementsMatch(t, []string{"alice", "bob"}, names)
}
