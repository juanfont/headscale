package ha

import (
	"sync/atomic"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type fenceTestItem struct {
	ID   uint `gorm:"primaryKey"`
	Name string
}

type stubFencer struct {
	name       string
	holderID   string
	epoch      int64
	localErr   atomic.Value // holds error wrapper
	violations atomic.Int32
}

type errBox struct{ err error }

func (s *stubFencer) Name() string     { return s.name }
func (s *stubFencer) HolderID() string { return s.holderID }
func (s *stubFencer) Epoch() int64     { return s.epoch }

func (s *stubFencer) CheckLocal() error {
	if v := s.localErr.Load(); v != nil {
		return v.(errBox).err
	}

	return nil
}

func (s *stubFencer) OnFenceViolation(error) {
	s.violations.Add(1)
}

func TestIsReadOnlySQL(t *testing.T) {
	t.Parallel()

	readOnly := []string{
		"",
		"   ",
		"SELECT 1",
		"select * from nodes",
		"  -- leading comment\nSELECT count(*) FROM users",
		"/* block comment */ SELECT id FROM nodes",
		"SHOW server_version",
		"EXPLAIN SELECT 1",
		"PRAGMA foreign_key_check",
	}
	for _, q := range readOnly {
		assert.True(t, isReadOnlySQL(q), "expected read-only: %q", q)
	}

	mutating := []string{
		"INSERT INTO users VALUES (1)",
		"UPDATE nodes SET tags = '[]'",
		"DELETE FROM credentials WHERE id = 1",
		"CREATE TABLE foo (id int)",
		"ALTER TABLE nodes ADD COLUMN x int",
		"DROP TABLE foo",
		"WITH d AS (DELETE FROM nodes RETURNING id) SELECT * FROM d",
		"/* comment */ UPDATE nodes SET user_id = NULL",
		"-- comment\nDELETE FROM users",
	}
	for _, q := range mutating {
		assert.False(t, isReadOnlySQL(q), "expected mutating: %q", q)
	}
}

func TestFencingPluginAllWriteTiers(t *testing.T) {
	t.Parallel()

	gdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{
		Logger: logger.Discard,
	})
	require.NoError(t, err)

	sqlDB, err := gdb.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })

	// Create test tables directly via sqlDB before attaching plugin.
	_, err = sqlDB.Exec(`
		CREATE TABLE ha_leases (
			name text PRIMARY KEY,
			holder_id text NOT NULL,
			epoch integer NOT NULL,
			expires_at datetime NOT NULL
		);
		INSERT INTO ha_leases (name, holder_id, epoch, expires_at)
		VALUES ('control', 'leader-1', 1, datetime('now', '+60 seconds'));
		CREATE TABLE fence_test_items (
			id integer PRIMARY KEY AUTOINCREMENT,
			name text NOT NULL
		);
	`)
	require.NoError(t, err)

	fencer := &stubFencer{
		name:     DefaultLeaseName,
		holderID: "leader-1",
		epoch:    1,
	}

	require.NoError(t, gdb.Use(NewFencingPlugin(fencer)))

	// Tier 1/2/3 writes all succeed while lease is active.
	item := fenceTestItem{Name: "initial"}
	require.NoError(t, gdb.Create(&item).Error)
	require.NotZero(t, item.ID)

	item.Name = "saved"
	require.NoError(t, gdb.Save(&item).Error)

	require.NoError(t, gdb.Model(&item).Update("name", "updated").Error)

	require.NoError(t, gdb.Transaction(func(tx *gorm.DB) error {
		return tx.Exec("UPDATE fence_test_items SET name = ? WHERE id = ?", "raw-updated", item.ID).Error
	}))

	// Read queries succeed.
	var got fenceTestItem
	require.NoError(t, gdb.First(&got, item.ID).Error)
	assert.Equal(t, "raw-updated", got.Name)

	// Simulate another standby taking over (epoch advances to 2, new holder).
	_, err = sqlDB.Exec(`
		UPDATE ha_leases
		SET holder_id = 'leader-2', epoch = 2, expires_at = datetime('now', '+60 seconds')
		WHERE name = 'control'
	`)
	require.NoError(t, err)

	// Every write tier from the stale leader must fail with ErrFenced and
	// trigger OnFenceViolation, leaving database rows completely untouched.
	err = gdb.Create(&fenceTestItem{Name: "stale-create"}).Error
	require.ErrorIs(t, err, ErrFenced)

	staleSave := item
	staleSave.Name = "stale-save"
	err = gdb.Save(&staleSave).Error
	require.ErrorIs(t, err, ErrFenced)

	err = gdb.Model(&item).Update("name", "stale-update").Error
	require.ErrorIs(t, err, ErrFenced)

	err = gdb.Delete(&item).Error
	require.ErrorIs(t, err, ErrFenced)

	err = gdb.Exec("UPDATE fence_test_items SET name = ? WHERE id = ?", "stale-raw", item.ID).Error
	require.ErrorIs(t, err, ErrFenced)

	err = gdb.Transaction(func(tx *gorm.DB) error {
		return tx.Create(&fenceTestItem{Name: "stale-tx"}).Error
	})
	require.ErrorIs(t, err, ErrFenced)

	assert.GreaterOrEqual(t, fencer.violations.Load(), int32(6))

	// Reads still work and DB state is completely uncorrupted.
	var items []fenceTestItem
	require.NoError(t, gdb.Find(&items).Error)
	require.Len(t, items, 1)
	assert.Equal(t, "raw-updated", items[0].Name)

	var rawName string
	require.NoError(t, gdb.Raw("SELECT name FROM fence_test_items WHERE id = ?", item.ID).Scan(&rawName).Error)
	assert.Equal(t, "raw-updated", rawName)

	// Local watchdog fence check short-circuits even if DB row were valid.
	_, err = sqlDB.Exec(`
		UPDATE ha_leases
		SET holder_id = 'leader-1', epoch = 1, expires_at = datetime('now', '+60 seconds')
		WHERE name = 'control'
	`)
	require.NoError(t, err)

	fencer.localErr.Store(errBox{err: ErrLeaseLost})
	err = gdb.Create(&fenceTestItem{Name: "local-fenced"}).Error
	require.ErrorIs(t, err, ErrFenced)
	require.ErrorIs(t, err, ErrLeaseLost)
}
