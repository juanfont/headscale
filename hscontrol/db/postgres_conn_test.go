package db

import (
	"context"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestTransactionsAreBounded: each transaction has the timeouts of the server,
// its connection has none, and a value of the administrator stays.
func TestTransactionsAreBounded(t *testing.T) {
	t.Parallel()

	u := newPostgresDBForTest(t)
	cfg := postgresTestConfig(u)

	hsdb, err := NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	show := func(tx *gorm.DB, name string) string {
		var value string
		require.NoError(t, tx.Raw("SHOW "+name).Scan(&value).Error)

		return value
	}

	require.NoError(t, hsdb.Write(func(tx *gorm.DB) error {
		assert.Equal(t, "10s", show(tx, "idle_in_transaction_session_timeout"))
		assert.Equal(t, "15s", show(tx, "lock_timeout"))

		return nil
	}))
	assert.Equal(t, "0", show(hsdb.DB, "idle_in_transaction_session_timeout"))
	assert.Equal(t, "0", show(hsdb.DB, "lock_timeout"))

	require.NoError(t, hsdb.DB.Exec(
		"DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET lock_timeout = ''1min''', current_database()); END $$",
	).Error)
	require.NoError(t, hsdb.Close())

	hsdb, err = NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = hsdb.Close() })

	require.NoError(t, hsdb.Write(func(tx *gorm.DB) error {
		assert.Equal(t, "10s", show(tx, "idle_in_transaction_session_timeout"))
		assert.Equal(t, "1min", show(tx, "lock_timeout"))

		return nil
	}))
}

// TestCutTransactionGivesUpItsRows: a transaction that never goes on, as when the
// network is cut, does not keep others from its rows.
func TestCutTransactionGivesUpItsRows(t *testing.T) {
	t.Parallel()

	hsdb, err := NewHeadscaleDatabase(
		t.Context(),
		postgresTestConfig(newPostgresDBForTest(t)),
	)
	require.NoError(t, err)

	user := types.User{Name: "alice"}
	require.NoError(t, hsdb.DB.Create(&user).Error)

	rename := func(tx *gorm.DB, name string) error {
		return tx.Model(&user).Update("name", name).Error
	}

	cut := hsdb.DB.Begin()

	t.Cleanup(func() {
		cut.Rollback()

		_ = hsdb.Close()
	})
	require.NoError(t, rename(cut, "cut"))

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	_, err = Write(hsdb.DB.WithContext(ctx), func(tx *gorm.DB) (struct{}, error) {
		return struct{}{}, rename(tx, "bobby")
	})
	require.NoError(t, err)
}
