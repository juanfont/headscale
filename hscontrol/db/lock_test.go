package db

import (
	"database/sql"
	"strconv"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
)

// TestDatabaseRefusesASecondServer: two servers on one database would each
// keep their own NodeStore and overwrite each other's writes, so a second
// open fails until the first one closes.
func TestDatabaseRefusesASecondServer(t *testing.T) {
	check := func(t *testing.T, cfg *types.Config) {
		t.Helper()

		first, err := NewHeadscaleDatabase(t.Context(), cfg)
		require.NoError(t, err)

		_, err = NewHeadscaleDatabase(t.Context(), cfg)
		require.ErrorIs(t, err, ErrDatabaseInUse)

		require.NoError(t, first.Close())

		again, err := NewHeadscaleDatabase(t.Context(), cfg)
		require.NoError(t, err, "the lock outlived Close")
		require.NoError(t, again.Close())
	}

	t.Run("sqlite", func(t *testing.T) {
		check(t, &types.Config{
			Database: types.DatabaseConfig{
				Type: types.DatabaseSqlite,
				Sqlite: types.SqliteConfig{
					Path:          t.TempDir() + "/headscale.db",
					WriteAheadLog: true,
				},
			},
			Policy: types.PolicyConfig{Mode: types.PolicyModeDB},
		})
	})

	t.Run("postgres", func(t *testing.T) {
		pu := newPostgresDBForTest(t)
		pass, _ := pu.User.Password()
		port, _ := strconv.Atoi(pu.Port())

		check(t, &types.Config{
			Database: types.DatabaseConfig{
				Type: types.DatabasePostgres,
				Postgres: types.PostgresConfig{
					Host:               pu.Hostname(),
					User:               pu.User.Username(),
					Name:               strings.TrimLeft(pu.Path, "/"),
					Pass:               types.Secret(pass),
					Port:               port,
					Ssl:                "disable",
					MaxOpenConnections: 1,
				},
			},
			Policy: types.PolicyConfig{Mode: types.PolicyModeDB},
		})
	})
}

// TestPostgresLockGivenUpBeforeItsConnection: the lock is free once it is
// closed, though its connection still ends, as here in the open pool.
func TestPostgresLockGivenUpBeforeItsConnection(t *testing.T) {
	dsn := newPostgresDBForTest(t).String()
	open := func() *sql.DB {
		pool, err := sql.Open("pgx", dsn)
		require.NoError(t, err)
		t.Cleanup(func() { _ = pool.Close() })

		return pool
	}

	first, second := open(), open()

	lock, err := lockPostgres(t.Context(), first)
	require.NoError(t, err)

	_, err = lockPostgres(t.Context(), second)
	require.ErrorIs(t, err, ErrDatabaseInUse)

	require.NoError(t, lock.Close())

	lock, err = lockPostgres(t.Context(), second)
	require.NoError(t, err)

	// A server closes its pool first.
	require.NoError(t, second.Close())
	require.NoError(t, lock.Close())

	lock, err = lockPostgres(t.Context(), first)
	require.NoError(t, err)
	require.NoError(t, lock.Close())
}

func TestPrivateSQLiteDatabasesOpenTogether(t *testing.T) {
	t.Chdir(t.TempDir())

	cfg := sqliteTestConfig(":memory:")
	first, err := NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, first.Close()) })
	first.CreateUserForTest("first")

	second, err := NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, second.Close()) })

	users, err := second.ListUsers(nil)
	require.NoError(t, err)
	require.Empty(t, users)
	require.NoFileExists(t, ":memory:.lock")
}
