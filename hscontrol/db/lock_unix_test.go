//go:build unix

package db

import (
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestLockGivenUpBesideACopy: a database that was closed opens again though a
// child process that is just starting still has a copy of the lock file.
func TestLockGivenUpBesideACopy(t *testing.T) {
	path := t.TempDir() + "/headscale.db"

	lock, err := lockSQLite(path)
	require.NoError(t, err)

	held, ok := lock.(lockedFile)
	require.True(t, ok)

	child, err := syscall.Dup(int(held.Fd()))
	require.NoError(t, err)

	defer func() { _ = syscall.Close(child) }()

	_, err = lockSQLite(path)
	require.ErrorIs(t, err, ErrDatabaseInUse)

	require.NoError(t, lock.Close())

	again, err := lockSQLite(path)
	require.NoError(t, err)
	require.NoError(t, again.Close())
}
