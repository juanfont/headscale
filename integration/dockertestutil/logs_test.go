package dockertestutil

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestSaveLogFile(t *testing.T) {
	dir := t.TempDir()
	if os.Geteuid() == 0 {
		require.NoError(t, os.Chown(dir, 1000, -1))
	}

	name := filepath.Join(dir, "server.log")
	require.NoError(t, saveLogFile(name, "tskey-auth-sentinel"))

	var parent, info unix.Stat_t

	require.NoError(t, unix.Stat(dir, &parent))
	require.NoError(t, unix.Stat(name, &info))
	require.Equal(t, parent.Uid, info.Uid)
	require.Equal(t, os.FileMode(0o600), os.FileMode(info.Mode).Perm())

	data, err := os.ReadFile(name)
	require.NoError(t, err)
	require.Equal(t, "tskey-auth-***", string(data))
}
