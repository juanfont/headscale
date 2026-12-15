package derp

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateLocalPaths(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "valid.yaml")
	bad := filepath.Join(dir, "invalid.yaml")

	require.NoError(t, os.WriteFile(valid, []byte("regions:\n  901:\n    regionid: 901\n"), 0o600))
	require.NoError(t, ValidateLocalPaths(nil))
	require.NoError(t, ValidateLocalPaths([]string{valid}))
	require.ErrorIs(t, ValidateLocalPaths([]string{bad}), os.ErrNotExist)
	require.NoError(t, os.WriteFile(bad, []byte("regions: ["), 0o600))
	require.ErrorContains(t, ValidateLocalPaths([]string{valid, bad}), bad)
}
