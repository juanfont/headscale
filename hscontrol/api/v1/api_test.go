// TODO(0.33): remove with /api/v1.

package apiv1

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEveryFileMarked keeps the removal list complete: a file of /api/v1
// without the mark would survive a grep for TODO(0.33).
func TestEveryFileMarked(t *testing.T) {
	own, err := filepath.Glob("*.go")
	require.NoError(t, err)

	tests, err := filepath.Glob(filepath.Join("..", "..", "apiv1_*_test.go"))
	require.NoError(t, err)
	require.NotEmpty(t, tests)

	for _, path := range append(own, tests...) {
		src, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Truef(
			t,
			strings.HasPrefix(string(src), "// TODO(0.33): remove with /api/v1.\n"),
			"%s: no TODO(0.33) mark on its first line",
			path,
		)
	}
}
