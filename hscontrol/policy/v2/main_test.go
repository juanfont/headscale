package v2

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/stretchr/testify/require"
)

// TestMain ensures the working directory is set to the package source directory
// so that relative testdata/ paths resolve correctly when the test binary is
// executed from an arbitrary location (e.g., via "go tool stress").
func TestMain(m *testing.M) {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		panic("could not determine test source directory")
	}

	err := os.Chdir(filepath.Dir(filename))
	if err != nil {
		panic("could not chdir to test source directory: " + err.Error())
	}

	os.Exit(m.Run())
}

// captures holds each capture's parser, keyed by path: many tests replay the
// same corpus, and parsing it dominates their run time under -race.
var (
	capturesMu sync.Mutex
	captures   = map[string]func() (*testcapture.Capture, error){}
)

// readCapture parses the capture at path once per test binary. Callers share
// the result and must not modify it.
func readCapture(t *testing.T, path string) *testcapture.Capture {
	t.Helper()

	capturesMu.Lock()

	read, ok := captures[path]
	if !ok {
		read = sync.OnceValues(func() (*testcapture.Capture, error) {
			return testcapture.Read(path)
		})
		captures[path] = read
	}

	capturesMu.Unlock()

	c, err := read()
	require.NoError(t, err, "reading %s", path)

	return c
}
