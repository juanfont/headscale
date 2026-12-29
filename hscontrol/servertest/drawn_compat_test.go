package servertest_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// drawnStops lists, by reason, the step of a history at which headscale
// differs from Tailscale. What follows starts from another state, so the
// replay ends there.
var drawnStops = map[string][]string{
	ephemeralKept: {
		"draw-156-05-relogin",
	},
	taggedTwo: {
		"draw-9-12-relogin",
	},
}

// drawnCaptures are all the draw-* captures.
func drawnCaptures(t *testing.T) []string {
	t.Helper()

	files, err := filepath.Glob("testdata/steps/draw-*.hujson")
	require.NoError(t, err)
	require.NotEmpty(t, files)

	ids := make([]string, len(files))
	for i, f := range files {
		ids[i] = strings.TrimSuffix(filepath.Base(f), ".hujson")
	}

	return ids
}

// TestDrawnHistoriesCompat replays histories of random joins, logins and admin
// writes on a few devices, and compares every device after each step as
// [TestReauthCompat] does.
func TestDrawnHistoriesCompat(t *testing.T) {
	t.Parallel()

	ids := drawnCaptures(t)

	stops := map[string]string{}

	for _, steps := range drawnStops {
		for _, step := range steps {
			i := strings.Index(step[len("draw-"):], "-")
			stops[step[:len("draw-")+i]] = step
		}
	}

	for _, id := range ids {
		t.Run(id, func(t *testing.T) {
			t.Parallel()

			c := readStepCapture(t, id)
			run := newReauthRun(t, c, false)
			run.stop = stops[id]

			for _, step := range c.Steps {
				// A rename to a taken name: the recording ends there, its
				// answer still counts.
				renameRefused := step.Result == "setup-failed" &&
					strings.Contains(step.Note, "admin-name") &&
					strings.Contains(step.Note, "status 400")

				replayable := renameRefused || step.Result == "observed" ||
					step.Result == "expected-refusal"
				if step.Name == "teardown" || !replayable {
					break
				}

				run.step(t, step)

				if t.Failed() || step.Name == run.stop {
					run.r.requireAnswered(t)
					run.requireSkipsNamed(t)

					return
				}
			}

			require.Empty(t, run.stop, "the history has no such step")
			run.r.requireAnswered(t)
			run.requireSkipsNamed(t)
		})
	}
}
