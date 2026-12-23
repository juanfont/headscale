package servertest_test

// Test data source: testdata/steps/login-*.hujson.

import (
	"cmp"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/stretchr/testify/require"
)

// loginStep is a step of one cell: its number, then the step's place and verb.
var loginStep = regexp.MustCompile(`^([ck]\d{3})-\d+-`)

// TestLoginNodeCompat replays which node of a machine a login takes over, and
// what the login leaves of its tags, owner and key expiry. A cell is one
// machine and is replayed on a server of its own, as [runReauthCompat] does,
// up to the first step that differs from SaaS.
//
// SaaS draws device IDs at random. Where a login has several nodes to choose
// from, the probe repeated the cell until the node made first had the lowest
// ID, as headscale's has, so these cells do not show that the oldest node
// wins: login-reordered, not replayed, holds the other orders and shows that
// the lowest ID does.
func TestLoginNodeCompat(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob("testdata/steps/login-*.hujson")
	require.NoError(t, err)
	require.NotEmpty(t, files)

	differsAt := map[string]string{}

	for reason, steps := range loginDifferences {
		for _, s := range steps {
			step, via, _ := strings.Cut(s, "/")
			name := step[:4] + "/via=" + via
			require.NotContains(t, differsAt, name, reason)
			differsAt[name] = step
		}
	}

	seen := map[string]bool{}

	for _, file := range files {
		id := strings.TrimSuffix(filepath.Base(file), ".hujson")
		setup, cells := loginCells(readStepCapture(t, id))

		for _, cell := range cells {
			for _, step := range cell.steps {
				seen[step.Name] = true
			}

			for _, via := range []string{"key", "login"} {
				// What a browser login that asks for tags does to key expiry
				// is not captured.
				if id == "login-key-asks" && via == "login" {
					continue
				}

				name := cell.name + "/via=" + via

				t.Run(name, func(t *testing.T) {
					t.Parallel()

					reason := cmp.Or(loginNotReplayed[id], loginNotReplayed[cell.name])
					if reason != "" {
						t.Skip(reason)
					}

					c := readStepCapture(t, id)
					c.Steps = slices.Concat(setup, cell.steps)
					runLoginCell(t, c, len(setup), via == "login", differsAt[name])
				})
			}
		}
	}

	for name, step := range differsAt {
		require.True(t, seen[step], "%s: loginDifferences names no step %q", name, step)
	}
}

type loginCell struct {
	name  string
	steps []testcapture.Step
}

// loginCells splits c into the steps every cell needs and the cells.
func loginCells(c *testcapture.Capture) ([]testcapture.Step, []loginCell) {
	var (
		setup []testcapture.Step
		cells []loginCell
	)

	for _, step := range c.Steps {
		m := loginStep.FindStringSubmatch(step.Name)

		switch {
		case m == nil:
			setup = append(setup, step)
		case len(cells) == 0 || cells[len(cells)-1].name != m[1]:
			cells = append(cells, loginCell{m[1], []testcapture.Step{step}})
		default:
			last := &cells[len(cells)-1]
			last.steps = append(last.steps, step)
		}
	}

	return setup, cells
}

// runLoginCell replays c, whose first steps are setup. It ends at the first
// step that differs from SaaS: what follows starts from another state.
func runLoginCell(
	t *testing.T,
	c *testcapture.Capture,
	setup int,
	viaLogin bool,
	differsAt string,
) {
	t.Helper()

	// Every user made and every login waits for a batch of its own.
	run := newReauthRun(
		t,
		c,
		viaLogin,
		servertest.WithNodeStoreBatchTimeout(time.Millisecond),
	)
	run.differsAt = differsAt

	for i, step := range c.Steps {
		require.Contains(
			t,
			[]string{"observed", "expected-refusal"},
			step.Result,
			step.Name,
		)

		if i < setup {
			require.Empty(t, run.r.apply(t, step), step.Name)
			run.prevCaptures = step.Captures

			continue
		}

		run.step(t, step)

		if t.Failed() || step.Name == differsAt {
			return
		}
	}
}

// holdDiffers fails when every check matches SaaS: the difference is gone and
// its entry must go too.
func holdDiffers(t *testing.T, prefix string, checks []stepCheck) {
	t.Helper()

	// A change on its way to an observer lands well within this.
	const holdTicks = 10

	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()

	for differed, matched := 0, 0; differed < holdTicks; <-tick.C {
		if slices.ContainsFunc(
			checks,
			func(c stepCheck) bool { return c.got() != c.want },
		) {
			differed, matched = differed+1, 0

			continue
		}

		differed, matched = 0, matched+1
		if matched == holdTicks {
			t.Errorf(
				"%s matches SaaS; delete its entry in loginDifferences",
				strings.TrimSuffix(prefix, "/"),
			)

			return
		}
	}
}

const (
	loginNodeChoice = "LOGIN_NODE_CHOICE: SaaS gives a login the machine's lowest-ID node among those of the login's " +
		"user and the tagged ones whose every tag that user owns, and makes a new one when there is none"
	askedTagsExpiry = "ASKED_TAGS_EXPIRY: a user's key asking for tags turns key expiry off on SaaS, whoever tagged " +
		"the node before"
	sameKeyTags = "SAME_KEY_TAGS: logging in again with a tagged key puts the key's tags back on SaaS; headscale " +
		"keeps the ones an admin set"
	tagUserNode = "TAG_USER_NODE: SaaS lets a user's tagged key take and tag that user's node when the machine holds " +
		"another user's too; headscale refuses it"
)

// loginDifferences lists, by reason, the first step of a cell where headscale
// differs from SaaS, as <step>/<via>. A step that matches fails, so a fix
// must delete its entry.
var loginDifferences = map[string][]string{
	loginNodeChoice: {
		"c010-2-new/key",
		"c010-2-new/login",
		"c011-4-new/login",
		"c012-4-new/login",
		"c013-2-new/key",
		"c013-4-new/login",
		"c014-2-new/key",
		"c014-5-new/login",
		"c035-2-again/key",
		"c038-2-new/key",
		"c039-2-new/key",
		"c040-2-new/key",
		"c041-5-new/key",
		"c041-5-new/login",
		"c042-5-new/key",
		"c042-5-new/login",
		"c044-3-new/key",
		"c045-3-new/key",
		"c047-2-new/key",
		"c047-3-new/login",
		"c048-2-new/key",
		"c048-3-new/login",
		"c049-2-new/key",
		"c050-2-new/key",
		"c051-2-new/key",
		"c051-3-new/login",
		"c057-3-new/key",
		"c057-3-new/login",
		"c058-2-new/key",
		"c058-2-new/login",
		"c061-2-new/key",
		"c062-2-new/key",
		"c062-6-new/login",
		"c063-2-new/key",
		"c064-2-new/key",
		"c064-3-new/login",
		"c065-3-tags/key",
		"c074-2-new/key",
		"c074-3-new/login",
		"c076-3-new/key",
		"c076-3-new/login",
		"c088-2-force/key",
		"c089-2-new/key",
		"c090-3-tags/key",
		"c090-4-new/login",
		"c091-2-new/key",
		"c092-2-new/key",
		"c093-2-new/key",
		"c095-2-new/key",
		"c096-2-new/key",
		"c099-3-new/key",
		"c099-3-new/login",
		"c101-2-new/key",
		"c101-3-new/login",
		"c103-2-new/key",
		"c103-2-new/login",
		"c110-5-new/key",
		"c110-5-new/login",
		"c111-2-new/key",
		"c111-2-new/login",
		"c113-2-new/key",
		"c113-2-new/login",
		"c115-3-new/login",
		"c117-3-new/login",
		"c122-2-new/key",
		"c122-2-new/login",
		"c125-2-new/key",
		"c125-2-new/login",
		"c126-2-new/key",
		"c126-2-new/login",
		"c127-2-new/key",
		"c127-2-new/login",
		"c129-3-new/key",
		"c131-2-new/key",
		"c133-2-new/key",
		"c133-3-force/login",
		"c134-2-new/key",
		"c134-3-new/login",
		"c136-2-new/key",
		"c139-2-new/key",
		"c139-2-new/login",
		"c141-2-new/key",
		"c141-2-new/login",
		"c142-2-new/key",
		"c142-2-new/login",
		"c143-2-new/key",
		"c143-2-new/login",
		"c146-2-new/key",
		"c146-2-new/login",
		"c147-3-new/key",
		"c150-3-new/key",
		"c150-3-new/login",
		"c154-2-force/key",
		"c154-2-force/login",
		"c155-2-new/key",
		"c155-2-new/login",
		"c160-4-force/login",
		"c162-4-new/login",
		"c163-2-new/key",
		"c164-2-new/key",
		"c164-3-new/login",
		"c165-5-new/login",
		"c166-3-new/key",
		"c170-3-new/key",
		"c188-2-new/key",
		"c188-3-new/login",
		"c195-2-new/key",
		"c197-2-new/key",
		"c203-3-new/key",
		"c203-3-new/login",
		"c206-2-new/key",
		"c206-3-force/login",
		"c210-2-new/key",
		"c210-3-new/login",
		"c211-2-new/key",
		"c211-3-force/login",
		"c212-2-new/key",
		"c212-3-new/login",
		"c213-2-new/key",
		"c214-2-new/key",
		"c215-2-new/key",
		"c215-3-new/login",
		"c216-2-new/key",
		"c216-4-new/login",
		"c217-2-new/key",
		"c217-4-new/login",
	},
	expiryTimeKept: {
		"c011-3-new/key",
		"c012-3-new/key",
		"c043-3-new/key",
		"c060-2-new/key",
		"c078-2-force/key",
		"c084-2-new/key",
		"c085-2-force/key",
		"c104-2-new/key",
		"c144-2-new/key",
		"c153-2-new/key",
		"c156-2-force/key",
		"c157-2-new/key",
		"c160-3-new/key",
		"c162-3-new/key",
		"c165-3-new/key",
		"c179-2-new/key",
		"c208-3-new/key",
	},
	askedTagsExpiry: {
		"k001-3-new/key",
		"k002-3-new/key",
		"k003-3-force/key",
		"k004-3-force/key",
	},
	sameKeyTags: {
		"c059-3-force/key",
		"c066-3-new/key",
	},
	tagUserNode: {
		"c053-3-new/key",
		"c054-3-new/key",
		"c201-3-new/key",
	},
}

// loginNotReplayed are captured and not compared.
var loginNotReplayed = map[string]string{
	"login-reordered": "a node made later has the lower ID; headscale's IDs only rise",
	"c008":            "the restart waits for someone to approve a login, which the capture does not name",
}
