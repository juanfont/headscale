package hscontrol

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// meetAtDelete holds every DeleteNode at its start until two have arrived,
// so both handlers have looked the node up before either deletes it.
type meetAtDelete struct {
	policy.PolicyManager

	mu      sync.Mutex
	arrived int
	met     chan struct{}
}

func (m *meetAtDelete) NodesGeneration() uint64 {
	m.mu.Lock()

	m.arrived++
	if m.arrived == 2 {
		close(m.met)
	}
	m.mu.Unlock()

	select {
	case <-m.met:
	case <-time.After(10 * time.Second):
	}

	return m.PolicyManager.NodesGeneration()
}

// TestAPIDeleteNodeRace: two admins delete one node at once. As on
// Tailscale, where a delete of a device already gone is a 404, one
// delete succeeds and the other is a 404.
func TestAPIDeleteNodeRace(t *testing.T) {
	for name, tc := range map[string]struct {
		serve func(t *testing.T) (*Headscale, string, string)
		path  string
	}{
		"v1": {
			serve: func(t *testing.T) (*Headscale, string, string) {
				t.Helper()

				app := createTestApp(t)
				srv := httptest.NewServer(newHumaTestHandler(app))
				t.Cleanup(srv.Close)

				return app, srv.URL, ""
			},
			path: "/api/v1/node/",
		},
		"v2": {
			serve: newOAuthTestServer,
			path:  "/api/v2/device/",
		},
	} {
		t.Run(name, func(t *testing.T) {
			app, baseURL, admin := tc.serve(t)

			node := app.state.CreateRegisteredNodeForTest(
				app.state.CreateUserForTest("dut"),
				"dut",
			)
			view := app.state.PutNodeInStoreForTest(*node)

			meet := &meetAtDelete{met: make(chan struct{})}

			app.state.WrapPolicyManagerForTest(
				func(pm policy.PolicyManager) policy.PolicyManager {
					meet.PolicyManager = pm

					return meet
				},
			)

			target := baseURL + tc.path + view.StringID()
			statuses := make([]int, 2)
			errs := make([]error, 2)

			var wg sync.WaitGroup
			for i := range statuses {
				wg.Go(func() {
					statuses[i], errs[i] = deleteAt(t, target, admin)
				})
			}

			wg.Wait()

			for _, err := range errs {
				require.NoError(t, err)
			}

			select {
			case <-meet.met:
			default:
				require.FailNow(
					t,
					"the deletes never met: both must look the node up first",
				)
			}

			assert.ElementsMatch(t, []int{http.StatusOK, http.StatusNotFound}, statuses)

			_, ok := app.state.GetNodeByID(view.ID())
			assert.False(t, ok, "the node is deleted")
		})
	}
}

func deleteAt(t *testing.T, target, bearer string) (int, error) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, target, nil)
	if err != nil {
		return 0, err
	}

	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}

	resp.Body.Close()

	return resp.StatusCode, nil
}
