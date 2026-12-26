package state

import (
	"fmt"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestStartPartsStoredSharedNodeKeys: an older version stored two nodes on
// one node key. A start gives one of them a key of its own, so the client
// with the key is the same node at every write. The machine that had the key
// first keeps it; of one machine's nodes, the one seen last does.
func TestStartPartsStoredSharedNodeKeys(t *testing.T) {
	configs := map[string]func(t *testing.T) *types.Config{
		"sqlite": func(t *testing.T) *types.Config {
			t.Helper()

			return persistTestConfig(t.TempDir() + "/headscale.db")
		},
		"postgres": postgresTestConfig,
	}

	// In both the second node was seen last.
	cases := map[string]struct {
		sameMachine bool
		keeper      func(first, second *types.Node) types.NodeID
	}{
		"two machines": {
			keeper: func(first, _ *types.Node) types.NodeID { return first.ID },
		},
		"one machine": {
			sameMachine: true,
			keeper:      func(_, second *types.Node) types.NodeID { return second.ID },
		},
	}

	for name, config := range configs {
		for shape, tc := range cases {
			t.Run(name+"/"+shape, func(t *testing.T) {
				cfg := config(t)

				before, err := NewState(t.Context(), cfg)
				require.NoError(t, err)

				alice := before.CreateUserForTest("alice")
				bob := before.CreateUserForTest("bob")
				first := before.CreateRegisteredNodeForTest(alice, "first")
				second := before.CreateRegisteredNodeForTest(bob, "second")

				now := time.Now()
				shared := map[string]any{
					"node_key":  first.NodeKey.String(),
					"last_seen": now,
				}

				if tc.sameMachine {
					shared["machine_key"] = first.MachineKey.String()
				}

				require.NoError(t, before.db.DB.Model(&types.Node{}).
					Where("id = ?", first.ID).
					Update("last_seen", now.Add(-time.Hour)).Error)
				require.NoError(t, before.db.DB.Model(&types.Node{}).
					Where("id = ?", second.ID).
					Updates(shared).Error)
				require.NoError(t, before.Close())

				s, err := NewState(t.Context(), cfg)
				require.NoError(t, err)
				t.Cleanup(func() { _ = s.Close() })

				var holders []types.NodeID

				require.NoError(t, s.db.DB.Model(&types.Node{}).
					Where("node_key = ?", first.NodeKey.String()).
					Pluck("id", &holders).Error)

				want := tc.keeper(first, second)
				assert.Equal(
					t,
					[]types.NodeID{want},
					holders,
					"one stored node has the key",
				)

				for i := range 10 {
					_, _, err := s.RenameNode(second.ID, fmt.Sprintf("second-%d", i))
					require.NoError(t, err)

					got, ok := s.GetNodeByNodeKey(first.NodeKey)
					require.True(t, ok)
					require.Equal(t, want, got.ID(), "write %d", i)
				}
			})
		}
	}
}
