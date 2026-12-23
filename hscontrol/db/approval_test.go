package db

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/types/key"
)

// approvalOf reads the approved column of each node, in the order given.
func approvalOf(tb testing.TB, db *HSDatabase, nodes ...*types.Node) []bool {
	tb.Helper()

	got := make([]bool, 0, len(nodes))

	for _, n := range nodes {
		row, err := db.GetNodeByID(n.ID)
		require.NoError(tb, err)

		got = append(got, row.Approved)
	}

	return got
}

func TestDeviceApproved(t *testing.T) {
	eachApprovalDB(t, func(t *testing.T, db *HSDatabase) {
		t.Helper()

		// Test nodes are created approved.
		node := db.CreateRegisteredNodeForTest(db.CreateUserForTest("owner"), "node")

		tests := []struct {
			name      string
			machine   key.MachinePublic
			unapprove bool
			approved  bool
			known     bool
		}{
			{name: "approved", machine: node.MachineKey, approved: true, known: true},
			{name: "unapproved", machine: node.MachineKey, unapprove: true, known: true},
			{name: "unknown machine", machine: key.NewMachine().Public()},
			// Legacy rows with an empty key must not answer for each other.
			{name: "empty key"},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				if tt.unapprove {
					require.NoError(
						t,
						db.DB.Exec(
							"UPDATE nodes SET approved = false WHERE id = ?",
							node.ID,
						).Error,
					)
				}

				var approved, known bool

				require.NoError(t, db.Read(func(rx *gorm.DB) error {
					var err error

					approved, known, err = DeviceApproved(rx, tt.machine)

					return err
				}))
				require.Equal(t, tt.approved, approved)
				require.Equal(t, tt.known, known)
			})
		}
	})
}

func TestSetDeviceApproved(t *testing.T) {
	eachApprovalDB(t, func(t *testing.T, db *HSDatabase) {
		t.Helper()

		set := func(machine key.MachinePublic, id types.NodeID, approved bool) []types.NodeID {
			t.Helper()

			changed, err := Write(db.DB, func(tx *gorm.DB) ([]types.NodeID, error) {
				return SetDeviceApproved(tx, machine, id, approved)
			})
			require.NoError(t, err)

			return changed
		}

		owner := db.CreateUserForTest("owner")
		a := db.CreateRegisteredNodeForTest(owner, "a")
		// A second profile of the same machine, owned by another user.
		b := db.CreateRegisteredNodeForTest(db.CreateUserForTest("other"), "b")
		other := db.CreateRegisteredNodeForTest(owner, "other")
		legacy1 := db.CreateRegisteredNodeForTest(owner, "legacy1")
		legacy2 := db.CreateRegisteredNodeForTest(owner, "legacy2")

		var empty key.MachinePublic

		for n, machine := range map[*types.Node]key.MachinePublic{
			b: a.MachineKey, legacy1: empty, legacy2: empty,
		} {
			require.NoError(t, db.DB.Exec(
				"UPDATE nodes SET machine_key = ? WHERE id = ?",
				machine.String(),
				n.ID,
			).Error)
		}

		all := []*types.Node{a, b, other, legacy1, legacy2}

		require.ElementsMatch(
			t,
			[]types.NodeID{a.ID, b.ID},
			set(a.MachineKey, a.ID, true),
			"the same value",
		)

		// The id is not what selects the rows of a keyed device.
		require.ElementsMatch(
			t,
			[]types.NodeID{a.ID, b.ID},
			set(a.MachineKey, b.ID, false),
		)
		require.Empty(
			t,
			cmp.Diff([]bool{false, false, true, true, true}, approvalOf(t, db, all...)),
		)

		// A profile that has the decision already is returned as well.
		require.NoError(
			t,
			db.DB.Exec("UPDATE nodes SET approved = true WHERE id = ?", a.ID).Error,
		)
		require.ElementsMatch(
			t,
			[]types.NodeID{a.ID, b.ID},
			set(a.MachineKey, a.ID, true),
		)

		require.Equal(
			t,
			[]types.NodeID{legacy1.ID},
			set(empty, legacy1.ID, false),
			"an empty key falls back to the node id",
		)
		require.Empty(
			t,
			cmp.Diff([]bool{true, true, true, false, true}, approvalOf(t, db, all...)),
		)
	})
}

// eachApprovalDB runs test on a fresh database of each dialect.
func eachApprovalDB(t *testing.T, test func(t *testing.T, db *HSDatabase)) {
	t.Helper()

	t.Run("sqlite", func(t *testing.T) {
		db, err := newSQLiteTestDB(t)
		require.NoError(t, err)

		test(t, db)
	})
	t.Run("postgres", func(t *testing.T) {
		test(t, newPostgresTestDB(t))
	})
}
