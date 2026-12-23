package loginmodel

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCellsAreReachable: a history leads to every machine that is not listed
// as unreachable, and none to one that is; and the machine it leads to reads
// back as the cell.
func TestCellsAreReachable(t *testing.T) {
	reachable, unreachable := 0, map[string]int{}

	var last Cell

	for c := range Cells([]int{2, 2, 1, 0}) {
		if last.Nodes != nil && last.SameMachine(c) {
			continue
		}

		last = c

		ops, ids, err := c.Prepare(NewWorld(), 1)
		if why := c.Unreachable(); why != "" {
			unreachable[why]++

			require.Error(t, err, "%s: %v", c, ops)

			continue
		}

		require.NoError(t, err, "%s", c)
		require.Len(t, ids, len(c.Nodes))

		reachable++
	}

	t.Logf("%d machines reachable; unreachable: %v", reachable, unreachable)
}

// TestCellOf: the operations of a cell lead to the login situation it names.
func TestCellOf(t *testing.T) {
	n := 0

	for _, c := range slices.AppendSeq(slices.Collect(Cells(Depth)), AskOnExpiring()) {
		if c.Unreachable() != "" {
			continue
		}

		w := NewWorld()
		ops, ids, err := c.Prepare(w, 1)
		require.NoError(t, err)

		for _, op := range ops {
			w = op.Apply(w)[0]
		}

		ops = c.Login(w, 1, ids)
		for _, op := range ops[:len(ops)-1] {
			w = op.Apply(w)[0]
		}

		login, ok := ops[len(ops)-1].(Login)
		require.True(t, ok)

		want := c
		for i := range want.Nodes {
			if want.Nodes[i].Kind == Former {
				want.Nodes[i].Kind = OtherNotHeld
			}
		}

		require.Equal(t, want.String(), CellOf(w, login).String())

		n++
	}

	t.Logf("%d cells", n)
}
