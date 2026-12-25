package state

import (
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestKeyDeleteBetweenALoginsCommitAndPublish: a login moves a node to a new
// key and commits; the old key is deleted before the login reaches the
// NodeStore. The node keeps the new key there, as in its row.
func TestKeyDeleteBetweenALoginsCommitAndPublish(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		user := s.CreateUserForTest("alice")

		old, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		node, err := registerWithKey(s, old.Key)
		require.NoError(t, err)

		next, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		stored, err := s.db.GetPreAuthKeyByID(next.ID)
		require.NoError(t, err)

		merge, err := s.commitLogin(node.ID(), func(n *types.Node) error {
			n.AuthKeyID, n.AuthKey = &stored.ID, stored.AsCredential()

			return nil
		}, func(*types.Node) []string { return []string{"AuthKeyID"} }, nil)
		require.NoError(t, err)

		require.NoError(t, s.DeletePreAuthKey(old.ID))

		_, _, ok := s.nodeStore.UpdateNodeDiff(node.ID(), merge)
		require.True(t, ok)

		got, ok := s.GetNodeByID(node.ID())
		require.True(t, ok)
		assert.Equal(t, next.ID, got.AuthKeyID().Get())
	})
}
