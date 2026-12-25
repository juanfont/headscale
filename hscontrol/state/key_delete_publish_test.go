package state

import (
	"testing"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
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

// TestKeyDeleteWhoseCommitLostItsAnswer: the delete of a key commits without
// an answer, or an earlier one did and left the key on its nodes in the
// NodeStore. The delete is finished: the nodes no longer hold the key.
func TestKeyDeleteWhoseCommitLostItsAnswer(t *testing.T) {
	deletes := map[string]func(t *testing.T, s *State, id uint64){
		"lost commit": func(t *testing.T, s *State, id uint64) {
			t.Helper()

			loseNextCommit(t, s, nil)
			require.NoError(t, s.DeletePreAuthKey(id))
		},
		"repeat": func(t *testing.T, s *State, id uint64) {
			t.Helper()

			_, err := s.db.DeletePreAuthKey(id)
			require.NoError(t, err)

			require.NoError(t, s.DeletePreAuthKey(id))
		},
	}

	for name, del := range deletes {
		t.Run(name, func(t *testing.T) {
			eachDatabase(t, func(t *testing.T, s *State) {
				t.Helper()

				user := s.CreateUserForTest("alice")

				k, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
				require.NoError(t, err)

				node, err := registerWithKey(s, k.Key)
				require.NoError(t, err)

				del(t, s, k.ID)

				_, err = s.db.GetPreAuthKeyByID(k.ID)
				require.Error(t, err, "the key is gone")

				got, ok := s.GetNodeByID(node.ID())
				require.True(t, ok)
				assert.False(
					t,
					got.AuthKeyID().Valid(),
					"the node no longer holds the key",
				)

				require.ErrorIs(t, s.DeletePreAuthKey(k.ID), hsdb.ErrPreAuthKeyNotFound)
			})
		})
	}
}

// TestKeyDeleteOfIDZero: a node without a key holds no key of id 0, so the
// delete of id 0 finds nothing.
func TestKeyDeleteOfIDZero(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		user := s.CreateUserForTest("alice")
		s.PutNodeInStoreForTest(types.Node{ID: 1, Hostname: "keyless", UserID: &user.ID})

		require.ErrorIs(t, s.DeletePreAuthKey(0), hsdb.ErrPreAuthKeyNotFound)
	})
}
