package state

import (
	"sync/atomic"
	"testing"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestLoginWhileItsUserIsDeleted: a deletion whose COMMIT got no answer is stored while a
// login of the user reads its key. The key is gone with the user.
func TestLoginWhileItsUserIsDeleted(t *testing.T) {
	s := newRetagTestState(t)
	alice := s.CreateUserForTest("alice")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())
	_, err := s.SetPolicy([]byte(`{"tagOwners": {"tag:alice": ["alice@"]}}`))
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
	require.NoError(t, err)
	c := registerForPAKRereg(t, s, pak)
	_, _, err = s.SetNodeTags(c.node.ID(), []string{"tag:alice"})
	require.NoError(t, err)

	var deleted atomic.Bool

	require.NoError(t, s.db.DB.Callback().Query().Before("gorm:query").Register(
		"user deleted",
		func(tx *gorm.DB) {
			if tx.Statement.Table != "users" || deleted.Swap(true) {
				return
			}

			assert.NoError(t, s.db.Write(func(tx *gorm.DB) error {
				c, err := db.LockUserContents(tx, types.UserID(alice.ID))
				if err != nil {
					return err
				}

				return db.DestroyUserContents(tx, c)
			}))
		},
	))

	_, _, err = s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
		},
		c.machineKey,
	)
	require.ErrorIs(t, err, db.ErrPreAuthKeyNotFound)
}
