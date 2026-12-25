package state

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"sync/atomic"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// lostCommit commits the transaction begun while it is armed, then answers
// as a connection cut before the answer of the COMMIT came would.
type lostCommit struct {
	gorm.ConnPool

	armed atomic.Bool
	// committed runs once the COMMIT went through, before the error.
	committed func()
}

func (p *lostCommit) BeginTx(
	ctx context.Context,
	opts *sql.TxOptions,
) (gorm.ConnPool, error) {
	beginner, ok := p.ConnPool.(gorm.TxBeginner)
	if !ok {
		return nil, gorm.ErrInvalidTransaction
	}

	tx, err := beginner.BeginTx(ctx, opts)
	if err != nil || !p.armed.CompareAndSwap(true, false) {
		return tx, err
	}

	return &lostCommitTx{Tx: tx, committed: p.committed}, nil
}

type lostCommitTx struct {
	*sql.Tx

	committed func()
}

func (t *lostCommitTx) Commit() error {
	err := t.Tx.Commit()
	if err != nil {
		return err
	}

	if t.committed != nil {
		t.committed()
	}

	return driver.ErrBadConn
}

// loseNextCommit has the next transaction of s commit without an answer,
// and runs committed once it did.
func loseNextCommit(t *testing.T, s *State, committed func()) {
	t.Helper()

	pool := s.db.DB.ConnPool
	lost := &lostCommit{ConnPool: pool, committed: committed}
	lost.armed.Store(true)
	s.db.DB.ConnPool = lost
	s.db.DB.Statement.ConnPool = lost

	t.Cleanup(func() {
		s.db.DB.ConnPool = pool
		s.db.DB.Statement.ConnPool = pool
	})
}

// TestUserWriteWhoseCommitLostItsAnswer creates or renames a user and loses
// the answer of the COMMIT. The write landed: the policy learns of it
// without waiting for the next user write, and the peers are told.
func TestUserWriteWhoseCommitLostItsAnswer(t *testing.T) {
	writes := map[string]func(t *testing.T, s *State) (uint, string){
		"create": func(t *testing.T, s *State) (uint, string) {
			t.Helper()

			loseNextCommit(t, s, nil)
			_, _, err := s.CreateUser(types.User{Name: "lost-create"})
			require.Error(t, err)

			u, err := s.GetUserByName("lost-create")
			require.NoError(t, err, "the user is stored")

			return u.ID, u.Name
		},
		"create local": func(t *testing.T, s *State) (uint, string) {
			t.Helper()

			loseNextCommit(t, s, nil)
			_, _, err := s.CreateLocalUser(types.User{Name: "lost-local"})
			require.Error(t, err)

			u, err := s.GetUserByName("lost-local")
			require.NoError(t, err, "the user is stored")

			return u.ID, u.Name
		},
		"rename": func(t *testing.T, s *State) (uint, string) {
			t.Helper()

			u := s.CreateUserForTest("lost-before")
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			loseNextCommit(t, s, nil)
			_, _, err := s.RenameUser(types.UserID(u.ID), "lost-after")
			require.Error(t, err)

			return u.ID, "lost-after"
		},
	}

	for name, write := range writes {
		t.Run(name, func(t *testing.T) {
			eachDatabase(t, func(t *testing.T, s *State) {
				t.Helper()

				pm := recordUsers(s)
				id, want := write(t, s)

				require.False(
					t,
					s.CatchUpPolicyUsers().IsEmpty(),
					"the peers are told",
				)

				pm.mu.Lock()
				defer pm.mu.Unlock()

				var got string

				for _, u := range pm.users {
					if u.ID == id {
						got = u.Name
					}
				}

				require.Equal(t, want, got, "the policy knows the stored user")
			})
		})
	}
}
