package state

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"sync/atomic"
	"testing"

	"gorm.io/gorm"
)

// lostCommit commits the transaction begun while it is armed, then answers
// as a connection cut before the answer of the COMMIT came would.
type lostCommit struct {
	gorm.ConnPool

	armed atomic.Bool
	// committed runs once the COMMIT went through, before the error.
	committed func()
	// rollback rolls the transaction back instead: a COMMIT that failed.
	rollback bool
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

	return &lostCommitTx{Tx: tx, committed: p.committed, rollback: p.rollback}, nil
}

type lostCommitTx struct {
	*sql.Tx

	committed func()
	rollback  bool
}

func (t *lostCommitTx) Commit() error {
	if t.rollback {
		_ = t.Rollback()

		return driver.ErrBadConn
	}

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
	breakNextCommit(t, s, &lostCommit{committed: committed})
}

// failNextCommit has the next transaction of s fail at COMMIT, rolled back.
func failNextCommit(t *testing.T, s *State) {
	t.Helper()
	breakNextCommit(t, s, &lostCommit{rollback: true})
}

func breakNextCommit(t *testing.T, s *State, lost *lostCommit) {
	t.Helper()

	pool := s.db.DB.ConnPool
	lost.ConnPool = pool
	lost.armed.Store(true)
	s.db.DB.ConnPool = lost
	s.db.DB.Statement.ConnPool = lost

	t.Cleanup(func() {
		s.db.DB.ConnPool = pool
		s.db.DB.Statement.ConnPool = pool
	})
}
