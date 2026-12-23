package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// ErrCommitUnknown is a write whose COMMIT got no answer, on a database that
// did not, or cannot, say afterwards how it ended: the write may be stored or
// not.
var ErrCommitUnknown = errors.New("the database did not say whether the write is stored")

// commitAskTimeout bounds how long a write whose COMMIT got no answer waits for
// the outcome. Its caller holds locks meanwhile.
const (
	commitAskTimeout = 5 * time.Second
	commitAskEvery   = 50 * time.Millisecond
)

// commitStatus is the gorm plugin of a PostgreSQL server that can tell how a
// transaction ended. Only a database that has it is asked.
type commitStatus struct{}

func (commitStatus) Name() string { return "headscale:commit-status" }

func (commitStatus) Initialize(*gorm.DB) error { return nil }

// useCommitStatus has db ask for lost outcomes, if the server can answer: the
// functions are in PostgreSQL since version 10, and not in every server that
// speaks its protocol. They are looked for here, as calling a missing one in a
// transaction would fail the write.
func useCommitStatus(db *gorm.DB) error {
	var status sql.NullString

	err := db.Raw("SELECT txid_status(txid_current_if_assigned())").Scan(&status).Error
	if _, refused := errors.AsType[serverError](err); refused {
		log.Info().Err(err).
			Msg("the database cannot tell how a transaction ended: the outcome of a write that loses its connection at COMMIT stays unknown")

		return nil
	}

	if err != nil {
		return fmt.Errorf("asking PostgreSQL for a transaction status: %w", err)
	}

	return db.Use(commitStatus{})
}

// commit commits tx, a transaction of db. A connection can break after
// PostgreSQL stored the write and before it said so. The caller would then keep
// something else in memory than the database holds, so PostgreSQL is asked.
func commit(db, tx *gorm.DB) error {
	if _, ok := db.Plugins[commitStatus{}.Name()]; !ok {
		err := tx.Commit().Error
		if err == nil || db.Name() != "postgres" || refusedCommit(err) {
			return err
		}

		// Such a server cannot be asked, and may have stored it all the same.
		return fmt.Errorf("%w: %w", ErrCommitUnknown, err)
	}

	// Unset for a transaction that wrote nothing.
	var id sql.NullInt64

	err := tx.Raw("SELECT txid_current_if_assigned()").Scan(&id).Error
	if err != nil {
		return fmt.Errorf("before COMMIT: %w", err)
	}

	err = tx.Commit().Error
	if err == nil || !id.Valid || refusedCommit(err) {
		return err
	}

	stored, askErr := committed(db, id.Int64)

	switch {
	case askErr != nil:
		return fmt.Errorf("%w: %w (asked for: %w)", ErrCommitUnknown, err, askErr)
	case stored:
		log.Warn().
			Err(err).
			Msg("the connection to the database broke at COMMIT, the write is stored")

		return nil
	default:
		return err
	}
}

// serverError is an error that PostgreSQL answered, as pgx has it.
type serverError interface {
	error
	SQLState() string
}

// refusedCommit reports whether err is the server's answer that it did not
// commit: a broken constraint or a conflict with another transaction. Other
// answers can come with the end of a connection, also after the write is
// stored.
func refusedCommit(err error) bool {
	refusal, ok := errors.AsType[serverError](err)

	return ok && (strings.HasPrefix(refusal.SQLState(), "23") ||
		strings.HasPrefix(refusal.SQLState(), "40"))
}

var errStillOpen = errors.New("the transaction has not ended")

// committed asks how the transaction id ended. The broken connection is back
// with the pool by now, so this takes another one in its place. It asks again
// while the server does not answer or has not yet noticed the broken
// connection, and also when the caller's context has ended.
//
// It cannot tell a server that crashed or failed over, lost the write and has
// since given its ID to another one: that one's end is taken for this one's.
//
//nolint:contextcheck // a caller that has gone must not stop the question
func committed(db *gorm.DB, id int64) (bool, error) {
	ctx, cancel := context.WithTimeout(
		context.WithoutCancel(db.Statement.Context),
		commitAskTimeout,
	)
	defer cancel()

	for {
		var status sql.NullString

		err := db.WithContext(ctx).Raw("SELECT txid_status(?)", id).Scan(&status).Error

		switch {
		case err != nil:
		case status.String == "committed":
			return true, nil
		case status.String == "aborted":
			return false, nil
		default:
			err = errStillOpen
		}

		select {
		case <-ctx.Done():
			return false, err
		case <-time.After(commitAskEvery):
		}
	}
}
