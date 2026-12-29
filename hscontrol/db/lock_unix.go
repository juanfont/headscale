//go:build unix

package db

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// lockSQLite holds an exclusive lock on path+".lock" until the returned
// closer closes it. The file stays: removing it would let a second server
// lock a new one while the first still holds the old.
func lockSQLite(path string) (io.Closer, error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening the database lock: %w", err)
	}

	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		_ = f.Close()

		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w: %s", ErrDatabaseInUse, path)
		}

		return nil, fmt.Errorf("taking the database lock: %w", err)
	}

	return lockedFile{f}, nil
}

// lockedFile gives its lock up on Close. Closing the file alone does not while
// a child process, between its fork and its exec, holds a copy of it.
type lockedFile struct{ *os.File }

func (f lockedFile) Close() error {
	return errors.Join(syscall.Flock(int(f.Fd()), syscall.LOCK_UN), f.File.Close())
}
