//go:build !unix

package db

import "io"

type noLock struct{}

func (noLock) Close() error { return nil }

// lockSQLite does nothing where flock is missing.
func lockSQLite(string) (io.Closer, error) { return noLock{}, nil }
