package main

import (
	"os"
	"path/filepath"
	"testing"
)

// flakehashes.json is committed; rewriting unchanged hashes must not churn it.
func TestWriteHashesStable(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("..", "..", hashesFile))
	if err != nil {
		t.Fatal(err)
	}

	t.Chdir(t.TempDir())

	err = os.WriteFile(hashesFile, want, 0o600) //nolint:gosec // copy of the committed file
	if err != nil {
		t.Fatal(err)
	}

	h, err := loadHashes()
	if err != nil {
		t.Fatal(err)
	}

	err = writeHashes(h)
	if err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(hashesFile)
	if err != nil {
		t.Fatal(err)
	}

	if string(got) != string(want) {
		t.Errorf("writeHashes() =\n%s\nwant\n%s", got, want)
	}
}
