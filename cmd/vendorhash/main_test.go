package main

import (
	"os"
	"testing"
)

// flakehashes.json is committed; rewriting unchanged hashes must not churn it.
func TestWriteHashesStable(t *testing.T) {
	want := []byte(`{
  "vendor": {
    "goModSum": "sha256-BwOzJ1SZfFxodin91npCO7ou8NeUEsjk1mx1miqrkMk=",
    "sri": "sha256-POz+i3ubAt/TnakxCEqugpu4ZpUnzJPvw9svkUIsje4="
  }
}
`)

	t.Chdir(t.TempDir())

	err := os.WriteFile(hashesFile, want, 0o600) //nolint:gosec // test fixture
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
