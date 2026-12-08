package main

import (
	"errors"
	"os"
	"path/filepath"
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

// A flakehashes.json conflict can pair a current goModSum with a stale sri;
// check must catch it, since Nix builds with the sri alone.
func TestCheckStaleSRI(t *testing.T) {
	t.Chdir(t.TempDir())

	files := map[string]string{
		goModFile:  "module example.com/a\n\ngo 1.21\n\nrequire example.com/b v0.0.0\n\nreplace example.com/b => ./b\n",
		goSumFile:  "",
		"a.go":     "package a\n\nimport _ \"example.com/b\"\n",
		"b/go.mod": "module example.com/b\n\ngo 1.21\n",
		"b/b.go":   "package b\n",
	}
	for name, content := range files {
		err := os.MkdirAll(filepath.Dir(name), 0o755)
		if err != nil {
			t.Fatal(err)
		}

		err = os.WriteFile(name, []byte(content), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	ctx := t.Context()

	err := cmdUpdate(ctx)
	if err != nil {
		t.Fatal(err)
	}

	err = cmdCheck(ctx)
	if err != nil {
		t.Fatalf("check after update: %v", err)
	}

	h, err := loadHashes()
	if err != nil {
		t.Fatal(err)
	}

	h.Vendor.SRI = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

	err = writeHashes(h)
	if err != nil {
		t.Fatal(err)
	}

	err = cmdCheck(ctx)
	if !errors.Is(err, errStale) {
		t.Errorf("check with stale sri = %v, want %v", err, errStale)
	}
}
