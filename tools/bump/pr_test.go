package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The handoff crosses CI steps; publish must read what the gate wrote,
// including an empty Carried.
func TestHandoffRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "handoff.json")
	want := handoff{
		Options: publishOptions{Slug: "o/r", Branch: "b", Force: true, Head: "h"},
		Body:    "body <with> & html",
	}

	err := writeHandoff(path, want)
	if err != nil {
		t.Fatal(err)
	}

	got, err := readHandoff(path)
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("readHandoff() = %+v, want %+v", got, want)
	}

	// A handoff written by the previous encoder must still decode.
	old := `{"Options":{"Slug":"o/r","Remote":"","Branch":"b","Base":"","Title":"","Gate":"","Force":true,"Head":"h","Lease":"","Carried":null},"Body":"body \u003cwith\u003e \u0026 html"}`

	err = os.WriteFile(path, []byte(old), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	got, err = readHandoff(path)
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("readHandoff(old) = %+v, want %+v", got, want)
	}
}
