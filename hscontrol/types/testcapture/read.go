package testcapture

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/juanfont/headscale/hscontrol/util"
)

// ErrUnsupportedSchemaVersion is returned by [Read] when a capture
// advertises a [Capture.SchemaVersion] newer than the current binary supports.
var ErrUnsupportedSchemaVersion = errors.New("testcapture: unsupported schema version")

// Read parses a HuJSON capture file from disk into a [Capture].
//
// Comments and trailing commas in the file are stripped before
// unmarshaling. Files advertising a [Capture.SchemaVersion] newer than the
// current binary's are rejected with [ErrUnsupportedSchemaVersion];
// [Capture.SchemaVersion] == 0 (pre-versioning) is accepted for backwards compat.
// The returned [Capture]'s [Capture.CapturedAt] is the value recorded in the file
// (not "now").
func Read(path string) (*Capture, error) {
	c, err := readCapture(path)
	if err != nil {
		return nil, fmt.Errorf("testcapture: %w", err)
	}

	if c.SchemaVersion > SchemaVersion {
		return nil, fmt.Errorf(
			"%w: %s has version %d, binary supports %d",
			ErrUnsupportedSchemaVersion,
			path,
			c.SchemaVersion,
			SchemaVersion,
		)
	}

	return &c, nil
}

// Write emits a line-comment header followed by JSON. Avoid building a
// HuJSON syntax tree for every node and step in those captures.
func readCapture(path string) (Capture, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Capture{}, err
	}

	if filepath.Ext(path) == ".hujson" {
		body := data
		for bytes.HasPrefix(body, []byte("//")) {
			_, body, _ = bytes.Cut(body, []byte("\n"))
		}

		var c Capture
		if json.Unmarshal(body, &c) == nil {
			return c, nil
		}
	}

	return util.UnmarshalByExt[Capture](path, data)
}
