package util

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/tailscale/hujson"
	"gopkg.in/yaml.v3"
)

const (
	Base8              = 8
	Base10             = 10
	BitSize16          = 16
	BitSize32          = 32
	BitSize64          = 64
	PermissionFallback = 0o700
)

// ErrDirectoryPermission is returned when creating a directory fails due to permission issues.
var ErrDirectoryPermission = errors.New("creating directory failed with permission error")

// ErrInvalidFileMode is returned by [ParseFileMode].
var ErrInvalidFileMode = errors.New("not an octal file mode between 0 and 0777")

// ErrUnknownFileFormat is returned for a file whose extension names no format
// [UnmarshalByExt] reads.
var ErrUnknownFileFormat = errors.New(
	"unknown file format, want .json, .hujson, .yaml or .yml",
)

// UnmarshalByExt decodes data into a T in the format name's extension picks:
// .json or .hujson, both read as HuJSON (JSON with comments and trailing
// commas), or .yaml/.yml. The extension decides, not the content: YAML parses
// JSON syntax, so sniffing cannot tell the two apart. YAML keys are the
// lowercased Go field names.
func UnmarshalByExt[T any](name string, data []byte) (T, error) {
	return UnmarshalAs[T](name, filepath.Ext(name), data, false)
}

// UnmarshalByExtStrict is [UnmarshalByExt] that fails on a key T has no
// field for, so a misspelt key is an error rather than silently dropped.
func UnmarshalByExtStrict[T any](name string, data []byte) (T, error) {
	return UnmarshalAs[T](name, filepath.Ext(name), data, true)
}

// UnmarshalAs is [UnmarshalByExt] in the format ext names, for data whose
// name names none, such as stdin; name is only for errors. strict is
// [UnmarshalByExtStrict]'s.
func UnmarshalAs[T any](name, ext string, data []byte, strict bool) (T, error) {
	var (
		v   T
		err error
	)

	switch strings.ToLower(ext) {
	case ".json", ".hujson":
		data, err = hujson.Standardize(data)
		if err == nil {
			dec := json.NewDecoder(bytes.NewReader(data))
			if strict {
				dec.DisallowUnknownFields()
			}

			err = dec.Decode(&v)
		}
	case ".yaml", ".yml":
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(strict)

		err = dec.Decode(&v)
		if errors.Is(err, io.EOF) {
			err = nil // an empty document, as yaml.Unmarshal reads it
		}
	default:
		return v, fmt.Errorf("%s: %w", name, ErrUnknownFileFormat)
	}

	if err != nil {
		return v, fmt.Errorf("decoding %s: %w", name, err)
	}

	return v, nil
}

// ReadFileByExt reads the file at path and decodes it with [UnmarshalByExt].
func ReadFileByExt[T any](path string) (T, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		var zero T

		return zero, err
	}

	return UnmarshalByExt[T](path, data)
}

// AbsolutePath resolves a relative path from the configuration against
// configDir, the directory relative paths are read from.
func AbsolutePath(configDir, path string) string {
	if path != "" && configDir != "" && !filepath.IsAbs(path) {
		return filepath.Join(configDir, path)
	}

	return path
}

// ParseFileMode parses an octal permission such as "0770", "770" or "0o770".
// Bits above [fs.ModePerm] are rejected: [os.Chmod] drops them, so "17777"
// would silently become 0777.
func ParseFileMode(s string) (fs.FileMode, error) {
	mode, err := strconv.ParseUint(
		strings.TrimPrefix(strings.ToLower(s), "0o"),
		Base8,
		BitSize64,
	)
	if err != nil || mode > uint64(fs.ModePerm) {
		return 0, fmt.Errorf("%w: %q", ErrInvalidFileMode, s)
	}

	return fs.FileMode(mode), nil
}

func EnsureDir(dir string) error {
	if _, err := os.Stat(dir); os.IsNotExist(err) { //nolint:noinlineerr
		err := os.MkdirAll(dir, PermissionFallback)
		if err != nil {
			if errors.Is(err, os.ErrPermission) {
				return fmt.Errorf("%w: %s", ErrDirectoryPermission, dir)
			}

			return fmt.Errorf("creating directory %s: %w", dir, err)
		}
	}

	return nil
}
