package main

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"sort"
	"strings"
)

// lockPin is the slice of a .tack/pins.lock.json entry that identifies what a
// pin is locked to: a commit, or a release for a fixed download such as Go.
type lockPin struct {
	Rev     string `json:"rev"`
	Version string `json:"version"`
}

func (p lockPin) id() string {
	if p.Rev != "" {
		return p.Rev
	}

	return p.Version
}

type tackLock map[string]lockPin

const tackLockFile = ".tack/pins.lock.json"

func readLock(r *repo) (tackLock, error) {
	b, err := r.readFile(tackLockFile)
	if err != nil {
		return nil, err
	}

	var raw map[string]jsontext.Value
	if err := json.Unmarshal([]byte(b), &raw); err != nil { //nolint:noinlineerr
		return nil, fmt.Errorf("parsing %s: %w", tackLockFile, err)
	}

	lock := tackLock{}

	for name, entry := range raw {
		// "$declared" and tack's other bookkeeping keys are not pins.
		if strings.HasPrefix(name, "$") || strings.HasPrefix(name, "_") {
			continue
		}

		var pin lockPin
		if err := json.Unmarshal(entry, &pin); err != nil { //nolint:noinlineerr
			return nil, fmt.Errorf("parsing %s pin %s: %w", tackLockFile, name, err)
		}

		lock[name] = pin
	}

	return lock, nil
}

// lockDiff reports the inputs whose revision moved: one detailed line each,
// plus the bare names for the commit subject.
func lockDiff(before, after tackLock) ([]string, []string) {
	var detail, names []string

	for name, post := range after {
		pre, ok := before[name]
		if !ok || post.id() == "" || pre.id() == post.id() {
			continue
		}

		detail = append(
			detail,
			fmt.Sprintf("%s %s -> %s", name, short(pre.id()), short(post.id())),
		)
		names = append(
			names,
			name,
		)
	}

	sort.Strings(detail)
	sort.Strings(names)

	return detail, names
}

func short(rev string) string {
	if len(rev) > 7 {
		return rev[:7]
	}

	return rev
}

// applyFlake moves every tack pin. The go pin follows go.dev's releases, so
// this is also how Go and every devShell tool get a new version.
func applyFlake(ctx context.Context, r *repo) (change, error) {
	before, err := readLock(r)
	if err != nil {
		return change{}, err
	}

	if _, err := r.nixRun(ctx, "tack", "update"); err != nil { //nolint:noinlineerr
		return change{}, err
	}

	after, err := readLock(r)
	if err != nil {
		return change{}, err
	}

	moved, names := lockDiff(before, after)
	if len(moved) == 0 {
		return change{Empty: true}, nil
	}

	// The lock decides which prettier, gofumpt and nixfmt the tree is judged
	// by, so moving it can leave files no bump touched failing the formatting
	// check. Reformatting belongs in this commit rather than a later one: the
	// gate below judges this tree, and the cause is this change.
	err = runFormatters(ctx, r)
	if err != nil {
		return change{}, err
	}

	detail := moved

	if tools, err := toolVersions(ctx, r); err == nil { //nolint:noinlineerr
		detail = append(detail, tools...)
	}

	return change{
		Summary: shortList(names),
		Detail:  detail,
	}, nil
}

// shortList keeps a commit subject readable when many inputs move at once.
func shortList(names []string) string {
	const maxNamed = 3

	if len(names) <= maxNamed {
		return strings.Join(names, ", ")
	}

	return fmt.Sprintf(
		"%s and %d more",
		strings.Join(names[:maxNamed], ", "),
		len(names)-maxNamed,
	)
}

// gateFlake proves the flake still evaluates before anything expensive runs.
func gateFlake(ctx context.Context, r *repo) error {
	if _, err := r.run(ctx, "nix", "eval", "--raw", //nolint:noinlineerr
		fmt.Sprintf(".#packages.%s.headscale.name", r.System)); err != nil {
		return err
	}

	// The lock bump is judged against the same checks the final gate runs,
	// because it is the one change that can invalidate all of them at once: a
	// new nixpkgs moves every formatter and linter the checks are built from.
	// It is also the first commit, which is the worst case for a rewind that
	// drops the newest commit first. Paying for one round of checks here is
	// what stops the final gate paying for one round per area stacked above it.
	for _, check := range flakeChecks {
		err := nixCheck(ctx, r, check)
		if err != nil {
			return err
		}
	}

	return nil
}

// goVersion is the Go the devShell provides, without the "go" prefix.
//
// GOTOOLCHAIN=local is not optional here. Left to itself the go command
// switches to whatever go.mod asks for and reports that instead, so a go.mod
// that has outrun nixpkgs looks like a nixpkgs that has caught up, and the one
// check that would have noticed compares a value against itself.
func goVersion(ctx context.Context, r *repo) (string, error) {
	out, err := r.nixRun(ctx, "env", "GOTOOLCHAIN=local", "go", "env", "GOVERSION")
	if err != nil {
		return "", err
	}

	return strings.TrimPrefix(strings.TrimSpace(out), "go"), nil
}

// toolVersions reports the versions that most often decide whether a lock bump
// turns the pull request red.
func toolVersions(ctx context.Context, r *repo) ([]string, error) {
	goVer, err := goVersion(ctx, r)
	if err != nil {
		return nil, err
	}

	versions := []string{"go " + goVer}

	//nolint:noinlineerr
	if out, err := r.nixRun(ctx, "golangci-lint", "version"); err == nil {
		versions = append(versions, strings.TrimSpace(strings.SplitN(out, "\n", 2)[0]))
	}

	return versions, nil
}
