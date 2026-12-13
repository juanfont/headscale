#!/usr/bin/env sh
# Run in nix develop on a KVM host. A malformed filter fails inside testing.Main.
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export REWIND_FAILURES="$work/bundles" REWIND_HOME="$work/imports"
unset GITHUB_STEP_SUMMARY
rewind test --debug --schedules 1 -run '^$' ./cmdline/reader
test -s "$REWIND_FAILURES"/*/success.rwd
if rewind test -run '[' ./cmdline/reader; then
    echo "Expected a failing test process" >&2
    exit 1
fi
jq -e '.identical == true' "$REWIND_FAILURES"/*/replay.json
test -s "$REWIND_FAILURES"/*/alternative.rwd
test -s "$REWIND_FAILURES"/*/threads.txt
rewind debug "$REWIND_FAILURES"/*/failure.rwd
step=$(rewind events @ --json | jq -r 'select(.kind.filename == "/test") | .step' | head -1)
rewind cat @ "$step" /test >"$work/test"
go tool nm "$work/test" | grep ' runtime.allgs$'
