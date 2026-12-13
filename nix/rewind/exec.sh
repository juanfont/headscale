# go test -exec starts in the package directory. Preserve absolute paths
# because several TestMain functions chdir using runtime.Caller.
binary=$1
shift
repo=$(git rev-parse --show-toplevel)
pkg=${PWD#"$repo"/}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export REWIND_HOME="$work/recordings"
root="$work/root"
mkdir -p "$root$PWD" "$root/tmp" "$root/bin"
cp "$binary" "$root/test"
cp "$BUSYBOX" "$root/bin/busybox"
ln -s busybox "$root/bin/sh"

# Replayable exports include the entire guest. Keep untracked files,
# checkout credentials and the host environment out.
(
    cd "$repo" || exit
    git ls-files -z -- '*.go' go.mod go.sum .golangci.yaml CHANGELOG.md docs/ref \
        '*/testdata/*' |
        tar --null -T - -cf - | tar -C "$root$repo" -xf -
)

envs=(-e HOME=/tmp)
path=/bin
case "$pkg" in
    hscontrol/policy/v2)
        # Parallel capture tests need room for fixtures outside the Go heap.
        envs+=(-e GOMEMLIMIT=1536MiB)
        ;;
    cmdline | cmd/vendorhash)
        # Import and vendor guards invoke Go on local source.
        cp -r "$(go env GOROOT)" "$root/go"
        chmod -R u+w "$root/go"
        path=/go/bin:/bin
        envs+=(-e GOROOT=/go -e CGO_ENABLED=0)
        ;;
    cmd/headscale)
        # Keep the module cache and compiler outside the CLI recording.
        go build -o "$root/headscale" .
        envs+=(-e HEADSCALE_TEST_REWIND=1)
        ;;
esac
if [[ -n ${RAPID_CHECKS:-} ]]; then
    envs+=(-e "RAPID_CHECKS=$RAPID_CHECKS")
fi
schedule=${REWIND_SCHEDULE:-0}
limit=${REWIND_TIMEOUT:-1800}
extra=${REWIND_SCHEDULES:-0}
debug=${REWIND_DEBUG:-0}
frames=(--no-keyframes)
if (( debug )); then
    frames=()
fi

status=0
rewind run -e "PATH=$path" --root "$root" --cwd "$PWD" --cores 2 --mem 6144 "${frames[@]}" \
    --schedule "$schedule" --timeout "$limit" "${envs[@]}" -- /test "$@" || status=$?
if (( status == 0 && extra == 0 && !debug )); then
    exit 0
fi

# Each go test -exec owns a fresh store. Pin the ID before any fork changes @.
base=$(rewind ls --json -n1 | jq -er .id)
bundle=
save_run() {
    if [[ -z $bundle ]]; then
        mkdir -p "$REWIND_FAILURES"
        bundle=$(mktemp -d "$REWIND_FAILURES/${pkg//\//-}.XXXXXXXX")
    fi
    rewind export "$1" --replayable -o "$bundle/$2.rwd"
}

verify_export() (
    # Verify the exact archive a developer downloads, without the recording store.
    export REWIND_HOME="$work/verify"
    rewind import --json "$bundle/failure.rwd" > /dev/null &&
        timeout -k 5s 300 rewind replay "$1" --json > "$bundle/replay.json"
)

diagnose() {
    local id=$1 result=unverified steps
    # Export first. A failed debugger or a CI timeout must leave the original intact.
    save_run "$id" failure
    rewind summary "$id" > "$bundle/summary.txt" || true
    if [[ $id != "$base" ]]; then cat "$bundle/summary.txt" >&2; fi
    if verify_export "$id" 2> "$bundle/replay.log"; then
        result=identical
    elif [[ $? == 1 ]] && jq -e '.identical == false' "$bundle/replay.json" >/dev/null; then
        result=diverged
    fi
    echo "Rewind replay $result. Recording in $bundle/failure.rwd" >&2
    if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
        printf 'Rewind replay %s for %s. After downloading the artifact run **nix run .#rewind -- debug %s/failure.rwd**\n\n' \
            "$result" "$id" "${bundle##*/}" >> "$GITHUB_STEP_SUMMARY"
    fi
    steps=$(rewind ls --json | jq -r --arg id "$id" 'select(.id==$id) | .steps')
    rewind threads "$id" --from "$((steps > 200 ? steps-200 : 0))" > "$bundle/threads.txt" || true
    timeout -k 5s 120 rewind export "$id" --with-answers -o "$bundle/answers.rwd" \
        > "$bundle/debugger.log" 2>&1 || echo "Rewind debugger export unavailable" >&2
}

if (( status )); then
    diagnose "$base"
    # Even a plain test failure gets one bounded attempt at a different outcome.
    if (( extra == 0 )); then
        extra=1
        if (( limit > 120 )); then limit=120; fi
    fi
elif (( debug )); then
    save_run "$base" success
fi

for ((i=1; i<=extra; i++)); do
    # Compare exit status. Test output contains timestamps and variable log order.
    rc=0
    rewind fork "$base" 0 --schedule "$((schedule+i))" --timeout "$limit" --json > "$work/fork.json" || rc=$?
    fork=$(jq -er .id "$work/fork.json")
    echo "Rewind schedule $((schedule+i)) run $fork exited $rc" >&2
    if (( status == 0 && rc == 0 )); then continue; fi
    if (( status == 0 )); then
        status=$rc
        diagnose "$fork"
        if (( !debug )); then save_run "$base" baseline; fi
    elif (( rc == 0 || i == extra )); then
        save_run "$fork" alternative
    else
        continue
    fi
    rewind diff "$base" "$fork" > "$bundle/diff.txt" || true
    break
done
exit "$status"
