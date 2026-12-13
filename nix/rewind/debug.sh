# Use the check on this PR head, not a workflow with a matching branch name.
if [[ ${1:-} == --pr && $# == 2 && $2 =~ ^[0-9]+$ ]]; then
    repo=juanfont/headscale
    run=$(gh pr view "$2" --repo "$repo" --json statusCheckRollup --jq \
        '[.statusCheckRollup[] | select(.workflowName=="Rewind") | .detailsUrl | split("/")[7]] | unique | if length==1 then .[0] else empty end')
    [[ $run =~ ^[0-9]+$ ]] || { echo "No unique Rewind run for PR $2" >&2; exit 1; }
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    gh run download "$run" --repo "$repo" --pattern 'rewind-*' --dir "$work"
    shopt -s globstar nullglob
    set -- "$work"/**/failure.rwd
fi
if (( $# == 0 )); then
    echo "usage: rewind debug FILE.rwd ... | --pr NUMBER" >&2
    exit 2
fi
status=0
for file in "$@"; do
    id=$(rewind import --json "$file" | jq -er .id)
    rewind summary "$id" || true
    rewind replay "$id" || status=1
    echo "Inspect with rewind log $id --steps"
done
exit "$status"
