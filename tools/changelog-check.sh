#!/usr/bin/env bash
# Checks the newest section of CHANGELOG.md against the rules in
# .agents/skills/changelog/SKILL.md that a pattern can find.
set -euo pipefail

section=$(awk '/^## /{n++} n==1{print NR": "$0}' CHANGELOG.md)
status=0

report() {
    local message=$1 lines=$2
    [[ -z $lines ]] && return
    printf 'changelog: %s\n%s\n' "$message" "$lines" >&2
    status=1
}

report 'link the pull request, not the issue' \
    "$(grep '/issues/' <<< "$section" || true)"
report 'entry without a pull request link' \
    "$(awk '/^[0-9]+: ### /{b = $0 ~ /^[0-9]+: ### (BREAKING|Changes)( |$)/} b&&/^[0-9]+: - /&&!/\/pull\//' <<< "$section")"
report 'word the changelog does not use' \
    "$(grep -i 'unreleased\|e\.g\.\|pre-auth key\|Tailscale SaaS' <<< "$section" || true)"
exit "$status"
