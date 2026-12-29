#!/usr/bin/env bash
# A parent can signal its child as soon as fork() returns, and a child whose parent exits at once keeps its rights.
# Needs an installed Darling and tests/kill-after-fork.c built for Darling.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> [ROUNDS=<n>] tests/kill-after-fork.sh
set -uo pipefail
: "${PROGRAM:?PROGRAM: tests/kill-after-fork.c built for Darling, a path inside the prefix}"
export DPREFIX=${DPREFIX:-$HOME/.darling}

out=$(timeout 150 darling shell "$PROGRAM" "${ROUNDS:-100}" </dev/null 2>&1)
status=$?
line=$(grep '^kill-after-fork rounds ' <<<"$out")
if [[ $status != 0 || -z $line ]]; then
    echo "FAIL: ${line:-$out}"
    exit 1
fi
echo "PASS: $line"
