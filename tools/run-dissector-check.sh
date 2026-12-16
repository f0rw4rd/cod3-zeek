#!/usr/bin/env bash
# Dissector cross-check: the Lua dissector vs the analyzer over every trace.
# Stages the capture corpus (see run-checks.sh) then runs the comparison.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CAPTURES="${CAPTURES_DIR:-$ROOT/../cod3-captures/testing/Traces}"
[ -d "$CAPTURES" ] || { echo "capture repo not found at $CAPTURES (set CAPTURES_DIR to a testing/Traces tree)" >&2; exit 2; }
rm -rf "$ROOT/testing/Traces"
mkdir -p "$ROOT/testing/Traces"
cp -r "$CAPTURES/." "$ROOT/testing/Traces/"
# the checker shells out to docker itself (zeek pass), so it runs on the host
HOST_PY="${HOST_PY:-python3}"
"$HOST_PY" tools/check_dissector.py "$@"
