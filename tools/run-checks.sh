#!/usr/bin/env bash
# Run the notice check against the trace corpus (a separate checkout).
#
#   tools/run-checks.sh [checker globs...]
#
# Traces live in the sibling capture repo (never in this one); they are
# copied into an ignored testing/ dir so the container sees them at /src.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CAPTURES="${CAPTURES_DIR:-$ROOT/../cod3-captures/testing/Traces}"
[ -d "$CAPTURES" ] || { echo "capture repo not found at $CAPTURES (set CAPTURES_DIR to a testing/Traces tree)" >&2; exit 2; }
rm -rf "$ROOT/testing/Traces"
mkdir -p "$ROOT/testing/Traces"
cp -r "$CAPTURES/." "$ROOT/testing/Traces/"
tools/run-zeek.sh python3 tools/check_expected.py "$@"
