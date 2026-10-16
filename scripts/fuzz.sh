#!/usr/bin/env bash
# Runs every Go fuzz target for a short, bounded time. Usage: scripts/fuzz.sh [seconds-per-target]
# Failing inputs are written to testdata/fuzz/ next to the test and become permanent regression seeds
# (commit them).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECS="${1:-30}"
run() { # module package target
  echo "== $2 $3 (${SECS}s)"
  (cd "$ROOT/$1" && go test -run '^$' -fuzz "^$3\$" -fuzztime "${SECS}s" "$2")
}
run pkg ./safenet FuzzBlocked
run pkg ./safenet FuzzParseHTTPTarget
run pkg ./safenet FuzzParseHostPort
run pkg ./checks FuzzNormalize
