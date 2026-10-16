#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bad="$(cd "$ROOT" && gofmt -l $(git ls-files '*.go' 2>/dev/null || find . -name '*.go' -not -path './.tools/*'))"
if [ -n "$bad" ]; then
  echo "gofmt needed on:" >&2
  echo "$bad" >&2
  exit 1
fi
