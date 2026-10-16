#!/usr/bin/env bash
# Generates local-only dev secrets. Files are gitignored; never reuse in production.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dir="$ROOT/deploy/compose/secrets"
mkdir -p "$dir"
umask 077
if [ ! -f "$dir/pg_password" ]; then
  head -c 32 /dev/urandom | base64 | tr -d '/+=\n' > "$dir/pg_password"
  echo "created $dir/pg_password"
else
  echo "$dir/pg_password already exists; leaving it alone"
fi
