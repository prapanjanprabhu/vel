#!/usr/bin/env bash
# Runs the API locally against the dev database (after scripts/dev-bootstrap.sh).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
set -a; . "$ROOT/deploy/compose/secrets/api.env"; set +a
cd "$ROOT/api" && go run ./cmd/api
