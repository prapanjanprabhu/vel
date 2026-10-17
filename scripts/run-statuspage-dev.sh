#!/usr/bin/env bash
# Runs the public status page service locally as the read-only role (after scripts/dev-bootstrap.sh).
# Pages are served at http://status.localhost:8081/<slug> (browsers resolve *.localhost to loopback).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
set -a; . "$ROOT/deploy/compose/secrets/statuspage.env"; set +a
cd "$ROOT/statuspage" && go run ./cmd/statuspage
