#!/usr/bin/env bash
# Runs the database-backed tests against the dev Compose Postgres.
# Usage: [VEL_TEST_MODULE=statuspage] scripts/test-db.sh [go test args...]   e.g. scripts/test-db.sh ./internal/isolation -run Audit -v
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bash "$ROOT/scripts/gen-dev-secrets.sh" >/dev/null
docker compose -f "$ROOT/deploy/compose/docker-compose.dev.yml" up -d --wait postgres >/dev/null
pw="$(cat "$ROOT/deploy/compose/secrets/pg_password")"
export VEL_TEST_ADMIN_DSN="postgres://vel_owner:${pw}@127.0.0.1:5432/vel?sslmode=disable"
export VEL_REQUIRE_DB=1
cd "$ROOT/${VEL_TEST_MODULE:-api}"
if [ "$#" -eq 0 ]; then set -- ./...; fi
go test -count=1 "$@"
