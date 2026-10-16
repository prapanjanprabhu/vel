#!/usr/bin/env bash
# One-time local setup: migrate the dev database, give the application roles login passwords, and write
# deploy/compose/secrets/api.env (gitignored) with everything the API needs. Nothing secret is printed.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECRETS="$ROOT/deploy/compose/secrets"
bash "$ROOT/scripts/gen-dev-secrets.sh" >/dev/null
docker compose -f "$ROOT/deploy/compose/docker-compose.dev.yml" up -d --wait postgres >/dev/null
umask 077
pw="$(cat "$SECRETS/pg_password")"
OWNER_DSN="postgres://vel_owner:${pw}@127.0.0.1:5432/vel?sslmode=disable"

(cd "$ROOT/api" && VEL_MIGRATE_DSN="$OWNER_DSN" go run ./cmd/migrate)

rand_hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
[ -f "$SECRETS/vel_api_password" ] || head -c 24 /dev/urandom | base64 | tr -d '/+=\n' > "$SECRETS/vel_api_password"
api_pw="$(cat "$SECRETS/vel_api_password")"
docker compose -f "$ROOT/deploy/compose/docker-compose.dev.yml" exec -T postgres \
  psql -q -U vel_owner -d vel -v ON_ERROR_STOP=1 -c "ALTER ROLE vel_api LOGIN PASSWORD '${api_pw}'"

if [ ! -f "$SECRETS/api.env" ]; then
  cat > "$SECRETS/api.env" <<ENV
VEL_API_DSN=postgres://vel_api:${api_pw}@127.0.0.1:5432/vel?sslmode=disable
VEL_BASE_ORIGIN=http://localhost:3000
VEL_INSECURE_COOKIES=1
VEL_KEYRING=k1:$(rand_hex 32)
VEL_KEYRING_ACTIVE=k1
VEL_CSRF_KEY=$(rand_hex 32)
ENV
fi
echo "ready: run  bash scripts/run-api-dev.sh"
