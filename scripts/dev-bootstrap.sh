#!/usr/bin/env bash
# Idempotent local setup. Migrates the dev database, gives the application roles login passwords, creates the
# private CA with a gateway certificate and one worker certificate per region, and (re)writes
# deploy/compose/secrets/api.env. Everything lives under deploy/compose/secrets (gitignored). Nothing secret is
# printed.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECRETS="$ROOT/deploy/compose/secrets"
COMPOSE=(docker compose -f "$ROOT/deploy/compose/docker-compose.dev.yml")
bash "$ROOT/scripts/gen-dev-secrets.sh" >/dev/null
"${COMPOSE[@]}" up -d --wait postgres mailpit >/dev/null
umask 077

pw="$(cat "$SECRETS/pg_password")"
export VEL_MIGRATE_DSN="postgres://vel_owner:${pw}@127.0.0.1:5432/vel?sslmode=disable"
(cd "$ROOT/api" && go run ./cmd/migrate)

secret() { # name bytes-of-randomness  -> stable file, created once
  [ -f "$SECRETS/$1" ] || head -c "$2" /dev/urandom | od -An -tx1 | tr -d ' \n' > "$SECRETS/$1"
  cat "$SECRETS/$1"
}
rolepw() { [ -f "$SECRETS/$1" ] || head -c 24 /dev/urandom | base64 | tr -d '/+=\n' > "$SECRETS/$1"; cat "$SECRETS/$1"; }

api_pw="$(rolepw vel_api_password)"
sys_pw="$(rolepw vel_system_password)"
sp_pw="$(rolepw vel_statuspage_password)"
"${COMPOSE[@]}" exec -T postgres psql -q -U vel_owner -d vel -v ON_ERROR_STOP=1 \
  -c "ALTER ROLE vel_api LOGIN PASSWORD '${api_pw}'" -c "ALTER ROLE vel_system LOGIN PASSWORD '${sys_pw}'" -c "ALTER ROLE vel_statuspage LOGIN PASSWORD '${sp_pw}'"

# Private CA, gateway certificate, one worker per region (registered in the workers table).
PKI="$SECRETS/pki"
VELCA=(go run ./cmd/velca)
if [ ! -f "$PKI/ca/ca.crt" ]; then
  (cd "$ROOT/api" && "${VELCA[@]}" init -dir "$PKI/ca")
  (cd "$ROOT/api" && "${VELCA[@]}" issue-server -dir "$PKI/ca" -dns localhost -ip 127.0.0.1 -out "$PKI/gateway")
fi
for region in in eu us; do
  if [ ! -f "$PKI/worker-$region/worker.crt" ]; then
    (cd "$ROOT/api" && "${VELCA[@]}" issue-worker -dir "$PKI/ca" -region "$region" -name "dev-$region" -out "$PKI/worker-$region")
  fi
done

cat > "$SECRETS/api.env" <<ENV
VEL_API_DSN=postgres://vel_api:${api_pw}@127.0.0.1:5432/vel?sslmode=disable
VEL_SYSTEM_DSN=postgres://vel_system:${sys_pw}@127.0.0.1:5432/vel?sslmode=disable
VEL_BASE_ORIGIN=http://localhost:3000
VEL_INSECURE_COOKIES=1
VEL_KEYRING=k1:$(secret keyring_key 32)
VEL_KEYRING_ACTIVE=k1
VEL_CSRF_KEY=$(secret csrf_key 32)
VEL_GATEWAY_ADDR=127.0.0.1:8443
VEL_GATEWAY_CERT=$PKI/gateway/server.crt
VEL_GATEWAY_KEY=$PKI/gateway/server.key
VEL_GATEWAY_CLIENT_CA=$PKI/ca/ca.crt
VEL_SMTP_ADDR=127.0.0.1:1025
VEL_SMTP_FROM="Vel Alerts <alerts@vel.localhost>"
VEL_SMTP_TLS=none
VEL_LINK_KEY=$(secret link_key 32)
VEL_STATUSPAGE_HOST=status.localhost
ENV

cat > "$SECRETS/statuspage.env" <<ENV
VEL_STATUSPAGE_DSN=postgres://vel_statuspage:${sp_pw}@127.0.0.1:5432/vel?sslmode=disable
VEL_STATUSPAGE_HOST=status.localhost
VEL_STATUSPAGE_ADDR=127.0.0.1:8081
ENV
echo "ready: bash scripts/run-api-dev.sh, bash scripts/run-workers-dev.sh, bash scripts/run-statuspage-dev.sh (http://status.localhost:8081/<slug>)"
