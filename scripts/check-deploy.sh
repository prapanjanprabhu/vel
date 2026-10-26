#!/usr/bin/env bash
# Validates every deployment artifact without deploying anything (runs in CI and locally; needs Docker and Node).
#   - docker compose config for the core and worker stacks, with dummy values
#   - Caddyfile validated by Caddy itself, and its headers compared with web/security-headers.json
#   - Prometheus config and alert rules (promtool), Loki config, Alloy config, Grafana dashboard JSON
#   - every image in the compose files is pinned by digest (the digest-pinned third-party images)
# It does not start services. The images below are the same digests the compose files use.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export MSYS_NO_PATHCONV=1
winpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }
mixed() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }

CADDY=caddy@sha256:eb4d35b7452d1ab6171fbdbe8d9275b2301dad6dad92115d91e19fb9b24d510f
PROM=prom/prometheus@sha256:fa3302279710be2f21a8301ec17a8b4f2301fd829bd113839b3b6b02b6f191a2
LOKI=grafana/loki@sha256:0db216b630ae1f348a1584c67f3cead8b4c1fc839169a39501db664744158e28
ALLOY=grafana/alloy@sha256:89a5a320168387336b9ac3c850609c3ba7757eadd4ae5f1d819deb35e9854b18

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
sec="$tmp/secrets"; mkdir -p "$sec"
for f in api_dsn system_dsn statuspage_dsn pg_owner_password keyring csrf_key link_key gateway_cert gateway_key gateway_client_ca smtp_password stripe_secret_key stripe_webhook_secrets grafana_admin_password migrate_dsn; do echo x > "$sec/$f"; done
digest="$(printf 'a%.0s' $(seq 64))"
cp deploy/prod/env.example "$tmp/stack.env"
sed -i "s#^VEL_SECRETS_DIR=.*#VEL_SECRETS_DIR=$(mixed "$sec")#; s#REPLACE_WITH_DIGEST#$digest#" "$tmp/stack.env"

echo "== compose (core)"
docker compose --env-file "$(mixed "$tmp/stack.env")" -f deploy/prod/compose.yml config -q
echo "== compose (worker)"
VEL_WORKER_IMAGE="ghcr.io/o/vel-worker@sha256:$digest" VEL_GATEWAY_URL=https://10.8.0.1:8443 VEL_CERT_DIR="$(mixed "$tmp")" docker compose -f deploy/prod/worker.yml config -q
echo "== third-party images are pinned by digest"
if grep -nE '^\s+image:\s+[^$]*$' deploy/prod/compose.yml | grep -v '@sha256:'; then echo "an image in deploy/prod/compose.yml is not pinned by digest" >&2; exit 1; fi

echo "== Caddyfile"
docker run --rm -e VEL_APP_HOST=app.example.com -e VEL_STATUS_HOST=status.example.com -e VEL_ACME_EMAIL=ops@example.com \
  -v "$(winpath "$ROOT/deploy/caddy/Caddyfile"):/etc/caddy/Caddyfile:ro" "$CADDY" caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1 \
  || { echo "caddy validate failed" >&2; exit 1; }
node scripts/check-caddy-headers.mjs

echo "== Prometheus config and rules"
docker run --rm -v "$(winpath "$ROOT/deploy/observability"):/etc/prometheus:ro" --entrypoint promtool "$PROM" check config /etc/prometheus/prometheus.yml >/dev/null
echo "== Loki config"
docker run --rm -v "$(winpath "$ROOT/deploy/observability"):/c:ro" "$LOKI" -config.file=/c/loki.yml -verify-config
echo "== Alloy config"
docker run --rm -v "$(winpath "$ROOT/deploy/observability"):/c:ro" "$ALLOY" validate /c/config.alloy
echo "== Grafana dashboards parse"
for f in deploy/observability/grafana/dashboards/*.json; do node -e "JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'))" "$f"; done
echo "deployment artifacts are valid"
