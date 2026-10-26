#!/usr/bin/env bash
# Deploys (or updates) the core host. Idempotent. Stops at the first problem; never prints a secret.
#
#   bash scripts/deploy-core.sh /etc/vel/stack.env /etc/vel/secrets.enc.yaml
#
# Steps: check that every image is pinned by digest (and, when VEL_COSIGN_IDENTITY_REGEXP is set, signed by the release
# workflow) -> pull -> start the database -> migrate -> set role passwords -> start everything -> smoke-test through
# the public front door. Secrets must already be materialized (scripts/secrets-materialize.sh).
set -euo pipefail
ENVFILE="${1:?usage: deploy-core.sh <stack.env> <secrets.enc.yaml>}"
SECRETS_ENC="${2:?usage: deploy-core.sh <stack.env> <secrets.enc.yaml>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE=(docker compose --env-file "$ENVFILE" -f "$ROOT/deploy/prod/compose.yml")
set -a; . "$ENVFILE"; set +a

for v in VEL_EDGE_IMAGE VEL_API_IMAGE VEL_STATUSPAGE_IMAGE VEL_MIGRATE_IMAGE; do
  img="${!v:?$v is not set in $ENVFILE}"
  [[ "$img" =~ @sha256:[0-9a-f]{64}$ ]] || { echo "$v must be pinned by digest (name@sha256:...), got a tag or nothing" >&2; exit 1; }
  if [ -n "${VEL_COSIGN_IDENTITY_REGEXP:-}" ]; then
    cosign verify "$img" --certificate-identity-regexp "$VEL_COSIGN_IDENTITY_REGEXP" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null
    echo "signature ok: $v"
  fi
done
[ -s "${VEL_SECRETS_DIR:?}/api_dsn" ] || { echo "secrets are not materialized in $VEL_SECRETS_DIR" >&2; exit 1; }

echo "pulling images"; "${COMPOSE[@]}" pull --quiet
echo "starting the database"; "${COMPOSE[@]}" up -d --wait postgres

echo "running migrations"
docker run --rm --network vel_core --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 65532:65532 \
  -v "$VEL_SECRETS_DIR/migrate_dsn:/run/secrets/migrate_dsn:ro" -e VEL_MIGRATE_DSN_FILE=/run/secrets/migrate_dsn \
  "$VEL_MIGRATE_IMAGE"
bash "$ROOT/scripts/db-roles.sh" "$SECRETS_ENC" "$ENVFILE"

echo "starting the stack"; "${COMPOSE[@]}" up -d --wait --remove-orphans

echo "smoke test"
curl_args=(-fsS --max-time 10)
[ -z "${VEL_SMOKE_RESOLVE:-}" ] || curl_args+=(--resolve "$VEL_SMOKE_RESOLVE")   # for rehearsals: host:443:127.0.0.1
[ -z "${VEL_SMOKE_INSECURE:-}" ] || curl_args+=(-k)                               # rehearsal with a local CA only
curl "${curl_args[@]}" "https://${VEL_APP_HOST}/readyz" | grep -q '"ready"'
curl "${curl_args[@]}" -o /dev/null "https://${VEL_APP_HOST}/login"
curl "${curl_args[@]}" -o /dev/null "https://${VEL_STATUS_HOST}/healthz"
echo "deployed: $(${COMPOSE[@]} images --format '{{.Service}} {{.Tag}}' 2>/dev/null | tr '\n' ';')"
