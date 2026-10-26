#!/usr/bin/env bash
# Failure-injection drill (Step 17, docs/runbooks/database-outage.md).
#
# Against a RUNNING dev stack (API :8080, status page :8081, dev Postgres in Docker) this stops the database and
# checks the behaviour the runbooks promise, then brings it back and checks recovery WITHOUT restarting anything:
#   - the API process stays alive, /readyz reports the outage (503, no details), /healthz stays 200;
#   - authenticated requests fail cleanly (JSON error, no stack trace, no SQL text);
#   - the public status page keeps serving its last good copy (flagged stale) instead of an error;
#   - after the database returns, readiness recovers by itself and the API serves real data again.
# Never run this against anything but the dev stack: it stops the database container.
#
# Usage: bash scripts/chaos-drill.sh <status-page-slug>
set -uo pipefail
SLUG="${1:?usage: chaos-drill.sh <status-page-slug>   (a public page that already exists on the dev status service)}"
API="${API:-http://127.0.0.1:8080}"
SP="${SP:-http://127.0.0.1:8081}"
SP_HOST="${SP_HOST:-status.localhost:8081}"
PG="${PG_CONTAINER:-vel-dev-postgres-1}"
FAILED=0
ok()  { printf '  PASS  %s\n' "$*"; }
bad() { printf '  FAIL  %s\n' "$*"; FAILED=1; }
code() { curl -s -o /dev/null -m 8 -w '%{http_code}' "$@" 2>/dev/null || echo 000; }
wait_for() { # wait_for <seconds> <description> <command...>
  local n=$1 d=$2; shift 2
  for _ in $(seq 1 "$n"); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 1; done
  return 1
}

COOKIE_JAR="$(mktemp)"; trap 'rm -f "$COOKIE_JAR"; docker start "$PG" >/dev/null 2>&1 || true' EXIT

echo "== 0. baseline"
[ "$(code "$API/healthz")" = 200 ] && ok "API liveness" || bad "API is not up: start it first"
[ "$(code "$API/readyz")" = 200 ] && ok "API readiness" || bad "API is not ready"
[ "$(code -H "Host: $SP_HOST" "$SP/$SLUG")" = 200 ] && ok "status page /$SLUG serves" || bad "status page /$SLUG does not serve (create a public page with that slug first)"
# Warm the status page cache and a signed-in session (login before the outage; it needs the database).
curl -s -m 8 -o /dev/null -H "Host: $SP_HOST" "$SP/$SLUG"
LOGIN="$(curl -s -m 10 -c "$COOKIE_JAR" -H 'Content-Type: application/json' -H "Origin: ${ORIGIN:-http://localhost:3000}" -d "{\"email\":\"${DEMO_EMAIL:-demo@vel.test}\",\"password\":\"${DEMO_PASSWORD:-a perfectly fine passphrase 7}\"}" "$API/v1/auth/login")"
echo "$LOGIN" | grep -q '"status":"ok"' && ok "signed in before the outage" || bad "could not sign in (set DEMO_EMAIL / DEMO_PASSWORD / ORIGIN)"
SID="$(grep -o 'vel_sid[[:space:]]*[A-Za-z0-9_-]*' "$COOKIE_JAR" | awk '{print $2}' | tail -1)"

echo "== 1. stop the database"
docker stop "$PG" >/dev/null && ok "database container stopped"
wait_for 20 "readiness reports the outage" bash -c "[ \"\$(curl -s -o /dev/null -m 4 -w '%{http_code}' $API/readyz)\" = 503 ]" && ok "/readyz answers 503 while the database is down" || bad "/readyz did not report the outage"
BODY="$(curl -s -m 4 "$API/readyz")"
echo "$BODY" | grep -qiE 'postgres|sql|connection|refused|dial|pgx' && bad "readiness leaks details: $BODY" || ok "readiness answer has no internal details ($BODY)"
[ "$(code "$API/healthz")" = 200 ] && ok "/healthz still 200: the process is alive and would not be restarted needlessly" || bad "API process died or hung"
R="$(curl -s -m 12 -w '\n%{http_code}' -b "$COOKIE_JAR" "$API/v1/monitors")"
RC="$(echo "$R" | tail -1)"; RB="$(echo "$R" | head -n -1)"
{ [ "$RC" = 503 ] || [ "$RC" = 500 ] || [ "$RC" = 401 ]; } && ok "an authenticated request fails cleanly ($RC)" || bad "authenticated request during the outage returned $RC"
echo "$RB" | grep -qiE 'sqlstate|pgx|goroutine|\.go:[0-9]|dial tcp|connection refused|postgres' && bad "error body leaks internals: $RB" || ok "error body has no stack trace or SQL text"
SPC="$(code -H "Host: $SP_HOST" "$SP/$SLUG")"
[ "$SPC" = 200 ] && ok "the status page keeps serving its last good copy during the outage" || bad "status page returned $SPC during the outage"
curl -s -m 8 -D - -o /dev/null -H "Host: $SP_HOST" "$SP/$SLUG" | grep -qi '^warning:' && ok "…and marks it stale (Warning header)" || echo "  note  (copy still fresh: within the 15 s cache window, no Warning yet)"

echo "== 2. bring the database back"
docker start "$PG" >/dev/null && ok "database container started"
wait_for 90 "database accepts connections" docker exec "$PG" pg_isready -U vel_owner && ok "database is accepting connections again" || bad "database did not come back"
wait_for 60 "API readiness recovers" bash -c "[ \"\$(curl -s -o /dev/null -m 4 -w '%{http_code}' $API/readyz)\" = 200 ]" && ok "/readyz recovered on its own (no API restart)" || bad "readiness did not recover without a restart"
R="$(code -b "$COOKIE_JAR" "$API/v1/monitors")"
[ "$R" = 200 ] && ok "the existing session works again and serves real data" || bad "after recovery GET /v1/monitors returned $R"
[ "$(code -H "Host: $SP_HOST" "$SP/$SLUG")" = 200 ] && ok "status page fine after recovery" || bad "status page broken after recovery"

echo
if [ "$FAILED" -eq 0 ]; then echo "CHAOS DRILL PASSED"; else echo "CHAOS DRILL FAILED"; exit 1; fi
