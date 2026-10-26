#!/usr/bin/env bash
# Backup and restore drill (Step 17, docs/runbooks/backup-restore.md).
#
# Proves, end to end and without touching production data, that a backup:
#   1. can be taken and encrypted with age (an ephemeral key is generated for the drill),
#   2. can be decrypted and restored into a scratch database,
#   3. restores the same data (row counts of every table) and the same protections (RLS on every tenant table,
#      forced RLS, grants of the application roles),
#   4. still verifies: every tenant's audit hash chain is re-checked offline with `velaudit`, which is the
#      property that makes a restored database trustworthy.
# It reports how long the restore took (the measured recovery time for this data size).
#
# Usage: bash scripts/backup-drill.sh            (dev Compose database; needs docker, go)
# Environment: PG_CONTAINER (default vel-dev-postgres-1), PG_USER (default vel_owner), PG_DB (default vel)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PG_CONTAINER="${PG_CONTAINER:-vel-dev-postgres-1}"
PG_USER="${PG_USER:-vel_owner}"
PG_DB="${PG_DB:-vel}"
SCRATCH_DB="vel_drill_$(date +%s)"
WORK="$(mktemp -d)"
FAILED=0

cleanup() {
  docker exec "$PG_CONTAINER" psql -U "$PG_USER" -d postgres -qc "DROP DATABASE IF EXISTS $SCRATCH_DB" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

say()  { printf '\n== %s\n' "$*"; }
ok()   { printf '  PASS  %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; FAILED=1; }
psql_src() { docker exec "$PG_CONTAINER" psql -U "$PG_USER" -d "$PG_DB" -At "$@"; }
psql_dst() { docker exec "$PG_CONTAINER" psql -U "$PG_USER" -d "$SCRATCH_DB" -At "$@"; }

# ---- tools ------------------------------------------------------------------------------------------------
mkdir -p "$ROOT/.tools/bin"
export PATH="$ROOT/.tools/bin:$PATH"
if ! command -v age >/dev/null 2>&1; then
  say "installing age (filippo.io/age v1.2.1, pinned)"
  GOBIN="$ROOT/.tools/bin" go install filippo.io/age/cmd/...@v1.2.1
fi
(cd "$ROOT/api" && go build -o "$ROOT/.tools/bin/velaudit" ./cmd/velaudit)

# ---- 1. back up and encrypt --------------------------------------------------------------------------------
say "1. back up and encrypt"
age-keygen -o "$WORK/key.txt" 2>"$WORK/keygen.log"
RECIPIENT="$(sed -n 's/^# public key: //p' "$WORK/key.txt")"
START="$(date +%s)"
docker exec "$PG_CONTAINER" pg_dump -U "$PG_USER" -d "$PG_DB" -Fc | age -r "$RECIPIENT" > "$WORK/backup.dump.age"
BYTES="$(wc -c < "$WORK/backup.dump.age" | tr -d ' ')"
[ "$BYTES" -gt 1000 ] && ok "encrypted backup written ($BYTES bytes)" || bad "backup is suspiciously small ($BYTES bytes)"
if head -c 64 "$WORK/backup.dump.age" | grep -aq "PGDMP"; then bad "the backup file is not encrypted"; else ok "the backup file is encrypted (no PGDMP header)"; fi
echo "  backup took $(( $(date +%s) - START ))s"

# ---- 2. restore into a scratch database --------------------------------------------------------------------
say "2. decrypt and restore into a scratch database"
START="$(date +%s)"
docker exec "$PG_CONTAINER" psql -U "$PG_USER" -d postgres -qc "CREATE DATABASE $SCRATCH_DB"
age -d -i "$WORK/key.txt" < "$WORK/backup.dump.age" | docker exec -i "$PG_CONTAINER" pg_restore -U "$PG_USER" -d "$SCRATCH_DB" --exit-on-error 2>"$WORK/restore.log" \
  && ok "restore finished without errors" || { bad "restore reported errors"; tail -5 "$WORK/restore.log"; }
RESTORE_SECONDS=$(( $(date +%s) - START ))
echo "  decrypt + restore took ${RESTORE_SECONDS}s"

# ---- 3. same data, same protections ------------------------------------------------------------------------
say "3. compare the restored database with the source"
TABLES="$(psql_src -c "SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename !~ '_p[0-9]{8}\$' ORDER BY 1")"
DIFFS=0
CHECKED=0
for t in $TABLES; do
  a="$(psql_src -c "SELECT count(*) FROM $t")"
  b="$(psql_dst -c "SELECT count(*) FROM $t" 2>/dev/null || echo missing)"
  CHECKED=$((CHECKED + 1))
  if [ "$a" != "$b" ]; then bad "$t: source $a rows, restored $b"; DIFFS=$((DIFFS + 1)); fi
done
[ "$DIFFS" -eq 0 ] && ok "row counts match in all $CHECKED tables"

q_rls="SELECT count(*) FILTER (WHERE relrowsecurity), count(*) FILTER (WHERE relforcerowsecurity), count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r','p') AND NOT relispartition"
[ "$(psql_src -c "$q_rls")" = "$(psql_dst -c "$q_rls")" ] && ok "row-level security flags are identical ($(psql_dst -c "$q_rls"))" || bad "row-level security flags differ after restore"
q_grants="SELECT md5(string_agg(grantee || ':' || table_name || ':' || privilege_type, ',' ORDER BY grantee, table_name, privilege_type)) FROM information_schema.role_table_grants WHERE table_schema = 'public' AND grantee LIKE 'vel_%' AND table_name !~ '_p[0-9]{8}\$'"
[ "$(psql_src -c "$q_grants")" = "$(psql_dst -c "$q_grants")" ] && ok "table grants of the application roles are identical" || bad "grants differ after restore"
q_mig="SELECT count(*) || ':' || max(version) FROM schema_migrations"
[ "$(psql_src -c "$q_mig")" = "$(psql_dst -c "$q_mig")" ] && ok "migration state is identical ($(psql_dst -c "$q_mig"))" || bad "migration state differs"

# ---- 4. the audit chains still verify ----------------------------------------------------------------------
say "4. verify every tenant's audit chain in the restored database, offline"
TENANTS="$(psql_dst -c "SELECT DISTINCT tenant_id FROM audit_log ORDER BY 1")"
N=0; BROKEN=0
for t in $TENANTS; do
  psql_dst -c "SELECT json_build_object('tenant_id', tenant_id, 'seq', seq, 'at', to_char(at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), 'actor_kind', actor_kind, 'actor_id', actor_id, 'action', action, 'resource', resource, 'payload_b64', replace(encode(payload_enc, 'base64'), E'\n', ''), 'prev_hash', encode(prev_hash, 'hex'), 'entry_hash', encode(entry_hash, 'hex')) FROM audit_log WHERE tenant_id = '$t' ORDER BY seq" > "$WORK/chain.ndjson"
  N=$((N + 1))
  if velaudit chain -tenant "$t" "$WORK/chain.ndjson" >"$WORK/velaudit.out" 2>&1; then :; else BROKEN=$((BROKEN + 1)); bad "chain of $t does not verify: $(tail -1 "$WORK/velaudit.out")"; fi
done
[ "$N" -gt 0 ] && [ "$BROKEN" -eq 0 ] && ok "all $N audit chains verify"
[ "$N" -eq 0 ] && bad "no audit chains found to verify (is the database empty?)"

# ---- 5. a tampered copy must NOT verify (the check itself works) --------------------------------------------
say "5. sanity check: a tampered chain is detected"
FIRST="$(echo "$TENANTS" | head -1)"
if [ -n "$FIRST" ]; then
  psql_dst -c "SELECT json_build_object('tenant_id', tenant_id, 'seq', seq, 'at', to_char(at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), 'actor_kind', actor_kind, 'actor_id', actor_id, 'action', action, 'resource', resource, 'payload_b64', replace(encode(payload_enc, 'base64'), E'\n', ''), 'prev_hash', encode(prev_hash, 'hex'), 'entry_hash', encode(entry_hash, 'hex')) FROM audit_log WHERE tenant_id = '$FIRST' ORDER BY seq" | sed '1s/"action" *: *"[^"]*"/"action":"forged.action"/' > "$WORK/tampered.ndjson"
  if velaudit chain -tenant "$FIRST" "$WORK/tampered.ndjson" >/dev/null 2>&1; then bad "a tampered chain verified"; else ok "a rewritten entry is detected"; fi
fi

say "result"
echo "  recovery time for this data set: ${RESTORE_SECONDS}s (decrypt + restore); backup size ${BYTES} bytes"
if [ "$FAILED" -eq 0 ]; then echo "  BACKUP DRILL PASSED"; else echo "  BACKUP DRILL FAILED"; exit 1; fi
