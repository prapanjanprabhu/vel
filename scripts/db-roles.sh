#!/usr/bin/env bash
# Gives the application database roles their login passwords (the migrations create the roles without a password).
# Passwords come from the encrypted secrets file and are piped to psql on stdin, so they never appear in a process
# list, a shell history or a log. Safe to repeat; run it after every migration run and after rotating the passwords.
#
#   bash scripts/db-roles.sh <secrets.enc.yaml> <stack.env>
set -euo pipefail
SRC="${1:?usage: db-roles.sh <secrets.enc.yaml> <stack.env>}"
ENVFILE="${2:?usage: db-roles.sh <secrets.enc.yaml> <stack.env>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
sops --decrypt --extract '["role_passwords"]' "$SRC" | while read -r role pw; do
  [ -n "$role" ] || continue
  case "$role" in vel_api|vel_system|vel_statuspage) ;; *) echo "unexpected role name in the secrets file" >&2; exit 1;; esac
  case "$pw" in ""|*[!A-Za-z0-9]*) echo "the password for $role must be letters and digits only" >&2; exit 1;; esac
  printf "ALTER ROLE %s LOGIN PASSWORD '%s';\n" "$role" "$pw"
done | docker compose --env-file "$ENVFILE" -f "$ROOT/deploy/prod/compose.yml" exec -T postgres psql -q -U vel_owner -d vel -v ON_ERROR_STOP=1
echo "database role passwords set"
