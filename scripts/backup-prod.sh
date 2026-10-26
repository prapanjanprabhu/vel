#!/usr/bin/env bash
# Takes an encrypted backup of the production database and prunes old ones.
#
#   bash scripts/backup-prod.sh <stack.env> <age-public-key> <destination-dir>
#
# The dump is encrypted with the age PUBLIC key while it is being written, so no clear-text dump ever exists on the
# host and the private key (kept offline) is not needed here. The file is renamed into place only when pg_dump and the
# encryption both succeeded, so a half-written backup is never mistaken for a good one. Copy the destination off the
# host (docs/runbooks/backup-restore.md). Retention: the newest 7 daily files, the newest per week for 4 weeks and
# the newest per month for 12 months; override with VEL_KEEP_DAILY / VEL_KEEP_WEEKLY / VEL_KEEP_MONTHLY.
set -euo pipefail
ENVFILE="${1:?usage: backup-prod.sh <stack.env> <age-public-key> <destination-dir>}"
RECIPIENT="${2:?usage: backup-prod.sh <stack.env> <age-public-key> <destination-dir>}"
DEST="${3:?usage: backup-prod.sh <stack.env> <age-public-key> <destination-dir>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEEP_D="${VEL_KEEP_DAILY:-7}"; KEEP_W="${VEL_KEEP_WEEKLY:-4}"; KEEP_M="${VEL_KEEP_MONTHLY:-12}"
case "$RECIPIENT" in age1*) ;; *) echo "the recipient must be an age public key (age1...)" >&2; exit 2;; esac
command -v age >/dev/null || { echo "age is required" >&2; exit 2; }
mkdir -p "$DEST"; chmod 0700 "$DEST"
umask 077

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
final="$DEST/vel-$stamp.dump.age"; tmp="$final.partial"
trap 'rm -f "$tmp"' EXIT
docker compose --env-file "$ENVFILE" -f "$ROOT/deploy/prod/compose.yml" exec -T postgres \
  pg_dump -U vel_owner -d vel --format=custom | age -r "$RECIPIENT" > "$tmp"
# pipefail makes a failed pg_dump fail the script; an empty file would still be wrong, so check the size as well.
[ "$(wc -c < "$tmp")" -gt 1024 ] || { echo "backup is suspiciously small; keeping nothing" >&2; exit 1; }
mv "$tmp" "$final"; trap - EXIT
echo "backup written: $final ($(wc -c < "$final") bytes)"

# ---- retention -------------------------------------------------------------------------------------------------
mapfile -t files < <(ls -1 "$DEST"/vel-*.dump.age 2>/dev/null | sort -r)   # newest first (names sort by time)
declare -A keep=(); declare -A week=(); declare -A month=()
i=0
for f in "${files[@]}"; do
  b="$(basename "$f")"; d="${b#vel-}"; day="${d:0:8}"
  wk="$(date -u -d "${day:0:4}-${day:4:2}-${day:6:2}" +%G-%V 2>/dev/null || echo "$day")"; mo="${day:0:6}"
  i=$((i+1))
  if [ "$i" -le "$KEEP_D" ]; then keep[$f]=1; fi
  if [ -z "${week[$wk]:-}" ] && [ "${#week[@]}" -lt "$KEEP_W" ]; then week[$wk]=1; keep[$f]=1; fi
  if [ -z "${month[$mo]:-}" ] && [ "${#month[@]}" -lt "$KEEP_M" ]; then month[$mo]=1; keep[$f]=1; fi
done
removed=0
for f in "${files[@]}"; do [ -n "${keep[$f]:-}" ] || { rm -f "$f"; removed=$((removed+1)); }; done
echo "kept $((${#files[@]} - removed)) backups, removed $removed"
