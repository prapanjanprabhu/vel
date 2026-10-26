#!/usr/bin/env bash
# Decrypts the sops file into a tmpfs directory, one file per secret, for docker compose `file:` secrets.
#
#   SOPS_AGE_KEY_FILE=/root/.config/sops/age/keys.txt \
#     bash scripts/secrets-materialize.sh /etc/vel/secrets.enc.yaml /run/vel-secrets
#
# Run it as root on the server at boot and after editing the secrets. The target must be a tmpfs (the script checks)
# so decrypted values never reach the disk; it is created 0711 so other users cannot list it, and each file is 0444
# because the containers run as non-root users and Docker bind-mounts the file as is. Existing files are replaced.
# Nothing secret is printed.
set -euo pipefail
SRC="${1:?usage: secrets-materialize.sh <secrets.enc.yaml> <target-dir>}"
DST="${2:?usage: secrets-materialize.sh <secrets.enc.yaml> <target-dir>}"
REQUIRE_TMPFS="${VEL_REQUIRE_TMPFS:-1}"
command -v sops >/dev/null || { echo "sops is required" >&2; exit 2; }
[ -f "$SRC" ] || { echo "$SRC not found" >&2; exit 2; }

if [ "$REQUIRE_TMPFS" = "1" ]; then
  fstype="$(stat -f -c %T "$DST" 2>/dev/null || true)"
  case "$fstype" in tmpfs|ramfs) ;; *) echo "$DST must be a tmpfs (mount -t tmpfs -o size=1m,mode=0711 tmpfs $DST); found '${fstype:-missing}'" >&2; exit 2;; esac
fi
mkdir -p "$DST"; chmod 0711 "$DST"

# Names that must be non-empty for the stack to start, and names that may be empty (features that are switched off).
required="pg_owner_password migrate_dsn api_dsn system_dsn statuspage_dsn keyring csrf_key link_key grafana_admin_password gateway_cert gateway_key gateway_client_ca"
optional="smtp_password stripe_secret_key stripe_webhook_secrets"
umask 077
for name in $required $optional; do
  tmp="$DST/.$name.new"
  if ! sops --decrypt --extract "[\"$name\"]" "$SRC" > "$tmp" 2>/dev/null; then
    rm -f "$tmp"; echo "secret '$name' is missing from $SRC" >&2; exit 1
  fi
  case " $required " in *" $name "*) [ -s "$tmp" ] || { rm -f "$tmp"; echo "secret '$name' is empty: fill it in with sops" >&2; exit 1; };; esac
  chmod 0444 "$tmp"; mv "$tmp" "$DST/$name"
done
echo "materialized $(echo $required $optional | wc -w) secrets into $DST"
