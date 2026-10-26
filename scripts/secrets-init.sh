#!/usr/bin/env bash
# Creates the production secrets file, encrypted with sops + age. Nothing is written in clear text and nothing secret
# is printed: the YAML is built in memory and piped straight into sops.
#
#   bash scripts/secrets-init.sh <age-public-key> <output.enc.yaml>
#
# Run it on a trusted machine (not the server). The age PRIVATE key stays offline and on the server's root-only key
# file; only the public key (age1...) is needed here. Afterwards fill in the values only you can know:
#   sops <output.enc.yaml>        # opens $EDITOR on the decrypted values; saves re-encrypted
# (gateway_cert, gateway_key, gateway_client_ca from `velca`; smtp_password; the two Stripe values if you bill).
set -euo pipefail
RECIPIENT="${1:?usage: secrets-init.sh <age-public-key> <output.enc.yaml>}"
OUT="${2:?usage: secrets-init.sh <age-public-key> <output.enc.yaml>}"
case "$RECIPIENT" in age1*) ;; *) echo "the recipient must be an age public key (age1...), not a private key" >&2; exit 2;; esac
[ ! -e "$OUT" ] || { echo "$OUT already exists; refusing to overwrite (use sops to edit it)" >&2; exit 2; }
command -v sops >/dev/null || { echo "sops is required (https://github.com/getsops/sops)" >&2; exit 2; }

rand() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }          # hex, 2 characters per byte
pw() { head -c 48 /dev/urandom | base64 | tr -d '/+=\n' | head -c 40; }    # letters and digits only: safe inside a DSN

api_pw="$(pw)"; sys_pw="$(pw)"; sp_pw="$(pw)"; owner_pw="$(pw)"; grafana_pw="$(pw)"
umask 077
{
  echo "# Vel production secrets. Edit with: sops <this file>. Names are the file names under VEL_SECRETS_DIR."
  echo "pg_owner_password: ${owner_pw}"
  echo "migrate_dsn: postgres://vel_owner:${owner_pw}@postgres:5432/vel?sslmode=disable"
  echo "api_dsn: postgres://vel_api:${api_pw}@postgres:5432/vel?sslmode=disable"
  echo "system_dsn: postgres://vel_system:${sys_pw}@postgres:5432/vel?sslmode=disable"
  echo "statuspage_dsn: postgres://vel_statuspage:${sp_pw}@postgres:5432/vel?sslmode=disable"
  echo "role_passwords: |"
  echo "  vel_api ${api_pw}"
  echo "  vel_system ${sys_pw}"
  echo "  vel_statuspage ${sp_pw}"
  echo "keyring: k1:$(rand 32)"
  echo "csrf_key: $(rand 32)"
  echo "link_key: $(rand 32)"
  echo "grafana_admin_password: ${grafana_pw}"
  echo "# Fill these in with: sops ${OUT}"
  echo "gateway_cert: \"\""
  echo "gateway_key: \"\""
  echo "gateway_client_ca: \"\""
  echo "smtp_password: \"\""
  echo "stripe_secret_key: \"\""
  echo "stripe_webhook_secrets: \"\""
} | sops encrypt --age "$RECIPIENT" --input-type yaml --output-type yaml --filename-override "$OUT" > "$OUT.tmp"
mv "$OUT.tmp" "$OUT"
echo "created $OUT (encrypted for $RECIPIENT). Fill in the empty values with: sops $OUT"
