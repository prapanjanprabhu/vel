#!/usr/bin/env bash
# Runs three local workers (in, eu, us), each with its own certificate, against the dev gateway.
# Stop with Ctrl-C. Requires scripts/dev-bootstrap.sh and a running API (scripts/run-api-dev.sh).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PKI="$ROOT/deploy/compose/secrets/pki"
(cd "$ROOT/worker" && go build -o "$ROOT/.tools/bin/vel-worker" ./cmd/worker)
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' EXIT INT TERM
for region in in eu us; do
  VEL_GATEWAY_URL=https://localhost:8443 \
  VEL_WORKER_CERT="$PKI/worker-$region/worker.crt" \
  VEL_WORKER_KEY="$PKI/worker-$region/worker.key" \
  VEL_GATEWAY_CA="$PKI/ca/ca.crt" \
  "$ROOT/.tools/bin/vel-worker" 2>&1 | sed "s/^/[$region] /" &
  pids+=($!)
done
wait
