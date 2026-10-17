#!/usr/bin/env bash
# Runs Go quality and security checks across every module.
# Usage: scripts/check.sh [fmt|vet|test|lint|sec|all]   (default: all)
# Works in Git Bash on Windows, Linux and macOS. Tools are expected in
# .tools/bin (scripts/install-tools.sh) or on PATH.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$ROOT/.tools/bin:$PATH"
MODULES=(pkg migrations api worker agent statuspage)
cmd="${1:-all}"

each() { for m in "${MODULES[@]}"; do echo "--> $m: $*"; (cd "$ROOT/$m" && "$@"); done; }

do_fmt()  { bash "$ROOT/scripts/gofmt-check.sh"; }
do_vet()  { each go vet ./...; }
do_test() {
  # -race needs cgo (Linux CI); fall back gracefully on machines without a C compiler.
  if [ "$(go env CGO_ENABLED)" = "1" ]; then each go test -race -count=1 ./...; else each go test -count=1 ./...; fi
}
do_lint() { each staticcheck ./...; (cd "$ROOT" && for m in "${MODULES[@]}"; do (cd "$m" && golangci-lint run --config "$ROOT/.golangci.yml" ./...); done); }
do_sec()  { each gosec -quiet ./...; each govulncheck ./...; (cd "$ROOT" && gitleaks detect --no-banner --redact --config .gitleaks.toml)
  # History is clean; also scan what is about to be committed (new files are invisible to the history scan).
  if [ -d "$ROOT/.git" ] && ! (cd "$ROOT" && git diff --cached --quiet); then
    (cd "$ROOT" && gitleaks git --staged --no-banner --redact --config .gitleaks.toml)
  fi
}

case "$cmd" in
  fmt) do_fmt ;; vet) do_vet ;; test) do_test ;; lint) do_lint ;; sec) do_sec ;;
  all) do_fmt; do_vet; do_test; do_lint; do_sec ;;
  *) echo "unknown command: $cmd" >&2; exit 2 ;;
esac
