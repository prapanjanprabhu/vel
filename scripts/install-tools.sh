#!/usr/bin/env bash
# Installs pinned, free/open-source dev and security tools into .tools/bin.
# Versions verified against the Go module proxy on 2026-10-16.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export GOBIN="$ROOT/.tools/bin"
mkdir -p "$GOBIN"
go install golang.org/x/vuln/cmd/govulncheck@v1.9.0
go install honnef.co/go/tools/cmd/staticcheck@v0.8.2
go install github.com/securego/gosec/v2/cmd/gosec@v2.29.0
go install github.com/zricethezav/gitleaks/v8@v8.30.1
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.7.0
echo "Installed to $GOBIN"
echo "Python tools (optional locally, always in CI): pip install semgrep==1.181.0 pre-commit==4.7.0"
