# Vel

Security-first reliability platform: uptime monitoring, status pages, incident management, server metrics, synthetic checks, security watch and safe auto-heal. See `docs/` for the threat model, architecture, data model and ADRs.

## Prerequisites
Go (version pinned in `go.work`), Docker, Git Bash (Windows) or any POSIX shell, Python 3.12 (for pre-commit/semgrep).

## Quick start
```bash
bash scripts/install-tools.sh     # pinned linters/scanners into .tools/bin
bash scripts/check.sh all         # fmt, vet, test, lint, gosec, govulncheck, gitleaks
bash scripts/gen-dev-secrets.sh   # local-only Postgres password (gitignored)
docker compose -f deploy/compose/docker-compose.dev.yml up -d   # Postgres + Mailpit
bash scripts/test-db.sh           # DB-backed tests: RLS isolation, audit chain, migrations
cd api && go run ./cmd/api        # http://127.0.0.1:8080/healthz
```
With GNU make installed, `make check`, `make up`, `make semgrep` wrap the same scripts.

## Layout
`pkg/` shared Go module (safenet, httpsec, buildinfo) used by api, worker, agent and statuspage. Other directories are described in `docs/repo-tree.md`.

## Rules enforced in CI
- Pinned GitHub Actions (commit SHAs), base images (digests), tool versions.
- gofmt, go vet, staticcheck, golangci-lint (forbids the default HTTP client and raw dialing), gosec, govulncheck, Semgrep (`semgrep/vel.yml`), Gitleaks, Trivy, OSV-Scanner, Syft SBOM.
- Releases: images signed with cosign (keyless) plus SBOM attestation.
