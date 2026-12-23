# Vel

Security-first reliability platform: external uptime monitoring, status pages, incident management and on-call, synthetic browser checks, and domain and website security watch. Vel runs checks from outside and installs nothing on customer servers (see `docs/adr/0023-product-boundary-healer.md`). See `docs/` for the threat model, architecture, data model and ADRs.

## Prerequisites
Go (version pinned in `go.work`), Docker, Git Bash (Windows) or any POSIX shell, Python 3.12 (for pre-commit/semgrep).

## Quick start
```bash
bash scripts/install-tools.sh     # pinned linters/scanners into .tools/bin
bash scripts/check.sh all         # fmt, vet, test, lint, gosec, govulncheck, gitleaks
bash scripts/gen-dev-secrets.sh   # local-only Postgres password (gitignored)
docker compose -f deploy/compose/docker-compose.dev.yml up -d   # Postgres + Mailpit
bash scripts/test-db.sh           # DB-backed tests: RLS isolation, audit chain, migrations
bash scripts/dev-bootstrap.sh      # migrate + role passwords + local api.env (gitignored)
bash scripts/run-api-dev.sh        # API on http://127.0.0.1:8080 (see docs/auth-api.md)
```
With GNU make installed, `make check`, `make up`, `make semgrep` wrap the same scripts.

## Layout
`pkg/` shared Go module (safenet, httpsec, buildinfo) used by api, worker and statuspage. Other directories are described in `docs/repo-tree.md`.

## Rules enforced in CI
- Pinned GitHub Actions (commit SHAs), base images (digests), tool versions.
- gofmt, go vet, staticcheck, golangci-lint (forbids the default HTTP client and raw dialing), gosec, govulncheck, Semgrep (`semgrep/vel.yml`), Gitleaks, Trivy, OSV-Scanner, Syft SBOM.
- Releases: images signed with cosign (keyless) plus SBOM attestation.
- One Go release in `go.work`, every `go.mod` and the build image (`bash scripts/go-version.sh check`). Go patch releases fix standard-library advisories that fail govulncheck; `.github/workflows/go-toolchain.yml` opens a pull request moving every pin each time one ships. To move by hand, or to a new minor: `bash scripts/go-version.sh bump 1.28.0`.

## Running and operating it
- Local development: see the commands above (`scripts/dev-bootstrap.sh`, then the `run-*-dev.sh` scripts and `npm run dev` inside `web/`).
- Production: `docs/deployment.md` (architecture and first deployment), `docs/launch-checklist.md`, `docs/capacity-and-cost.md`, and the runbooks in `docs/runbooks/`.
