# Vel

[![ci](https://github.com/prapanjanprabhu/vel/actions/workflows/ci.yml/badge.svg)](https://github.com/prapanjanprabhu/vel/actions/workflows/ci.yml)
[![security](https://github.com/prapanjanprabhu/vel/actions/workflows/security.yml/badge.svg)](https://github.com/prapanjanprabhu/vel/actions/workflows/security.yml)

**Know about it before your customers do.**

Vel is a security-first reliability platform: external uptime monitoring, incident response with on-call, public status pages, synthetic browser checks, and domain and website security watch. It runs every check from outside and installs nothing on customer servers (see [ADR-0023](docs/adr/0023-product-boundary-healer.md)).

Built with Go, TypeScript (Next.js) and PostgreSQL.

## What it does
- **Monitoring from three regions.** http, keyword, ssl, tcp and heartbeat monitors are checked from India, Europe and the US. An outage is confirmed only when two regions agree, which keeps one flaky network path from paging anyone.
- **Incidents and on-call.** A failed check or a failing heartbeat job opens an incident automatically. Acknowledge, mitigate and resolve it, add notes, and every step is timestamped. Schedules, escalation and a postmortem draft are built in.
- **Alerts.** Email, Telegram, Slack and webhooks.
- **Public status pages.** Served by a separate read-only service. An outage shows up on the page, and it recovers on its own once the regions confirm.
- **Tamper-evident audit log.** Every change goes into a per-tenant hash chain that can be verified in one click or offline with the `velaudit` CLI. Hourly Merkle batches can optionally be anchored with OpenTimestamps ([ADR-0022](docs/adr/0022-audit-anchoring.md)). Anchoring needs calendars configured, so a fresh install builds the batches but does not stamp them.
- **Security watch.** Domain, DNS, TLS, certificate transparency, headers, open ports and content-change checks.
- **Synthetic browser checks.** Playwright runs in an isolated, sandboxed runner.

## Architecture
```mermaid
flowchart LR
  U[Browser users] --> CADDY[Caddy: TLS and headers]
  V[Status page visitors] --> CADDY
  CADDY --> WEB[web: Next.js]
  CADDY --> API["api: Go modular monolith<br/>auth, monitors, incidents, alerts,<br/>scheduler and quorum, audit"]
  CADDY --> SP["statuspage: Go, read-only"]
  WEB --> API
  API --> PG[("PostgreSQL<br/>row-level security, audit chain")]
  SP --> PG
  W1[worker IN] -->|mTLS| API
  W2[worker EU] -->|mTLS| API
  W3[worker US] -->|mTLS| API
  API --> BR[browser-runner: sandboxed Playwright]
  API --> AL[Email, Telegram, Slack, webhooks]
```
Workers are stateless and have no database access. The full picture, with trust zones and data flows, is in [docs/architecture.md](docs/architecture.md).

## Repository layout
| Path | What it is |
|---|---|
| `api/` | Go API, scheduler, quorum, incidents, on-call, alerting, audit |
| `worker/` | Stateless regional check worker |
| `statuspage/` | Read-only public status page service |
| `web/` | Next.js dashboard (TypeScript, Tailwind) |
| `browser-runner/` | Sandboxed Playwright runner |
| `pkg/` | Shared Go module: safenet, httpsec, buildinfo, auditlog |
| `migrations/` | Numbered SQL migrations, roles, row-level security and isolation tests |
| `deploy/` | Compose files, Caddy, WireGuard, observability, systemd |
| `docs/` | Architecture, threat model, data model, API docs, ADRs, runbooks |

More detail in [docs/repo-tree.md](docs/repo-tree.md).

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

## Rules enforced in CI
- Pinned GitHub Actions (commit SHAs), base images (digests), tool versions.
- gofmt, go vet, staticcheck, golangci-lint (forbids the default HTTP client and raw dialing), gosec, govulncheck, Semgrep (`semgrep/vel.yml`), Gitleaks, Trivy, OSV-Scanner, Syft SBOM.
- Releases: images signed with cosign (keyless) plus SBOM attestation.
- One Go release in `go.work`, every `go.mod` and the build image (`bash scripts/go-version.sh check`). Go patch releases fix standard-library advisories that fail govulncheck; `.github/workflows/go-toolchain.yml` opens a pull request moving every pin each time one ships. To move by hand, or to a new minor: `bash scripts/go-version.sh bump 1.28.0`.

## Running and operating it
- Local development: see the commands above (`scripts/dev-bootstrap.sh`, then the `run-*-dev.sh` scripts and `npm run dev` inside `web/`).
- Production: `docs/deployment.md` (architecture and first deployment), `docs/launch-checklist.md`, `docs/capacity-and-cost.md`, and the runbooks in `docs/runbooks/`.

## License
Source-available for viewing only. All rights reserved. You may read the code, but copying, modifying or using it, commercially or not, needs written permission and may require payment. See [LICENSE](LICENSE).
