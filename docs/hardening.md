# Hardening and release readiness: results

All results below were produced on the development stack on 2026-10-26. Anything not listed was **not** run.

| Check | How to run | Result |
|---|---|---|
| Whole-API hardening suite (route inventory from source, anonymous access, CSRF/Origin, headers, hostile input, size limits, cookies, login enumeration and rate limit) | `cd api && bash ../scripts/test-db.sh ./internal/hardening` | pass |
| Backup, encrypted restore, row counts, RLS, grants, audit chains, tamper detection | `bash scripts/backup-drill.sh` | pass: backup 4 s, restore 6 s, 69 tables equal, 17 chains verified |
| Chaos: database stopped and started | `bash scripts/chaos-drill.sh <slug>` | pass after a fix (status page returned 503 at once; slug lookup is now cached) |
| Load (k6, docker) | `scripts/k6/load.js` | thresholds met: ~290 req/s, 0 5xx, status page p95 28 ms, dashboard p95 184 ms |
| OWASP ZAP baseline (passive), dashboard | zap-baseline | 28 URLs, no Medium/High; one Low (COEP) fixed |
| OWASP ZAP baseline, status page | zap-baseline | informational only, plus the accepted finding below |
| Trivy filesystem, semgrep (Vel + community rules), OSV | CI | clean |
| Key rotation | `TestRewrapMovesEverythingToTheNewKeyAndOnlyThen` | pass |
| Tenant lifecycle (API and web) | `internal/tenantlife`, `lifecycle.test.tsx` | pass |

## Accepted residual risks
- **Public `Access-Control-Allow-Origin: *` on `/api/v1/summary.json`** (ZAP rule 10098): intentional so third-party sites can embed status. The data is public by the team's choice and carries no cookies.
- **Deleted teams persist in old backups** until expiry (crypto-shredded, see tenant-lifecycle.md).
- **Heartbeat monitors can open false incidents right after a database outage** (database-outage.md).
- **Revoked custom status-page domains keep being served** from cache only while the database is unreachable (up to 10 minutes).

## Known gaps (do not claim otherwise)
- Account recovery: self-service password reset exists (docs/auth-api.md); losing the password, authenticator **and** recovery codes still needs an operator (docs/runbooks/account-recovery.md), deliberately.
- ZAP **active** scan was not run; only passive baseline.
- `egress.sh` (needs root) and `release.yml` (needs a real GitHub release run) were not executed; the Trivy and cosign steps are unverified until the first tag.
- Stripe was never exercised against a live account; only signed simulated webhooks.
- `security.txt` contact is a placeholder.
- The trivy image scans of locally built images were informational and not reviewed for this document.
