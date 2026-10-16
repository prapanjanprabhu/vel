# ADR-0001: Modular monolith API plus stateless regional workers
Status: Accepted
- **Context:** Solo developer; boring technology; 5k-monitor scale.
- **Decision:** One Go API binary with internal packages per module (auth, monitors, incidents, alerting, oncall, audit, agentgw, billing). Scheduler runs inside the API. Workers are separate, stateless binaries per region.
- **Consequences:** One deploy unit, simple transactions, easy refactor to services later. Package boundaries enforced by `internal/` and an import-lint rule (no cross-module DB table access).
- **Rejected:** Microservices (operational cost), serverless (cold starts, cost opacity).

# ADR-0002: Multi-tenancy via PostgreSQL RLS
Status: Accepted
- **Decision:** `tenant_id` on every tenant table; `FORCE ROW LEVEL SECURITY`; API role `NOBYPASSRLS`; tenant bound per transaction with `set_config('app.tenant_id', $1, true)` inside a helper `WithTenantTx` that is the *only* way handlers get a DB handle.
- **Consequences:** Defense in depth: even a missing `WHERE tenant_id` returns nothing cross-tenant. Costs: policy overhead (negligible at this scale), pooled-connection discipline (settings are transaction-local so pooling is safe in transaction mode).
- **Tests:** For every table, as tenant A attempt SELECT/INSERT/UPDATE/DELETE on tenant B rows; also with no tenant set (expect zero rows/denied).
- **Rejected:** Schema-per-tenant (migration burden), app-only filtering (single bug = breach).

# ADR-0003: Postgres `SKIP LOCKED` as the job queue
Status: Accepted
- **Decision:** `jobs` table; claim with `UPDATE … WHERE id IN (SELECT id … WHERE region=$1 AND status='queued' AND run_at<=now() ORDER BY run_at FOR UPDATE SKIP LOCKED LIMIT n) RETURNING …`; lease with expiry; a reaper requeues expired leases; max attempts then dead-letter.
- **Consequences:** Transactional enqueue with business writes, no extra infra. Revisit NATS if sustained > ~2k jobs/s or fan-out latency matters.

# ADR-0004: Workers have no DB; pull over mTLS
Status: Accepted
- **Decision:** Workers/runners authenticate with per-instance client certs from a private CA. Region is taken from the certificate SAN, never from request content. All traffic is worker-initiated (pull claim, push result).
- **Consequences:** Compromised worker can only claim jobs for its region and submit results for its own leases. Needs CA tooling, cert rotation (short lifetimes, e.g. 30 days) and a revocation list (Step 6).
- **Rejected:** Shared DB credentials on workers (breach radius), bearer tokens alone (weaker identity).
