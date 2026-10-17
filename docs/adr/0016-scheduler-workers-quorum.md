# ADR-0016: Scheduler, regional workers and quorum
Status: Accepted (Step 6; refines ADR-0003, ADR-0004, ADR-0013)

## Decisions
- **Scheduler** (`api/internal/scheduler`, `jobs.Store.Enqueue`): one SQL statement selects due monitors of active tenants with `FOR UPDATE SKIP LOCKED`, advances `next_run_at` as `GREATEST(next_run_at + interval, now)` (no drift, no catch-up storm after an outage) and inserts one job per region. It is safe on several API instances at once, so there is no leader election.
- **Queue hygiene**: a partial unique index allows at most one *pending* (queued or leased) job per monitor and region. A silent region therefore cannot accumulate a backlog, and a returning worker never replays stale checks. The reaper requeues expired leases (90 s) up to 3 attempts, then marks the job dead, which frees the slot for the next round; the missing result simply leaves that region "stale". Finished jobs are pruned after an hour, never-claimed jobs after 30 minutes.
- **Claiming**: `UPDATE ... WHERE id IN (SELECT ... FOR UPDATE SKIP LOCKED)` in the worker's region only; the lease id is a fresh UUID, answered at most once.
- **Worker gateway** (`api/internal/gateway`): a separate listener (default `127.0.0.1:8443`, to be reachable only over WireGuard, never published by Caddy), TLS 1.3 only, client certificate mandatory. After the TLS layer verifies the chain and key usage, the gateway requires the certificate's **serial to be registered and not revoked** in the `workers` table and the registry row to agree with the certificate's identity. The region is read from the certificate's URI SAN (`vel://worker/<region>/<name>`); nothing in a request body can change it. Revocation takes effect within a 30 s cache window. Claims are rate-limited per worker.
- **Private CA** (`api/internal/pki`, `cmd/velca`): ECDSA P-256, worker certificates valid 30 days (max 90), issued together with their registry row, so a certificate that was never issued through `velca` (or was revoked) is useless even though it chains to the CA. Workers and the gateway re-read their certificate files when they change (rotation without restart).
- **What a worker receives**: type, target, timeout and normalised config. No tenant id, no monitor id, no other tenants' data. What it can send: a result for a lease it holds. The API clamps every numeric field and accepts only a fixed enum of error classes, so a compromised worker cannot store arbitrary data or make a successful result carry an error.
- **Workers re-validate** everything with `checks.Normalize` and run on `safenet`; they have no database credentials.
- **Quorum** (`api/internal/quorum`): a pure function. The newest result per configured region counts only while younger than 2x the monitor interval; DOWN needs two fresh failures (and more failures than successes), UP needs two fresh successes, otherwise the previous status is kept; a monitor with fewer than two regions can never be confirmed. Evaluation happens in the same transaction that stores the result, under a row lock on `monitor_state`, and a confirmed change writes a row to the `monitor_events` outbox that Step 7 (incidents) and Step 8 (alerts) consume.

- **One clock**: every scheduling, lease, freshness and result timestamp comes from the application clock (injectable in tests), never from the database's `now()`. Test fixtures that mixed the two were flaky when the whole suite ran in parallel (the exact cause was not pinned down; using one clock removed the flakiness), and in production skew between the API and the database would change which results count as fresh.

## Consequences
- Detection latency is bounded by one interval plus the poll delay; with 5-minute free-plan checks a regional blip never alerts anyone.
- A stolen worker key can only claim and answer jobs for its own region until revoked; it cannot read tenant data or influence the other two regions' votes, so one compromised worker can neither open nor close an incident alone.
- `monitor_events` is an outbox: consumers must mark `processed_at` and be idempotent.

## Not done yet (tracked)
- Worker health alerting ("region X has not polled for 2 minutes") arrives with alerting in Step 8.
- Hourly rollups (`check_rollups_hourly`) are written in Step 14's maintenance work together with metric downsampling.
- The gateway has no per-worker concurrency cap beyond the claim limit and job leases.
