# Runbook: the database is down

## What users see (verified by `scripts/chaos-drill.sh`)
- `/readyz` answers **503** `{"status":"unavailable"}` (no details). `/healthz` stays **200**: the process is alive, so an orchestrator will not restart it pointlessly.
- Signed-in API calls answer **503** with `Retry-After: 5` (never a stack trace or SQL text).
- **Public status pages keep working**: the page and the slug/host lookup are cached; for up to 10 minutes a known page is served from its last good copy with a `Warning: 110 - "Response is stale"` header. After that, 503. (The first drill found that the lookup was not cached, so pages 503'd at once; fixed and covered by `TestKnownPagesSurviveADatabaseOutageIncludingTheLookup`.)
- **Workers** keep running; their result reports are refused while the API cannot write and the leases expire, so each check is retried later and never recorded twice (tested at the job-queue level; the drill itself does not exercise workers).
- **Heartbeat pings** sent during the outage are not recorded (the sender gets a 503; well-behaved jobs retry). A heartbeat monitor can therefore look overdue right after recovery and open an incident for a job that actually ran. If you see a burst of heartbeat incidents just after an outage, resolve them: they are an artefact of the outage. (Known limitation; a grace extension after outages is not implemented.)
- **No alerts are sent during the outage**: incident state and the delivery queue live in the database. After recovery, deliveries that were due are sent, except those older than 2 hours, which are dropped as stale by design.

## Recovery
1. Start the database (`docker start`, `systemctl start postgresql`, or fail over). Nothing else needs restarting: the pool reconnects, `/readyz` returns 200 by itself (drill step 2: recovered without an API restart).
2. If the database was down more than a few minutes, look for: heartbeat monitors that opened incidents just before the outage; maintenance windows that fell inside it; jobs marked `dead`.
3. If the data directory is damaged, go to `backup-restore.md`.

## Prevention and monitoring
- Alert on `/readyz` 503 for more than 1 minute (external monitor, ideally Vel's own status page for Vel).
- Disk: monitor free space; `check_results` and `synthetic_runs` are partitioned by day and old partitions are dropped by the maintenance task, so growth is bounded by retention.
- Connections: the pools are bounded; `53300 too many_connections` is reported as 503, not 500.

## Practising
Run `bash scripts/chaos-drill.sh <status-page-slug>` against the dev stack after changes to the HTTP layer, pools or caches. It stops the dev database container, so it must never be pointed at anything else.
