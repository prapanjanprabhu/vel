# Runbook: workers or browser runners are down

## What happens
- Workers hold no database access and no state. A check is leased for a short time; if a worker dies, the lease expires and another worker (or the same one later) runs it. Results are idempotent, so a check is never recorded twice.
- With **quorum** monitors, one missing region does not open an incident; if fewer regions than the quorum report, the monitor shows **no data** rather than "up".
- If **all** workers are down, results stop. The dashboard shows monitors as stale; no false "down" incidents are opened from missing data. Heartbeat monitors still work (the API records pings itself).
- Browser runners: queued runs wait; a run that was claimed but never reported is failed as `timeout` when its lease expires.

## Check
1. Dashboard, Workers: `last_seen` per worker. Is it one region or all?
2. `docker ps` / `systemctl status` on the worker host; logs are structured JSON.
3. Gateway: mTLS handshake failures usually mean an expired or revoked certificate (`workers.revoked_at`, certificate not-after).
4. API reachable from the worker? `/readyz` on the API.

## Fix
- Restart the worker. If the certificate expired, issue a new one (key-rotation.md).
- A runner that keeps failing: check the container is the signed image (`cosign verify`), has the seccomp profile and memory limit, and can resolve DNS through the egress pins.
- After a long outage, jobs marked `dead` can be re-queued by the operator; nothing is lost except the missing check results for that window (shown as gaps in reports).

## Security note
A worker host that is suspected compromised: revoke its certificate first, then stop it. It can only report results for jobs leased to it; it cannot read other teams' data.
