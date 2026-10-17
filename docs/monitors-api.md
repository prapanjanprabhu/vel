# Monitors API (v1)

Auth: session cookie (+ `X-CSRF-Token` on writes) or `Authorization: Bearer velk_…`. Read = `monitor:read` (viewer+), write = `monitor:write` (member+).

| Method & path | Notes |
|---|---|
| `POST /v1/monitors` | create; 201 + `Location` |
| `GET /v1/monitors?limit=&after=` | cursor pagination (`limit` default 50, max 100; `next_cursor` is the last id) |
| `GET /v1/monitors/{id}` | includes `state` once the scheduler has evaluated it |
| `PATCH /v1/monitors/{id}` | partial update; the **type cannot change**; the whole resulting monitor is re-validated |
| `DELETE /v1/monitors/{id}` | cascades state, results and queued jobs |

```jsonc
// POST /v1/monitors
{ "name": "Marketing site", "type": "http", "target": "https://example.com/health",
  "interval_s": 300, "timeout_s": 10, "regions": ["in","eu","us"], "paused": false,
  "config": { "method": "GET", "status_min": 200, "status_max": 399, "max_redirects": 5 } }
```

| `type` | `target` | `config` fields |
|---|---|---|
| `http` | `http(s)://host[:port]/path` | `method` (GET\|HEAD), `status_min`, `status_max`, `max_redirects` (0-10) |
| `keyword` | URL | `keyword` (required, 1-256 chars), `keyword_absent`, `case_sensitive`, `max_body_bytes` (1 KiB-5 MiB), status fields |
| `ssl` | `host[:port]` (default 443) | `warn_days` (1-90, default 14): the check fails when fewer days remain |
| `tcp` | `host:port` | none |
| `heartbeat` | - | arrives in Step 7 |

Rules enforced identically by the API and by every worker (`pkg/checks.Normalize`): unknown or inapplicable config fields are rejected; targets must not be, or currently resolve to, private/loopback/link-local/metadata/multicast space; no credentials in URLs; HTTP checks refuse well-known non-HTTP ports; regions must be at least two known regions (so outages are confirmed by quorum). Stored `target` and `config` are the canonical forms with defaults filled in.

Errors: `422 invalid_monitor` (message explains), `402 plan_limit` (monitor count or minimum interval), `404 not_found`, plus the standard auth errors. Free plan: 5 monitors, 5-minute minimum interval; Team: 50 monitors, 1 minute.

## Reading results (used by the dashboard)
- `GET /v1/monitors/{id}/results?limit=&before=`: newest first; `limit` default 50, max 500; `before` is an RFC 3339 cursor (the `checked_at` of the last row of the previous page). Rows: `checked_at, region, ok, status_code, latency_ms, ttfb_ms, error_class, cert_not_after`.
- `GET /v1/monitors/{id}/uptime?hours=`: `hours` 1-168 (default 24) -> `{hours, checks, ok, uptime_pct, avg_latency_ms, p95_latency_ms, by_region[{region,checks,ok}]}`. `uptime_pct` is `null` (not 0 or 100) when there are no checks yet.

Both need `monitor:read`, are tenant-scoped by RLS and return 404 for unknown or foreign monitors.

## Check results (worker output, Step 6 stores them)
`ok`, `status_code`, `latency_ms`, `ttfb_ms`, `error_class` ∈ `status | keyword | timeout | dns | connect | blocked | redirect | response_too_large | tls | tls_expired | tls_expiring | tls_hostname | tls_untrusted | invalid | internal`, `cert_not_after`, `bytes`, `detail` (≤ 200 chars, never raw network errors).
