# Reliability insights and reports (Step 16)

Design and limits: [ADR-0028](adr/0028-insights.md). Code: `api/internal/insights`, UI at `/insights` ("Reports"). Read-only: it adds no tables.

## API (viewers and above)
| Route | Notes |
|---|---|
| `GET /v1/insights/report?days=30&slo=99.9` | `days` 1–400, `slo` 50–100. Totals, per-monitor rows, findings (with `inputs`), correlated failures, expiries, browser-check summary, caveats. |
| `GET /v1/insights/monitors/{id}?days=30` | One monitor's daily series (one entry per UTC day, gaps included) with incident and maintenance annotations (weekly windows expanded). |
| `GET /v1/insights/export?kind=monitors\|incidents&days=30` | CSV download. Spreadsheet formulas in names and titles are neutralised. |

Errors: `422 invalid_request` for bad parameters, `404` for unknown or foreign monitors, standard auth errors.

## Definitions
- **Uptime** = 100% minus the time incidents were open (overlaps counted once, unresolved incidents until now), measured over the period or since the monitor was created, whichever is shorter. A confirmed incident needs two regions to agree, so uptime reflects real outages, not single failed checks.
- **Check success** = passed checks ÷ all checks, from the hourly rollups. It is lower than uptime-based figures when a region is flaky but quorum is never reached; the two are shown side by side deliberately.
- **MTTR** = mean time from open to resolve over incidents opened in the period and resolved.
- **Typical p95** = median of the hourly p95 values; **worst-hour p95** = the highest hourly p95. Exact percentiles over the whole period cannot be rebuilt from hourly percentiles, so Vel does not pretend to.
- A monitor with no data shows "no data", never 100%.

## Rules (fixed thresholds; each finding lists its inputs)
| Finding | Fires when |
|---|---|
| `below_slo` | uptime below the chosen target (high under 99%) |
| `recurring_time` | ≥ 3 incidents began on ≥ 3 different days inside one 2-hour UTC window |
| `recurring` | ≥ 3 incidents with no time-of-day pattern |
| `flapping` | ≥ 5 incidents that resolved within 10 minutes |
| `slow_recovery` | mean time to resolve above 60 minutes |
| `latency_regression` | typical p95 of the last 7 days ≥ 1.5× the previous 7 days and ≥ 100 ms higher, with ≥ 24 hourly samples each side |
| `no_data` | unpaused monitor older than the period with no checks in it |
| `expiry_certificate`, `expiry_domain` | within 30 days (low), 14 (medium), 7 or past (high) |
| `synthetic_failing` | ≥ 5 browser-check runs and ≥ 20% failed (high from 50%) |

**Failures that happened together**: incidents on different monitors that opened within 10 minutes of the previous one. If every monitor in the group checks the same host name, the report says so. It states timing and the shared host, never a cause.

## Honest limits
- Vel receives no deployment events, so it never says a deployment caused an incident or a slowdown.
- Raw check results are kept 7 days; reports beyond that use hourly rollups (400 days), so per-check detail is not available for old periods.
- Rollup hours are UTC; reports include the whole hour that contains the start of the period.
- Maintenance windows are shown as context, not subtracted from uptime: alerts during maintenance are suppressed, and incidents that did open are counted.

## Tests
`cd api && go test ./internal/insights` (pure rules) and `bash ../scripts/test-db.sh ./internal/insights` (exact numbers, findings and inputs, correlation, expiries, browser checks, gaps, maintenance expansion, CSV safety, parameters, permissions, isolation); `cd web && npm test`.
