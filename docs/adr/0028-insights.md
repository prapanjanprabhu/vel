# ADR-0028: Reliability insights and reports (Step 16)

Status: accepted · Date: 2026-10-20

## Context
Customers want to know whether their sites are getting better or worse, what keeps breaking, and what will expire, without learning a query language and without a second metrics product. Vel already stores checks, hourly rollups, incidents, maintenance windows, certificate and domain expiry dates and browser-check runs. This step reads them back as explainable reports.

## Decisions
1. **Rules, not models.** Every finding comes from a fixed rule with a fixed threshold (listed in `docs/insights.md`) and carries the numbers that triggered it (`inputs`) in the API and in the UI. The same data always gives the same findings. No AI service, no scoring, no hidden weights.
2. **Two availability numbers, labelled.** *Uptime* comes from incidents (a confirmed outage needs two regions to agree) and counts overlapping incidents once; *check success* comes from rollups. Showing both avoids the usual lie that one number describes "availability". A monitor with no data reads "no data", never 100%. A monitor is measured only over the time it existed.
3. **Percentiles are not faked.** Only hourly p50/p95 are stored, so reports show the median of hourly p95 ("typical") and the worst hour, and say so. Latency regression compares two 7-day windows by the same measure and needs 24 samples on each side.
4. **Correlation reports facts.** Incidents on different monitors that opened within 10 minutes of each other are grouped; if all of them check the same host, the report says so. It does not name a cause. Deployment correlation is explicitly unavailable because Vel receives no deployment events (ADR-0023), and every report says that.
5. **Read-only and bounded.** The service runs with the tenant-scoped API role and writes nothing. A report is limited to 400 days (the rollup retention) and 5000 incidents; monitor targets are never returned (used server-side only for the shared-host hint).
6. **Exports are safe to open.** CSV cells that begin with `=`, `+`, `-`, `@`, tab or CR are prefixed with `'` (monitor names and incident titles are user input and would run as formulas in a spreadsheet). Downloads are `attachment`, `nosniff`, `private, no-store`.
7. **Charts without code risk.** The trend chart is plain SVG with presentation attributes (no inline style), so it works under the strict CSP, and gaps in data are drawn as gaps. Everything the chart shows is also listed as text.

## Not done
- No scheduled or e-mailed reports (the security digest exists; availability digests are a later addition).
- No custom report builder, no per-tag grouping, no PDF.
- Uptime is not reduced by maintenance windows and no SLA credit calculation exists; both would need a contractual definition.
- Reports for periods older than the rollups (400 days) are not available.

## Attacker's view
| Goal | Attempt | Outcome |
|---|---|---|
| Read another team's reliability data | Ask for their monitor's trend, or export | Queries run inside the caller's tenant transaction; unknown ids give 404; tests cover report, trend and export. |
| Run code through an export | Name a monitor `=HYPERLINK(...)` and download the CSV | Cell is neutralised; tested. |
| Make Vel do heavy work | `days=100000`, huge parameter values | Rejected beyond 400 days; incident cap; parameters validated. |
| Mislead a customer with a flattering number | A monitor that never ran | Shown as "no data" with a `no_data` finding. |
| Learn monitor targets | Read the report | Targets are not part of any response. |
