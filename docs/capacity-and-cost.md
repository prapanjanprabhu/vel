# Capacity and cost

Numbers here come from two places and are labelled: **measured** (the k6 load run in `docs/hardening.md`, on a developer laptop, API + database + Docker on the same machine) and **estimated** (arithmetic from the data model; check them against your own load before relying on them). Prices change; the figures are placeholders to show the shape, not quotes.

## What drives load
| Driver | Effect |
|---|---|
| Monitors × checks per minute | rows written to `check_results` (one per check per region), worker traffic through the gateway |
| Regions | multiplies check volume and results by the region count |
| Status-page visitors | read-only service, cached; cheap and independent of monitor volume |
| Dashboard users | few; each page is a handful of API calls |
| Browser checks | heavy: each run is a real Chromium session on a runner host (1.5 CPU, 1.5 GB per concurrent run) |

## Measured (development laptop, one process each, local database)
- About **290 requests per second** sustained through the API with p95 under 200 ms for dashboard calls and 28 ms for status pages, zero 5xx, rate limiting engaged as designed.
- Backup 4 s and restore 6 s for a database of about 0.5 MB encrypted; this says nothing about production-size restore time. Time a restore of your real data monthly.

## Estimated database growth
A check result row is roughly 150-250 bytes plus index. With a 60-second interval and 3 regions, one monitor writes about 4,300 rows a day, roughly 1 MB a day. **1,000 monitors with 3 regions is about 1 GB/day before retention.** `check_results` is partitioned by day and old partitions are dropped at the retention limit (raw results are kept 7 days for every plan: `RawRetention` in `api/internal/rollup`; roll-ups are kept longer), so size is bounded by retention × monitors × regions. Insights and reports read the roll-ups.

## Starting sizes
| Stage | Customers (rough) | Core host | Workers | Notes |
|---|---|---|---|---|
| Launch / beta | up to ~50 teams, ~1,000 monitors | 2 vCPU, 4 GB RAM, 80 GB SSD | 2 small VMs (1 vCPU, 1 GB), two regions | `VEL_PG_SHARED_BUFFERS=512MB`, 2 GB database limit as shipped |
| Growing | ~500 teams, ~10,000 monitors | 4 vCPU, 16 GB RAM, 300 GB SSD | 3-4 regions, 2 vCPU each | raise Postgres memory, move Postgres to its own host first |
| Larger | beyond that | split: dedicated Postgres with replica, several API instances behind Caddy | more workers | the API is stateless; the scheduler runs in every API instance and leases keep it safe (`docs/adr/0016`) |

Browser runners are sized separately: one concurrent run per 1.5 CPU / 1.5 GB.

## Indicative monthly cost (small cloud VMs, EU region, placeholders)
| Item | Count | Each | Total |
|---|---|---|---|
| Core host (2 vCPU / 4 GB / 80 GB) | 1 | 8-15 € | ~12 € |
| Worker VMs (1 vCPU / 1 GB) | 2-3 | 4-5 € | ~12 € |
| Browser runner (2 vCPU / 4 GB) | 1 | 8-10 € | ~10 € |
| Off-host backup storage (100 GB object storage) | 1 | 2-5 € | ~4 € |
| Domain | 1 | ~1 € | ~1 € |
| E-mail sending (transactional provider, free tier or a few €) | 1 | 0-10 € | ~5 € |
| TLS, monitoring stack, secrets tooling | | free and open source | 0 € |
| **Total** | | | **about 45 € a month** to start |

Not included: payment-provider fees (a percentage of revenue), your time, legal and accounting. The monitoring stack (Prometheus, Loki, Grafana) runs on the core host; its disk (30 days) is part of the 80 GB.

## When to scale
Scale on these signals (Grafana "Vel overview" and the alerts): database pool above 90% for 5 minutes, API p95 above 1 s for 10 minutes, disk above 70%, scheduler lag (checks started later than their interval), or Postgres cache hit ratio falling. Add RAM to Postgres first; it is almost always the first limit.
