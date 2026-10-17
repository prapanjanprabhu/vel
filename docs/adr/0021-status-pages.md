# ADR-0021: Public status pages (Step 11)

Status: accepted · Date: 2026-10-17

## Context
Status pages are the one place where Vel talks to anonymous strangers, and the one place where a mistake publishes a customer's private data. They also must stay up when the rest of Vel is struggling.

## Decisions
1. **Separate service, read-only role.** `statuspage` is its own process and connects as `vel_statuspage` (column-level SELECT on public columns, RLS policies, no write anywhere, no SECURITY DEFINER access). It has no secrets besides its DSN, never reads request bodies and never sets cookies.
2. **Public text is written for the public.** Migration 0014 removes every `vel_statuspage` privilege on `incidents`. Visitors see only `incident_public_updates` (stage, headline, body), which a person writes per page. The first update needs its own headline, so an internal title such as "customer X data loss" cannot leak by default. Updates are append-only; a correction is a new update.
3. **Components are an allow-list.** A page shows only monitors explicitly listed as components, under chosen display names. Targets, monitor names, regions and per-region results are never selected by the service.
4. **Hourly rollups feed the public page.** `check_rollups_hourly` is written by the API's system role (`rollup` task, every minute; first run backfills 7 days, later runs recompute the last 2 hours, idempotent, advisory-locked, buckets cut in UTC so half-hour zones are correct). A day with no checks is a grey "no data" bar, never green. Uptime is truncated, never rounded up: 99.996% does not read as 100%.
5. **Status semantics are conservative.** Unknown is not good news: a page with an unknown component is "no data yet", an outage wins over an incident, and an incident wins over unknown.
6. **No JavaScript, no inline styles.** Server-rendered `html/template` (contextual escaping), one same-origin stylesheet, CSP `default-src 'none'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'`. Plain text bodies are shown with `white-space: pre-wrap`; there is no Markdown or HTML input, hence no sanitiser to bypass.
7. **Custom domains need DNS proof.** A claim creates a random per-claim token; the owner publishes `TXT _vel-verify.<host> = vel-verify=<token>`. Only verified hostnames are unique (partial unique index) and only verified hostnames are visible to the service, so claiming someone else's hostname first cannot lock them out and serves nothing. Verified domains are re-proved daily; three consecutive definite misses revoke the domain, DNS errors/timeouts never count against the owner. Hostnames are validated with the same IDNA/FQDN rules as monitor targets, IP literals and internal suffixes are refused, and the app and shared status hosts are reserved.
8. **Certificates only for proven domains.** Caddy's on-demand TLS asks `GET /ask?domain=` on a separate loopback listener (`VEL_STATUSPAGE_ASK_ADDR`); it answers 200 only for verified custom domains of public pages.
9. **Same answer for everything hidden.** Unknown slug, private page, unverified domain and malformed host all return the identical 404.
10. **Load shaping.** Per page in-process cache (15 s), one reload at a time per page (no stampede), stale copy served for up to 10 minutes when the database fails (flagged with `Warning` and `max-age=0`), then an honest 503 with no internal detail. Per-IP rate limit (20 rps, burst 60), `ETag`/304, `Cache-Control: public` so a CDN can absorb a viral outage. Limits: 5 pages per team, 50 components, 3 domains per page, 1000 updates read per page.
11. **Shared helpers moved.** `ratelimit` moved to `pkg/` and `dbmigrate`/`dbtest` to the `migrations` module so the status page service reuses them without importing API internals; `ClientIP` lives in `httpsec`.

## Consequences
- The status page keeps serving from cache through a database blip, and a compromise of the public process yields only data that is already public.
- Owners must write a headline for each incident they publish; this is deliberate friction.
- The API's `rollup` task is now part of the scheduler process.

## Attacker's view
| Goal | Attempt | Outcome |
|---|---|---|
| Read private data | Request `/hidden-page`, an unverified domain, `Host: 127.0.0.1`, `..` segments | Identical 404; DB role cannot read private rows or columns (tests in `isolation` and `site`). |
| Learn internal incident text | Look for the title in HTML, JSON or the Atom feed | Role has no access to `incidents`; leak test asserts "INTERNAL" never appears. |
| XSS | Monitor name, headline, body or page title containing markup | Contextual escaping; no scripts allowed by CSP anyway; Atom output strips XML-illegal characters and escapes. |
| Hijack a domain | Claim `status.victim.com` first | Claim serves nothing; unique only once verified; the real owner can still claim and verify. A later attacker cannot verify a hostname already verified by another team. |
| Keep serving a domain after losing it | Let DNS lapse or change owner | Daily re-proof revokes after 3 definite misses. |
| Get certificates for arbitrary names | Point DNS at the server | `/ask` approves verified domains only; listener is loopback. |
| Poison feeds or caches | `X-Forwarded-Host`, odd Host headers | Absolute links use the configured shared host or the DB-matched verified hostname. |
| Take the page down | Request floods | Per-IP limit, per-page cache and single-flight reload, CDN-friendly caching; database outages degrade to a stale copy. |
| Make the page lie | Fake "100% uptime" from missing data | Missing data is grey and labelled; uptime truncates; unknown status never reads as operational. |
| Abuse verification as a DNS cannon | Spam the verify endpoint | 10-second gap per domain, attempt recorded before the lookup, resolver timeout 5 s. |

Residual risks: the page cache is per process (several instances each hit the database once per TTL); the rate limiter is per process; a team can publish misleading text on its own page (that is the product); DNS answers are trusted as returned by the host resolver (use a validating resolver in production, Step 19).
