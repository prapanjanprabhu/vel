# Security watch API (Step 13)

Design, rules and limits: [ADR-0024](adr/0024-security-watch.md). Probes: `pkg/watch`. Service: `api/internal/security`. UI: `/security`.

## Configuration
| Variable | Default | Meaning |
|---|---|---|
| `VEL_CT_API` | `https://crt.sh` | crt.sh-compatible Certificate Transparency search (`/?output=json&q=`). Free, no SLA; failures only mark the check failed. |
| `VEL_RDAP_BOOTSTRAP` | `https://data.iana.org/rdap/dns.json` | IANA RDAP bootstrap (RFC 9224) used to find the registry's RDAP service for expiry dates. |

Both must be plain `https://` URLs. Not every TLD publishes an expiry date through RDAP; for those the expiry check records nothing and raises nothing.

## What is checked, and how often
| Check | Kind | Interval | Raises |
|---|---|---|---|
| Ownership re-check | active (DNS/HTTP) | 24 h | `ownership.lost` after 3 definite misses |
| DNS records | passive | 1 h | `dns.changed` (NS high, MX/CNAME medium, other low) |
| Domain expiry (RDAP) | passive | 24 h | `expiry.domain` at 30/14/7 days and when expired |
| TLS protocols, chain, key, expiry | active (handshakes only) | 6 h | `tls.*` rules |
| Security headers | active (`GET /`, `GET http://host/`) | 6 h | `headers.*` rules |
| Page content fingerprints | active (`GET` of watched paths; default `/`) | 1 h | `content.changed`, `content.new_external_host`, `content.defacement_phrase`, `content.shrunk`, `content.title_changed` |
| Certificate Transparency | passive | 6 h | `ct.new_certificate` |
| Exposed ports (opt-in) | active (TCP connect) | 24 h | `ports.opened` |

Failed runs retry after 30 minutes and are shown on the domain's "Check status" table.

## Routes (all under `/v1/security`)
Permissions: **R** `security:read` (viewer+), **W** `security:write` (member+), **M** `security:manage` (admin+). API keys are narrowed by their scopes as usual. Mutations need the CSRF header for sessions.

| Route | Perm | Notes |
|---|---|---|
| `GET /domains` | R | Domains with TLS grade, header score, registration expiry, open finding count. Unverified ones include `verification` instructions. |
| `POST /domains` | M | `{hostname, method: "dns_txt" \| "http_file"}`. 201 with the proof to publish. 422 invalid host, 402 `plan_limit`. |
| `GET /domains/{id}` | R | Latest DNS records, TLS grade and rules, header score and rules, expiry, CT certificates, ports, watched paths, check schedule. |
| `PATCH /domains/{id}` | M | `{dns_record_types?: ["A","NS",...], port_check?: bool}`. Port check needs a verified domain. |
| `DELETE /domains/{id}` | M | Deletes the domain and all its findings and history. |
| `POST /domains/{id}/verify` | M | Checks the proof now. 422 `domain_not_verified`; 429 if called again within 10 s. |
| `POST /domains/{id}/scan` | W | Schedules every check except the ownership re-check. 202; 409 if unverified; 429 within 10 min. |
| `POST /domains/{id}/urls` | W | `{path, mode: "static" \| "dynamic"}`; paths only, no query, max 5 per domain. |
| `DELETE /domains/{id}/urls/{uid}` | W | |
| `GET /findings` | R | `status` (default open+acknowledged; `open`, `acknowledged`, `resolved`, `false_positive`, `all`), `domain_id`, `severity`, `limit` ≤ 100, `before` (cursor from `next_before`). |
| `POST /findings/{id}/status` | W | `{status, note?}` (note ≤ 500 chars). `false_positive` is never reopened by the scanner. |
| `GET /settings`, `PUT /settings` | R / M | `{min_severity: low\|medium\|high, digest_enabled, channel_ids: []}`. Default: medium, digest on, no channels (nothing is sent until channels are chosen). |
| `GET /digests` | R | Last 12 weekly digests (`period_start` is the Monday, UTC). |

Errors use the standard `{error:{code,message}}` envelope; foreign or unknown ids return `404 not_found`.

## Notification payloads
Webhook deliveries use `type: "security.finding"` or `"security.digest"` with a `security: {domain, title, severity}` object, the same signature headers as incident webhooks, and a `link` to `/security`. Email, Slack and Telegram use the usual plain-text rendering with a `Domain:` line.

## Tests
- `cd pkg && go test ./watch` (proofs, DNS diff, TLS grading against real local TLS servers, headers, content, CT/RDAP parsing, ports).
- `bash scripts/test-db.sh ./internal/security` from `api` (verification, never-scan-unverified, ownership loss, findings lifecycle, DNS/CT/content/port detection, isolation, notifications, digests, concurrency).
- `cd web && npm test`.
