# Status pages (v1)

## Management API (session or key; read `statuspage:read` = viewer+, write `statuspage:write` = member+)
| Method & path | Notes |
|---|---|
| `POST /v1/status-pages` | `{slug, title, is_public?, components: [{monitor_id, display_name}]}`; slug is lower-case `a-z0-9-`, 3-40 chars, no `--`, not reserved, globally unique (409 `slug_taken`), immutable. Max 5 pages per team, 50 components. |
| `GET /v1/status-pages`, `GET /v1/status-pages/{id}` | pages with `components` and `domains` |
| `PUT /v1/status-pages/{id}` | replaces title, `is_public` and the component list (order = position) |
| `DELETE /v1/status-pages/{id}` | removes the page, its domains and its public updates |
| `POST /v1/status-pages/{id}/incidents/{incident_id}/updates` | `{status: investigating\|identified\|monitoring\|resolved, headline?, body}`. Public immediately and immutable. `headline` is required for the first update about an incident on a page, later updates inherit it. Plain text only, body up to 5000 characters. |
| `GET /v1/status-pages/{id}/updates?incident_id=` | published updates, newest first |
| `POST /v1/status-pages/{id}/domains` | `{hostname}` -> the DNS proof to publish: `{record_type: "TXT", name: "_vel-verify.<host>", value: "vel-verify=<token>"}`. Max 3 per page. |
| `POST /v1/status-pages/{id}/domains/{did}/verify` | checks DNS now: 200 verified, 422 `domain_not_verified`, 409 `domain_taken`, 429 (10 s gap) |
| `DELETE /v1/status-pages/{id}/domains/{did}` | stops serving it immediately |

Errors: `422 invalid_status_page | invalid_domain`, `404 not_found`, plus the standard auth errors.

## Public service (`statuspage`)
Served on the shared host as `/<slug>` and on each verified custom domain at `/`:

| Path (relative to the page) | Content |
|---|---|
| `/` | status banner, components with 90-day uptime strip, active and past incidents |
| `/history`, `/incidents/{id}` | incident history, one incident |
| `/feed.atom` | Atom feed of incident updates (latest 50) |
| `/api/v1/summary.json` | machine-readable summary (`Access-Control-Allow-Origin: *`) |
| `/healthz` | liveness (shared by every host) |

Unknown, private and unverified targets all return the same 404. Only GET and HEAD are accepted; no cookies are ever set.

## Configuration (environment; each also accepts `<NAME>_FILE`)
| Service | Variable | Meaning |
|---|---|---|
| statuspage | `VEL_STATUSPAGE_DSN` | connection string for role `vel_statuspage` (required) |
| statuspage | `VEL_STATUSPAGE_HOST` | shared host, for example `status.example.com` (required) |
| statuspage | `VEL_STATUSPAGE_ADDR` | public listener (default `127.0.0.1:8081`) |
| statuspage | `VEL_STATUSPAGE_ASK_ADDR` | Caddy on-demand TLS `ask` listener, loopback only (default `127.0.0.1:8082`) |
| statuspage | `VEL_TRUSTED_PROXIES` | CIDRs whose `X-Forwarded-For` is believed |
| api | `VEL_STATUSPAGE_HOST` | reserves the shared host so it cannot be claimed as a custom domain |

Local: `bash scripts/dev-bootstrap.sh && bash scripts/run-api-dev.sh` then `bash scripts/run-statuspage-dev.sh`, browse `http://status.localhost:8081/<slug>`. Database tests for the service: `VEL_TEST_MODULE=statuspage bash scripts/test-db.sh ./...`.

## Caddy (production, wired in Step 19)
```
{ on_demand_tls { ask http://127.0.0.1:8082/ask } }
status.example.com, https:// { tls { on_demand } reverse_proxy 127.0.0.1:8081 }
```
Customers add `CNAME status.customer.com -> status.example.com`; the certificate is issued on the first visit once the domain is verified.
