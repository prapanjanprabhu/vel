# Browser checks (Step 14)

Design, limits and threat analysis: [ADR-0026](adr/0026-browser-checks.md). Code: `pkg/synthetic`, `api/internal/synthetic`, `browser-runner/`, UI at `/browser`.

## Definition format
```json
{"steps":[
  {"action":"goto","path":"/login"},
  {"action":"fill","selector":"#email","value":"{{TEST_EMAIL}}"},
  {"action":"fill","selector":"#password","value":"{{TEST_PASSWORD}}"},
  {"action":"press","key":"Enter"},
  {"action":"expect_url","contains":"/dashboard"},
  {"action":"expect_text","text":"Welcome"}
]}
```
| Action | Fields | Notes |
|---|---|---|
| `goto` | `path` | Must be first. A path on the verified host (`/`, `/x?y=1`); no `..`, no `//`, no fragment. |
| `click`, `expect_visible` | `selector` | CSS, or `text=…`. |
| `fill` | `selector`, `value` | Literal text, or exactly one `{{NAME}}` variable (`[A-Z][A-Z0-9_]*`). |
| `press` | `key` | `Enter`, `Tab`, `Escape`, `ArrowDown`, `ArrowUp`, `Space`. |
| `expect_text` | `text` | Visible text anywhere on the page. |
| `expect_url` | `contains` | Fragment of the current URL. |
| `wait_ms` | `ms` | 1–5000. |

At most 20 steps; unknown fields are rejected; each step is limited to 15 s and the whole run to the check's `timeout_s` (10–120).

## API (`/v1/synthetic`, permissions as on the Security page)
| Route | Perm | Notes |
|---|---|---|
| `POST /checks` | member+ | `{name, domain_id, definition, interval_s (300–86400), timeout_s, regions}`. The domain must be verified. 402 `plan_limit` (free plan: 0, team: 5, scale: 25). |
| `GET /checks`, `GET /checks/{id}` | viewer+ | Includes variable names (never values) and last result. |
| `PUT /checks/{id}` | member+ | Replaces name, definition, schedule, regions, `paused`. The domain cannot change. |
| `DELETE /checks/{id}` | member+ | Also deletes variables, queue entries, runs and screenshots. |
| `POST /checks/{id}/run` | member+ | Run now (202); once per minute per check. |
| `GET /checks/{id}/runs?limit=` | viewer+ | Step-by-step results, timings, `has_screenshot`. |
| `PUT /checks/{id}/variables/{NAME}` | **admin+** | `{value, is_secret}`; stored encrypted, 3 B–2 KiB, ≤ 10 per check. |
| `DELETE /checks/{id}/variables/{NAME}` | admin+ | |
| `GET /runs/{id}/screenshot` | viewer+ | PNG, `no-store`, sandboxed CSP; kept 7 days. |

## Runner protocol (mTLS gateway, same identity as workers)
`POST /w1/synthetic/claim {max}` → `{jobs:[{lease_id, host, definition, timeout_s, variables, lease_expires_at}]}`;
`POST /w1/synthetic/result {lease_id, result}` (≤ 1 MiB) → 204 / 409 `unknown_lease` / 422 `invalid_result`.
`result` = `{ok, duration_ms, ttfb_ms?, lcp_ms?, cls?, failed_step? (1-based), error?, steps[], screenshot? (base64 PNG)}`.

## Running a runner
```
# development, on the host, with a local Chrome
cd browser-runner && npm ci
VEL_GATEWAY_URL=https://localhost:8443 VEL_RUNNER_CERT=… VEL_RUNNER_KEY=… VEL_GATEWAY_CA=… \
VEL_CHROME_PATH="C:/Program Files/Google/Chrome/Application/chrome.exe" node src/main.mjs

# production: hardened container (see deploy/compose/browser-runner.yml) + deploy/browser-runner/egress.sh on the host
docker build -f browser-runner/Dockerfile -t vel-browser-runner:dev .
```
Register the runner's certificate like a worker's (`velca`, `workers` table). It serves the region in its certificate.

## Tests
- `cd pkg && go test ./synthetic` (validator, redaction, report sanitising, shared cases).
- `bash scripts/test-db.sh ./internal/synthetic` from `api` (permissions, plan limits, encryption at rest, isolation, schedule/claim/complete, retries, dead runs, bad reports, unverified domains).
- `cd browser-runner && npm test` (needs Chrome, or `VEL_CHROME_PATH`): validator parity, address policy, and real-browser runs for login flows, wrong password with masked screenshot, HTTP errors, containment of fetch/WebSocket/WebRTC/popups, time limit, the resolver pin.
- `cd web && npm test` (page).
