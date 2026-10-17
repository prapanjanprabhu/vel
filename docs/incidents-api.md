# Incidents, heartbeats and maintenance API (v1)

Auth as in `auth-api.md` (session cookie + `X-CSRF-Token`, or a bearer API key). Read endpoints need `incident:read` / `monitor:read` (viewer+); writes need `incident:write` / `monitor:write` (member+).

## Incidents
| Method & path | Notes |
|---|---|
| `POST /v1/incidents` | `{title, severity?: minor\|major\|critical, monitor_id?, note?}` -> 201 |
| `GET /v1/incidents?state=&limit=&after=` | `state`: `active` (not resolved), `open`, `acknowledged`, `mitigated`, `resolved`; newest first; cursor = last id |
| `GET /v1/incidents/{id}` | incident plus `events` (timeline) |
| `PATCH /v1/incidents/{id}` | `{title?, severity?, owner_user_id?, clear_owner?}`; not allowed once resolved (409) |
| `POST /v1/incidents/{id}/acknowledge` `/mitigate` `/resolve` | optional `{note}`; 409 `invalid_transition` for an illegal move |
| `POST /v1/incidents/{id}/notes` | `{body}` (still allowed after resolution) |

States: `open -> acknowledged -> mitigated -> resolved`; open may also go straight to mitigated or resolved; resolved is final.
Timeline kinds: `opened`, `acknowledged`, `mitigated`, `resolved`, `auto_resolved`, `note`, `title_changed`, `severity_changed`, `owner_changed`. `actor_kind` is `user`, `api`, `link` (signed link, Step 9) or `system`.
Incidents with `source: "monitor"` are opened and auto-resolved by confirmed monitor status changes; `source: "manual"` ones are only changed by people.

## Heartbeat monitors
```jsonc
POST /v1/monitors
{ "name": "nightly backup", "type": "heartbeat", "config": { "expected_every_s": 86400, "grace_s": 600 } }
// 201 -> { ..., "ping_token": "<43 chars>" }   shown once
```
The monitored job calls (no authentication; the token is the secret):
```
curl -fsS https://api.example.com/hb/<token>          # success
curl -fsS https://api.example.com/hb/<token>/fail     # the job knows it failed
```
`expected_every_s` 60-604800, `grace_s` 0-86400 (default 60). `POST /v1/monitors/{id}/rotate-token` issues a new token and invalidates the old one at once. `GET /v1/monitors/{id}` shows `last_ping_at`. Unknown tokens get `404`; too many requests `429`.

## Maintenance windows
| Method & path | Notes |
|---|---|
| `POST /v1/maintenance-windows` | `{name, starts_at, ends_at, recurrence?: none\|weekly, suppress_alerts?: true, monitor_ids?: []}`; no monitors = every monitor of the team |
| `GET /v1/maintenance-windows`, `GET .../{id}` | `active` is computed for the current time; ended one-off windows are hidden |
| `DELETE /v1/maintenance-windows/{id}` | stops suppressing immediately |

One-off windows last at most 30 days and must end in the future; weekly windows repeat every 7 days and must be shorter than 7 days. Checks keep running during a window; only incidents and alerts are suppressed.
