# On-call, escalation, links and postmortems API (v1)

Auth as in `auth-api.md`. Reads need `oncall:read` / `incident:read` (viewer+); changes need `oncall:write` / `incident:write` (member+).

## Schedules
`POST /v1/oncall/schedules`, `PUT /v1/oncall/schedules/{id}` (replace), `GET /v1/oncall/schedules[/{id}]`, `DELETE /v1/oncall/schedules/{id}`

```jsonc
{ "name": "Primary", "time_zone": "Asia/Kolkata",
  "rotation": { "start_at": "2026-10-19T00:00:00Z", "shift_hours": 168, "handoff_time": "09:00",
                "member_ids": ["<user id>", "<user id>"] } }
```
`shift_hours` 1-744: multiples of 24 are calendar days at `handoff_time` in `time_zone` (DST-stable), others absolute hours. Responses include `rotation.members[{user_id,email}]`, active `overrides` and `on_call {user_id, source: rotation|override, until}`. At most 25 schedules per team.

- `GET /v1/oncall/schedules/{id}/oncall?at=<RFC3339>`: who is on call (`user_id: null` when nobody).
- `GET /v1/oncall/schedules/{id}/shifts?from=&to=`: rotation shifts overlapping the window (default next 30 days, max 366).
- `POST /v1/oncall/schedules/{id}/overrides` `{user_id, starts_at, ends_at}`: takes precedence over the rotation (newest wins on overlap, max 31 days); `DELETE .../overrides/{oid}`.

## Contact channels (who gets paged)
`GET|PUT /v1/me/contacts` `{channel_ids: [...]}`: the signed-in person's channels (max 5, verified only). API keys cannot set these.

## Escalation policies
`POST|GET /v1/escalation-policies`, `GET|PUT|DELETE /v1/escalation-policies/{id}`
```jsonc
{ "name": "Default", "steps": [
  { "target_kind": "schedule", "target_id": "<schedule id>", "wait_minutes": 10 },
  { "target_kind": "user",     "target_id": "<user id>",     "wait_minutes": 15 },
  { "target_kind": "channel",  "target_id": "<channel id>",  "wait_minutes": 0 } ] }
```
Attach a policy with `POST /v1/alert-routes {policy_id, monitor_id?, min_severity?}` (exactly one of `channel_id` / `policy_id`). When an incident opens, step 1 runs immediately; the next step runs after the previous step's `wait_minutes` unless the incident was acknowledged, mitigated or resolved. Timeline entries: `escalated`, `escalation_skipped` (nobody on call / no verified contact), `escalation_exhausted`.

## Signed links (public)
Alert messages contain `…/l/<token>` links for **acknowledge** and **resolve**. `GET` shows a confirmation page (safe for prefetchers); `POST` performs the action. Single use, valid for 12 hours, recorded in the timeline with actor `link`. Route `/l/*` (and `/hb/*`) to the API in the reverse proxy.

## Postmortems
`POST /v1/incidents/{id}/postmortem` generates (or refreshes) the Markdown draft for a **resolved** incident; `GET` reads it; `PUT` edits `{root_cause, impact, action_items: [{title, owner_user_id?, due_date?: YYYY-MM-DD, done}], published}` (publishing needs a root cause; at most 50 items).

## Operating
`VEL_LINK_KEY` (hex, >= 32 bytes, required with the scheduler; `VEL_LINK_KEY_PREVIOUS` verifies links issued before a rotation). Escalation runs every 5 seconds in the scheduler process.
