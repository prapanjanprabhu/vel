# Alerting API (v1)

Auth as in `auth-api.md`. Reading needs `alert:read` (viewer+); changes need `alert:write` (member+).

## Channels
`POST /v1/alert-channels` `{name, kind, config}`; kinds and configuration:

| kind | config | notes |
|---|---|---|
| `email` | `{"to": "oncall@example.com"}` | one address per channel; **must be verified** |
| `telegram` | `{"bot_token": "...", "chat_id": "-100123" \| "@channel"}` | plain text, no parse mode |
| `slack` | `{"webhook_url": "https://hooks.slack.com/services/..."}` | incoming webhook |
| `webhook` | `{"url": "https://...", "secret"?: "16-200 chars"}` | signed JSON; the secret is generated if omitted and returned once as `signing_secret` |

Other endpoints: `GET /v1/alert-channels`, `GET|PATCH|DELETE /v1/alert-channels/{id}` (PATCH renames only; to change configuration create a new channel), `POST /v1/alert-channels/{id}/verify` `{code}`, `POST /v1/alert-channels/{id}/verify/resend`, `POST /v1/alert-channels/{id}/test` (202, queued; 5 per hour). Responses contain `summary` (address, chat id or host), never secrets.

## Routes
`POST /v1/alert-routes` `{channel_id, monitor_id?, min_severity?: minor|major|critical}`; `GET /v1/alert-routes`; `DELETE /v1/alert-routes/{id}`. No `monitor_id` = every monitor. A team without routes gets no alerts.

## Delivery log
`GET /v1/notification-deliveries?incident_id=&channel_id=&status=pending|sent|failed|suppressed&limit=&after=` -> `{deliveries:[{id, incident_id, channel_id, kind, status, attempts, last_error, created_at, sent_at}], next_cursor}`.
`kind`: `opened`, `acknowledged`, `mitigated`, `resolved`, `verification`, `test`. `last_error` is a short class such as `timeout`, `http_503`, `blocked`, `smtp_recipient_rejected`, `expired`, `channel not verified`.

## Webhook payload
```json
{ "id": "<delivery uuid>", "type": "incident.opened", "created_at": "2026-10-17T10:00:00Z",
  "incident": {"id": "...", "title": "API is down", "severity": "major", "state": "open"},
  "monitor": {"name": "api"}, "detail": "Confirmed down by quorum. Failing regions: eu (timeout).",
  "link": "https://app.example.com/incidents/..." }
```
Headers: `X-Vel-Event`, `X-Vel-Delivery`, `X-Vel-Timestamp`, `X-Vel-Signature: v1=<hex>`. Verify with `hex(HMAC-SHA256(secret, timestamp + "." + rawBody))`, compare in constant time and reject old timestamps. Treat `id` as an idempotency key: delivery is at-least-once.

## Operating
Set `VEL_SMTP_ADDR`, `VEL_SMTP_FROM`, `VEL_SMTP_USERNAME`, `VEL_SMTP_PASSWORD` (or `_FILE`), `VEL_SMTP_TLS` (`starttls` default, `tls`, or `none` for loopback only). Without SMTP settings, e-mail channels cannot be created. The scheduler process runs fan-out and delivery every 2 seconds. For local development `scripts/dev-bootstrap.sh` points e-mail at Mailpit (http://127.0.0.1:8025).
