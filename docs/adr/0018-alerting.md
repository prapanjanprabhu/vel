# ADR-0018: Alerting
Status: Accepted (Step 8)

## Decisions
- **Channels**: email, Telegram, Slack, webhook. Configuration is validated strictly per kind (`send.Validate`) and then **encrypted with the tenant's data key** (AES-256-GCM, ADR-0008) with the tenant, table, column and row id as AAD. A database dump reveals no bot tokens, webhook URLs or signing secrets, and a ciphertext copied to another channel or tenant refuses to decrypt (tested). APIs return only a non-secret summary (address, chat id, host); webhook signing secrets are shown once.
- **Verification before sending**: an e-mail channel is unverified until the recipient enters a 6-digit code mailed to it (30-minute expiry, 5 attempts, resend at most once a minute and 10 per hour). Attempts are committed *before* the code is compared, so parallel guessing cannot exceed the limit. Incident notifications to an unverified address are recorded as `suppressed`, never sent (abuse case A10: Vel must not become a spam relay). Slack/Telegram/webhook secrets are themselves proof of control.
- **Routes** (`alert_routes`): a channel, an optional monitor (none = all) and a minimum severity. A team has at most 25 channels and 200 routes.
- **Fan-out** (`Dispatcher.Fanout`, system role): incident timeline events `opened`, `acknowledged`, `mitigated`, `resolved` and `auto_resolved` become deliveries. Each event is claimed atomically by inserting into `incident_event_fanout` (first writer wins), so several API instances never double-route and a crash cannot leave half a fan-out (same transaction). `(tenant, event, channel)` is also a unique key, so the operation is idempotent. Notes and edits never notify. Events older than a day are ignored.
- **Delivery** (`Dispatcher.Deliver`): due rows are claimed with `FOR UPDATE SKIP LOCKED` and leased for 5 minutes by pushing `next_attempt_at` forward, so a crashed instance's work becomes due again. Retryable failures (network, 5xx, 408, 429) back off 30 s, 2 min, 10 min, 30 min (+/-20 % jitter) for at most 5 attempts; permanent ones (4xx, bad configuration, unverified) fail at once. Notifications older than 2 hours expire instead of announcing an outage late.
- **Abuse limits**: 300 notifications per team and 60 per channel per hour (excess is `suppressed` with a reason), 5 test messages per channel per hour.
- **Outbound safety**: Slack URLs must match `https://hooks.slack.com/...`; webhook URLs go through `safenet` at creation *and again on every send* (stored configuration is not trusted); no redirects, 10 s timeout, response bodies ignored. Errors are reduced to a class (`timeout`, `http_503`, `blocked`, ...) because Go's transport errors embed the request URL, which contains the Telegram bot token or Slack secret path. Unexpected errors are stored as `internal`.
- **Content safety**: control characters are stripped from every user-influenced field; Slack text is escaped (`& < >`, so `<!channel>` and link injection are inert); Telegram is sent without a parse mode; e-mail subjects are RFC 2047 encoded, bodies are quoted-printable plain text, recipients are re-validated before connecting, and SMTP never downgrades: STARTTLS is required unless the server is loopback in development.
- **Webhooks** carry `X-Vel-Delivery` (stable id for receiver de-duplication), `X-Vel-Timestamp` and `X-Vel-Signature: v1=<hex HMAC-SHA256(secret, timestamp + "." + body)>`; receivers should reject timestamps older than a few minutes.
- **Delivery log**: `notification_deliveries` (status, attempts, error class, timestamps) is exposed through `GET /v1/notification-deliveries` with filters and cursor pagination.

## Consequences
- At-least-once delivery: a crash between a successful send and recording it causes one duplicate, which is why webhooks carry the delivery id. E-mail has no such key beyond the Message-ID.
- Telegram/Slack messages link to the dashboard (`/incidents/<id>`, Step 10). Acknowledge/resolve buttons use the signed links of Step 9.
- Worker and region health alerts ("a region stopped polling") are not incident events yet; they reuse this pipeline when added.

## Rejected
Storing channel secrets in plaintext behind RLS only; sending directly from the request path (no retries, slow requests); a general notification queue service (the Postgres outbox is enough at this scale).
