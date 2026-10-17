# ADR-0019: On-call, escalation, signed links and postmortems
Status: Accepted (Step 9)

## On-call schedules
- A schedule has a named IANA time zone, **one rotation** (members in order, shift length in hours, handoff wall-clock time, start) and overrides. Resolution is `override (newest wins) > rotation`. Layers are a later extension; the table already allows several rotations but a unique index keeps v1 simple.
- Shift arithmetic is a pure function (`oncall.Rotation`). Shifts that are a whole number of days are measured in **calendar days at the handoff time in the schedule's zone**, so a weekly 09:00 handoff stays at 09:00 across daylight-saving changes (the shift is then 167 or 169 real hours twice a year); other lengths are absolute hours. The start is snapped to the handoff time on its local date. Tested in four zones (two with DST, Auckland with southern DST, Kolkata without). `time/tzdata` is embedded because distroless images ship no zone database.

## Who is paged
- Vel never pages an account e-mail address (those are not verified). A person is paged through **contact channels they attach to themselves** (`PUT /v1/me/contacts`, at most 5, verified channels only, session users only). Any channel type works, so a personal Telegram chat or Slack webhook is as good as e-mail. A user without a verified contact channel is skipped *visibly* in the incident timeline.

## Escalation policies
- Steps (1-10) target a **user**, a **schedule** (whoever is on call at that moment) or a **channel**; `wait_minutes` is how long to wait for an acknowledgement before the next step. A route can point at a policy instead of a channel; opening an incident starts one escalation per matching route (monitor and minimum-severity filters apply).
- The engine (`escalation.Engine`, system role) executes due steps one escalation per transaction under `SKIP LOCKED`, so several instances never page twice. It re-checks the incident first: **acknowledged, mitigated or resolved stops the escalation**. Paging inserts ordinary `notification_deliveries` (idempotent key `esc:<escalation>:<step>:<channel>`), so retries, quotas, logging and secret handling are exactly those of Step 8. Every step leaves `escalated`, `escalation_skipped` or `escalation_exhausted` in the timeline, saying whom it paged or why nobody could be paged.
- Editing a policy during an incident takes effect from the next step (the escalation tracks a step number).

## Signed acknowledge / resolve links (abuse case A8)
- Token `<id>.<expiry>.<signature>`; HMAC-SHA256 over id, tenant, incident, action and expiry with a dedicated key (`VEL_LINK_KEY`, plus `VEL_LINK_KEY_PREVIOUS` during rotation). The signature is verified against the *stored row*, so retargeting a link in the database invalidates it. Links last 12 hours (the table enforces at most 7 days) and are **single use**, claimed atomically; losing a race reports "already used" rather than "invalid".
- **GET shows a confirmation page; only POST acts.** Mail scanners, chat link unfurlers and browsers prefetch GETs and must never acknowledge an incident (tested: repeated GET/HEAD change nothing and consume nothing).
- Pages: `Referrer-Policy: no-referrer` (the token is in the URL), `no-store`, nonce-based CSP with no scripts, `frame-ancestors 'none'`, `noindex`; incident titles are HTML-escaped. Unknown, forged, expired and malformed tokens produce one identical page. Per-IP rate limit.
- Links are created per *delivery and action* with a deterministic id, so retries reuse them. They are offered only while useful: acknowledge + resolve on an open incident, resolve after acknowledgement, none once resolved, never on test or verification messages. The timeline and audit log record actor kind `link`.
- Acting through a link shares the exact state machine of the API (`incidents.Service.Transition`); if someone got there first the page says "already handled" and still consumes the link.

## Postmortem drafts
- `POST /v1/incidents/{id}/postmortem` (resolved incidents only) renders a **template-based** Markdown draft: key-facts table (severity, detection, start/end, duration, time to acknowledge/mitigate/resolve), summary, impact (from the opening event), a chronological timeline and empty sections for root cause, what went well/poorly and action items. All untrusted text (titles, monitor names, notes) is Markdown-escaped and stripped of control characters. Regenerating refreshes only the draft; `root_cause`, `impact`, `action_items` (owner, due date, done) and `published` are edited separately, and publishing requires a root cause.

## Consequences
- A stolen link grants exactly one acknowledge or resolve for 12 hours and nothing else; a forwarded email is the realistic leak, which is why the page asks for a deliberate click and the timeline records "via signed link".
- Escalation to a person depends on that person having set up a contact channel; the product surfaces the gap in the timeline instead of silently failing.
- Only one rotation per schedule; combining layers (follow-the-sun plus a weekend rotation) is done with overrides until layers exist.
