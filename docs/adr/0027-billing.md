# ADR-0027: Billing and plan enforcement (Step 15)

Status: accepted · Date: 2026-10-20

## Context
Vel needs paid plans without ever trusting the browser about what a team has bought, without storing card data, and without making the product depend on a payment provider to run or to be tested. Development, CI and self-hosted installations must work with billing switched off.

## Decisions
1. **The provider's signed webhook is the only thing that changes a subscription.** Checkout and customer-portal sessions are created server-side and only redirect the user to the provider's hosted pages. The plan changes when a verified `customer.subscription.*` event arrives, never because a page said so. The API role has read-only access to its own subscription row; only the system role, inside the webhook processor, writes it.
2. **Provider: Stripe, behind a small interface.** Stripe is the documented first provider (the schema also allows `razorpay`). The processor, signature check and entitlement rules are provider-independent apart from the event field names, and checkout/portal go through a `Sessions` interface so tests and other providers do not need the real service. All provider access is optional: with no `VEL_STRIPE_*` settings, billing endpoints answer "not configured", plans are set by the operator, and every limit still applies.
3. **Webhook hardening.** Signature `t=…,v1=…` is HMAC-SHA256 over `t.body` with any of several secrets (rotation), constant-time compared, with a 5-minute tolerance to bound replay. Verification happens on the exact raw bytes before anything is parsed or stored. Every rejection returns the same 400 body. Body limit 256 KiB; per-IP rate limit. Rejected deliveries are not stored.
4. **Idempotent and order-safe.** `billing_events (provider, provider_event_id)` is unique; an event is claimed and applied in one transaction, so a crash re-processes it and a duplicate or concurrent delivery applies once (tested with six parallel deliveries). Each subscription remembers the provider timestamp of the newest event applied; older events are recorded as `stale` and change nothing. If the provider's timestamps tie, the later arrival wins.
5. **One team, one live subscription, one owner.** A provider customer and a subscription id are unique across teams (partial unique indexes). The team comes from the `tenant_id` we put in the checkout session metadata and is cross-checked against what we already know: an event naming a different team than the one that owns the subscription is ignored. Unknown teams, malformed metadata, unknown event types, unknown statuses and unmapped price ids grant nothing (an unmapped price leaves the team on the free plan and logs a warning).
6. **Entitlement is a pure function** (`Entitled`): `active` and `trialing` grant the paid plan; `past_due` keeps it for 7 days from the first failure, then the team falls back to free; `unpaid`, `incomplete`, `canceled` and anything unknown mean free. A periodic reconcile task applies expiry of grace periods and repairs drift. Teams without a subscription row are untouched, so an operator can still grant a plan by hand.
7. **Limits are enforced where resources are created, from the database plan.** Monitors and minimum interval (existing), status pages, security-watch domains and browser checks all read `plans.limits` for the team inside the creating transaction, serialised per team so concurrent requests cannot race past the limit. Plan-limit answers are uniformly `402 plan_limit`.
8. **Downgrades never delete.** When a team falls below its usage, everything keeps running and nothing is removed; creation of more is blocked and the billing page lists what is over the limit. Deleting a customer's monitors because a card failed would be the worse failure.
9. **Privacy.** Only a summary of each event is kept (type, subscription id, status, price id, outcome), never the raw payload, which can contain e-mail addresses and card metadata; processed events are pruned after 400 days. Vel stores no card data and has no card form.
10. **Audit.** Plan changes (`billing.plan.change`, actor `system/billing`), checkout starts and portal opens are written to the tamper-evident log.

## Not done (stated honestly)
- **Never run against a live Stripe account.** Signature and event handling follow Stripe's documentation and are tested with fixtures built from it, including the newer layout that puts the billing period on the subscription item and the invoice's nested subscription reference. The checkout and portal calls were exercised against a local fake. Before launch: test mode, `stripe listen`, and the checklist in `docs/billing.md`. Field names and API versions may differ in detail.
- **Usage metering** (per-run browser-check quotas, per-message alert quotas) is not implemented; plans limit counts of resources, not volumes. `usage_counters` remains unused.
- **Taxes, invoices, proration, coupons and currency** are the provider's job (hosted checkout and portal); Vel shows no prices because they live in the provider.
- **Seat limits** exist in `plans.limits.members` but cannot be hit yet: teams have only their owner until member invitations exist.
- **Razorpay** is in the schema but has no adapter.

## Attacker's view
| Goal | Attempt | Outcome |
|---|---|---|
| Get a paid plan for free | Call an API with `plan: "scale"`, tamper with the client | The API has no endpoint that sets a plan; limits are read from the database. |
| Forge a webhook | Post a made-up `subscription.created` | Wrong or missing signature → identical 400, nothing stored. |
| Replay a captured webhook | Resend a valid delivery | Older than 5 minutes → rejected; within it → `duplicate`, no effect. |
| Downgrade someone, or upgrade yourself via out-of-order events | Deliver an old `updated` after a newer one | Older timestamps are recorded as stale and ignored. |
| Steal another team's subscription | Use their customer or subscription id in your checkout metadata | Unique customer/subscription indexes; events naming a different team than the owner are ignored. |
| Keep a paid plan without paying | Let the payment fail | 7-day grace, then the reconcile task returns the team to free. |
| Exhaust limits by racing | Fire many creates at once | Creation takes a per-team lock and counts inside the transaction. |
| Learn customer data from billing tables | Read events | Only a minimal summary is stored, and only the system role can read it. |
