# Billing (Step 15)

Design and threat analysis: [ADR-0027](adr/0027-billing.md). Code: `api/internal/billing`, migration `0019`, UI at `/billing`.

## Plans
| Plan | Monitors | Min interval | Status pages | Security domains | Browser checks |
|---|---|---|---|---|---|
| Free | 5 | 5 min | 1 | 1 | 0 |
| Team | 50 | 1 min | 5 | 5 | 5 |
| Scale | 250 | 1 min | 20 | 25 | 25 |

The numbers live in the `plans` table (`limits` JSON), not in code. Limits are checked on creation, from the team's current plan, and answered `402 plan_limit`. A downgrade never deletes anything; it only blocks adding more.

## Configuration (all optional)
| Variable | Meaning |
|---|---|
| `VEL_STRIPE_WEBHOOK_SECRETS` | Comma-separated signing secrets (two during rotation). Without it the webhook route is not served. |
| `VEL_STRIPE_SECRET_KEY` | Restricted API key allowed to create Checkout and Billing Portal sessions only. Prefer `VEL_STRIPE_SECRET_KEY_FILE`. |
| `VEL_STRIPE_PRICES` | `team=price_…,scale=price_…`: which provider price buys which plan. |
| `VEL_STRIPE_API` | API base, default `https://api.stripe.com` (https only). |

With none of these set, `/v1/billing` still reports plan and usage, checkout answers `501 billing_not_configured`, and an operator can change `tenants.plan_id` directly.

## API (owner only)
| Route | Notes |
|---|---|
| `GET /v1/billing` | Plan, limits, usage, over-limit list, subscription status, period end, grace deadline, plans that can be bought. |
| `POST /v1/billing/checkout` | `{plan}` → `{url}` of the hosted checkout. 422 for unknown or unpriced plans or when already subscribed; 501 when not configured; 502 if the provider is down. |
| `POST /v1/billing/portal` | → `{url}` of the customer portal (change plan, payment method, invoices, cancel). 409 until the team has a subscription. |
| `POST /v1/billing/webhook/stripe` | Provider only. Signed. 200 `{outcome}` (`applied`, `duplicate`, `stale`, `ignored`), 400 for any rejection, 5xx so the provider retries. |

## Events used
`customer.subscription.created|updated|deleted` (authoritative) and `invoice.payment_failed` (starts the grace period). Everything else is acknowledged and ignored. The team is identified by `metadata.tenant_id`, which Vel sets through `subscription_data[metadata][tenant_id]` when it creates the checkout session.

## Trying it without a payment provider
```
# 1. start the API with a webhook secret (dev only; never reuse a real one)
VEL_STRIPE_WEBHOOK_SECRETS=whsec_dev_0123456789abcdef VEL_STRIPE_PRICES=team=price_team,scale=price_scale bash scripts/run-api-dev.sh
# 2. play a subscription through the real webhook
node scripts/billing-simulate.mjs <tenant-uuid> created team       # plan becomes Team
node scripts/billing-simulate.mjs <tenant-uuid> payment_failed      # 7-day grace
node scripts/billing-simulate.mjs <tenant-uuid> deleted             # back to Free
```
The tenant id is on `GET /v1/me`.

## Before going live (not yet done)
1. Stripe **test mode**: create Team and Scale prices, set `VEL_STRIPE_PRICES`, add the webhook endpoint for the four event types, and run `stripe listen --forward-to` against a staging API.
2. Buy, upgrade, fail a payment (test card `4000 0000 0000 0341`), cancel, and confirm each moves the plan; confirm the portal link works.
3. Confirm the event field names against the API version your account uses (the period end moved onto the subscription item in newer versions; both are handled).
4. Set the webhook secret and API key from the secrets store (sops/age), not the environment file.
5. Decide how long a failed payment keeps access (`PastDueGrace`, 7 days).

## Tests
`cd api && bash ../scripts/test-db.sh ./internal/billing`: signature (rotation, replay, tamper, malformed), event parsing for both API layouts, entitlement table, forged and oversized deliveries, lifecycle, duplicates (including concurrent), out-of-order events, payment failure and recovery, unmapped prices and teams, cross-team hijack attempts, checkout/portal, isolation and privacy. `cd web && npm test` covers the page.
