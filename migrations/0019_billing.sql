-- 0019_billing: subscription state driven only by verified provider webhooks (Step 15, ADR-0027).
-- subscriptions, billing_events and usage_counters come from 0007. Tenants never write any of this: the API role
-- may only read its own subscription row; the system role applies webhook events.

ALTER TABLE subscriptions
  DROP CONSTRAINT subscriptions_status_check,
  ADD CONSTRAINT subscriptions_status_check CHECK (status IN ('incomplete', 'trialing', 'active', 'past_due', 'unpaid', 'canceled')),
  ADD COLUMN last_event_at       timestamptz,          -- provider timestamp of the newest event applied (ordering guard)
  ADD COLUMN cancel_at_period_end boolean NOT NULL DEFAULT false,
  ADD COLUMN past_due_since      timestamptz,          -- start of the payment grace period
  ADD COLUMN provider_price_id   text CHECK (length(provider_price_id) <= 100),
  ADD COLUMN paid_plan_id        text REFERENCES plans(id); -- the plan the price maps to (plan_id is the effective one)

-- A provider customer or subscription can belong to one team only.
CREATE UNIQUE INDEX subscriptions_customer_uniq ON subscriptions (provider, provider_customer_id) WHERE provider_customer_id IS NOT NULL;
CREATE UNIQUE INDEX subscriptions_subscription_uniq ON subscriptions (provider, provider_subscription_id) WHERE provider_subscription_id IS NOT NULL;

-- Only a minimal, non-personal summary of each event is kept (never the raw payload, which can hold e-mail
-- addresses and card details). The unique (provider, provider_event_id) key makes processing idempotent.
ALTER TABLE billing_events
  ADD COLUMN event_type    text CHECK (length(event_type) <= 100),
  ADD COLUMN event_created timestamptz,
  ADD COLUMN tenant_id     uuid REFERENCES tenants(id) ON DELETE SET NULL,
  ADD COLUMN outcome       text CHECK (length(outcome) <= 200);
CREATE INDEX billing_events_tenant_idx ON billing_events (tenant_id, received_at DESC) WHERE tenant_id IS NOT NULL;
GRANT DELETE ON billing_events TO vel_system;  -- retention: processed events older than 400 days are pruned
