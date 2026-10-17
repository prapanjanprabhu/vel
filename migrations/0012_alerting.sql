-- 0012_alerting: delivery bookkeeping, event fan-out claims, email verification codes.

-- What a delivery is about. Incident notifications reference the timeline event that caused them; the
-- (tenant_id, dedup_key) unique constraint from 0004 makes "event x channel" idempotent.
ALTER TABLE notification_deliveries
  ADD COLUMN event_id uuid,
  ADD COLUMN kind     text NOT NULL DEFAULT 'opened'
        CHECK (kind IN ('opened', 'acknowledged', 'mitigated', 'resolved', 'verification', 'test')),
  ADD COLUMN sent_at  timestamptz;
CREATE INDEX notification_deliveries_tenant_time_idx ON notification_deliveries (tenant_id, created_at DESC);
CREATE INDEX notification_deliveries_channel_time_idx ON notification_deliveries (channel_id, created_at DESC);

-- Tenant users enqueue verification and test messages for their own channels; the dispatcher (system role)
-- does everything else.
GRANT INSERT ON notification_deliveries TO vel_api;

-- Atomic claim of an incident event for fan-out: whoever inserts the row owns the work, so several API
-- instances never fan the same event out twice and a crash leaves no half-done state (same transaction).
CREATE TABLE incident_event_fanout (
  event_id   uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  claimed_at timestamptz NOT NULL DEFAULT now(),
  routed     int NOT NULL DEFAULT 0
);
SELECT vel_secure_table('incident_event_fanout', NULL, 'SELECT, INSERT, UPDATE, DELETE');

-- Email channels must prove the recipient controls the mailbox before we send anything else to it
-- (abuse case A10: Vel must not become a spam relay). The code is stored encrypted with the tenant's data key.
CREATE TABLE channel_verifications (
  channel_id uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL,
  code_enc   bytea NOT NULL,
  expires_at timestamptz NOT NULL,
  attempts   int NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, channel_id) REFERENCES alert_channels (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('channel_verifications', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

-- At most 25 channels per team is enforced in the application; routes are small.
CREATE INDEX alert_routes_tenant_idx ON alert_routes (tenant_id);
