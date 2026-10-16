-- 0004_alerting_incidents: channels, escalation, on-call, incidents, postmortems, signed links, deliveries.

CREATE TABLE alert_channels (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  kind        text NOT NULL CHECK (kind IN ('email', 'telegram', 'slack', 'webhook')),
  config_enc  bytea NOT NULL,           -- envelope-encrypted (ADR-0008); never plaintext
  key_id      text NOT NULL,
  verified_at timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);
SELECT vel_secure_table('alert_channels', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

CREATE TABLE escalation_policies (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);
SELECT vel_secure_table('escalation_policies', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

CREATE TABLE oncall_schedules (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  time_zone  text NOT NULL DEFAULT 'UTC' CHECK (length(time_zone) <= 64),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);
SELECT vel_secure_table('oncall_schedules', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

CREATE TABLE oncall_rotations (
  id             uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id      uuid NOT NULL,
  schedule_id    uuid NOT NULL,
  shift_length_h int  NOT NULL CHECK (shift_length_h BETWEEN 1 AND 24 * 31),
  handoff_time   time NOT NULL DEFAULT '09:00',
  start_at       timestamptz NOT NULL,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, schedule_id) REFERENCES oncall_schedules (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('oncall_rotations', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

CREATE TABLE oncall_rotation_members (
  tenant_id   uuid NOT NULL,
  rotation_id uuid NOT NULL,
  position    int  NOT NULL CHECK (position >= 0),
  user_id     uuid NOT NULL,
  PRIMARY KEY (rotation_id, position),
  FOREIGN KEY (tenant_id, rotation_id) REFERENCES oncall_rotations (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, user_id) REFERENCES memberships (tenant_id, user_id) ON DELETE CASCADE
);
SELECT vel_secure_table('oncall_rotation_members', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

CREATE TABLE oncall_overrides (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL,
  schedule_id uuid NOT NULL,
  user_id     uuid NOT NULL,
  starts_at   timestamptz NOT NULL,
  ends_at     timestamptz NOT NULL,
  CHECK (ends_at > starts_at),
  FOREIGN KEY (tenant_id, schedule_id) REFERENCES oncall_schedules (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, user_id) REFERENCES memberships (tenant_id, user_id) ON DELETE CASCADE
);
SELECT vel_secure_table('oncall_overrides', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

-- target_id is polymorphic (user | schedule | channel); the application validates it in-tenant.
CREATE TABLE escalation_steps (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id    uuid NOT NULL,
  policy_id    uuid NOT NULL,
  step_no      int  NOT NULL CHECK (step_no >= 1),
  target_kind  text NOT NULL CHECK (target_kind IN ('user', 'schedule', 'channel')),
  target_id    uuid NOT NULL,
  wait_minutes int  NOT NULL DEFAULT 5 CHECK (wait_minutes BETWEEN 0 AND 1440),
  UNIQUE (policy_id, step_no),
  FOREIGN KEY (tenant_id, policy_id) REFERENCES escalation_policies (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('escalation_steps', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

CREATE TABLE alert_routes (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id    uuid NOT NULL,
  monitor_id   uuid,                         -- NULL = every monitor in the tenant
  channel_id   uuid,
  policy_id    uuid,
  min_severity text NOT NULL DEFAULT 'minor' CHECK (min_severity IN ('minor', 'major', 'critical')),
  CHECK (channel_id IS NOT NULL OR policy_id IS NOT NULL),
  FOREIGN KEY (tenant_id, monitor_id) REFERENCES monitors (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, channel_id) REFERENCES alert_channels (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, policy_id)  REFERENCES escalation_policies (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('alert_routes', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

CREATE TABLE incidents (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  monitor_id      uuid,
  title           text NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
  severity        text NOT NULL DEFAULT 'major' CHECK (severity IN ('minor', 'major', 'critical')),
  state           text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'acknowledged', 'mitigated', 'resolved')),
  owner_user_id   uuid,
  opened_at       timestamptz NOT NULL DEFAULT now(),
  acknowledged_at timestamptz,
  mitigated_at    timestamptz,
  resolved_at     timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, monitor_id)     REFERENCES monitors (tenant_id, id) ON DELETE SET NULL (monitor_id),
  FOREIGN KEY (tenant_id, owner_user_id)  REFERENCES memberships (tenant_id, user_id) ON DELETE SET NULL (owner_user_id)
);
-- At most one unresolved incident per monitor (deduplication at the storage layer).
-- Scoped by tenant_id so a unique violation can never reveal another tenant's data; the composite
-- foreign key then rejects references to monitors outside the caller's tenant.
CREATE UNIQUE INDEX incidents_one_open_per_monitor
  ON incidents (tenant_id, monitor_id) WHERE state <> 'resolved' AND monitor_id IS NOT NULL;
SELECT vel_secure_table('incidents', 'SELECT, INSERT, UPDATE', 'SELECT, INSERT, UPDATE');

CREATE TABLE incident_events (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL,
  incident_id uuid NOT NULL,
  at          timestamptz NOT NULL DEFAULT now(),
  actor_kind  text NOT NULL CHECK (actor_kind IN ('user', 'system', 'link', 'api')),
  actor_id    uuid,
  kind        text NOT NULL CHECK (length(kind) <= 40),
  body        text NOT NULL DEFAULT '' CHECK (length(body) <= 5000),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX incident_events_idx ON incident_events (incident_id, at);
-- Timeline is append-only for the API role (no UPDATE/DELETE grants).
SELECT vel_secure_table('incident_events', 'SELECT, INSERT', 'SELECT, INSERT');

CREATE TABLE postmortems (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id    uuid NOT NULL,
  incident_id  uuid NOT NULL UNIQUE,
  draft        text NOT NULL DEFAULT '',
  root_cause   text NOT NULL DEFAULT '',
  impact       text NOT NULL DEFAULT '',
  action_items jsonb NOT NULL DEFAULT '[]'::jsonb,
  published    boolean NOT NULL DEFAULT false,
  updated_at   timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('postmortems', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT, INSERT');

-- Signed, single-use, expiring ack/resolve links (A8). Only the random id is in the URL;
-- the HMAC/signature is verified before this row is consulted.
CREATE TABLE signed_links (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL,
  incident_id   uuid NOT NULL,
  action        text NOT NULL CHECK (action IN ('acknowledge', 'resolve')),
  recipient_ref text NOT NULL CHECK (length(recipient_ref) <= 200),
  expires_at    timestamptz NOT NULL,
  used_at       timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('signed_links', NULL, 'SELECT, INSERT, UPDATE');

CREATE TABLE notification_deliveries (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id       uuid NOT NULL,
  incident_id     uuid,
  channel_id      uuid NOT NULL,
  dedup_key       text NOT NULL CHECK (length(dedup_key) <= 200),
  status          text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed', 'suppressed')),
  attempts        int NOT NULL DEFAULT 0,
  last_error      text CHECK (length(last_error) <= 500),
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, dedup_key),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, channel_id)  REFERENCES alert_channels (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX notification_deliveries_due_idx ON notification_deliveries (next_attempt_at) WHERE status = 'pending';
SELECT vel_secure_table('notification_deliveries', 'SELECT', 'SELECT, INSERT, UPDATE');
