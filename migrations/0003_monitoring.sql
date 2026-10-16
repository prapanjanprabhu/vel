-- 0003_monitoring: monitors, state, job queue, check results (partitioned), heartbeats, maintenance.
-- Child references use composite (tenant_id, id) foreign keys so a row can never point at another
-- tenant's parent (plain FKs bypass RLS and would allow cross-tenant references).

CREATE TABLE monitors (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  type        text NOT NULL CHECK (type IN ('http', 'keyword', 'ssl', 'tcp', 'heartbeat')),
  target      text NOT NULL CHECK (length(target) <= 2048),
  interval_s  int  NOT NULL DEFAULT 300 CHECK (interval_s BETWEEN 60 AND 86400),
  timeout_s   int  NOT NULL DEFAULT 10 CHECK (timeout_s BETWEEN 1 AND 60),
  config      jsonb NOT NULL DEFAULT '{}'::jsonb,
  regions     text[] NOT NULL DEFAULT ARRAY['in', 'eu', 'us'],
  paused      boolean NOT NULL DEFAULT false,
  next_run_at timestamptz NOT NULL DEFAULT now(),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);
CREATE INDEX monitors_due_idx ON monitors (next_run_at) WHERE NOT paused;
SELECT vel_secure_table('monitors', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT, UPDATE');

CREATE TABLE monitor_state (
  monitor_id     uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL,
  status         text NOT NULL DEFAULT 'unknown' CHECK (status IN ('up', 'down', 'unknown')),
  since          timestamptz NOT NULL DEFAULT now(),
  region_results jsonb NOT NULL DEFAULT '{}'::jsonb,
  updated_at     timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, monitor_id) REFERENCES monitors (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('monitor_state', 'SELECT', 'SELECT, INSERT, UPDATE');

-- The SKIP LOCKED queue (ADR-0003). Workers never touch this table; the API's system role does.
CREATE TABLE jobs (
  id               uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id        uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kind             text NOT NULL CHECK (kind IN ('check', 'synthetic', 'watch')),
  region           text NOT NULL REFERENCES regions(id),
  monitor_id       uuid,
  payload          jsonb NOT NULL DEFAULT '{}'::jsonb,
  run_at           timestamptz NOT NULL DEFAULT now(),
  status           text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'leased', 'done', 'dead')),
  lease_id         uuid,
  lease_expires_at timestamptz,
  attempts         int NOT NULL DEFAULT 0,
  created_at       timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, monitor_id) REFERENCES monitors (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX jobs_claim_idx ON jobs (region, run_at) WHERE status = 'queued';
CREATE INDEX jobs_lease_idx ON jobs (lease_expires_at) WHERE status = 'leased';
SELECT vel_secure_table('jobs', NULL, 'SELECT, INSERT, UPDATE, DELETE');

-- Raw results: daily range partitions, retention 7 days (ADR-0012).
CREATE TABLE check_results (
  id          uuid NOT NULL DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL,
  monitor_id  uuid NOT NULL,
  region      text NOT NULL REFERENCES regions(id),
  checked_at  timestamptz NOT NULL,
  ok          boolean NOT NULL,
  status_code int,
  latency_ms  int,
  ttfb_ms     int,
  error_class text CHECK (length(error_class) <= 64),
  cert_not_after timestamptz,
  bytes       int,
  PRIMARY KEY (id, checked_at),
  FOREIGN KEY (tenant_id, monitor_id) REFERENCES monitors (tenant_id, id) ON DELETE CASCADE
) PARTITION BY RANGE (checked_at);
CREATE INDEX check_results_monitor_idx ON check_results (monitor_id, checked_at DESC);
SELECT vel_secure_table('check_results', 'SELECT', 'SELECT, INSERT');

CREATE TABLE check_rollups_hourly (
  tenant_id   uuid NOT NULL,
  monitor_id  uuid NOT NULL,
  region      text NOT NULL REFERENCES regions(id),
  hour        timestamptz NOT NULL,
  up_count    int NOT NULL CHECK (up_count >= 0),
  total_count int NOT NULL CHECK (total_count >= up_count),
  p50_ms      int,
  p95_ms      int,
  PRIMARY KEY (monitor_id, region, hour),
  FOREIGN KEY (tenant_id, monitor_id) REFERENCES monitors (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('check_rollups_hourly', 'SELECT', 'SELECT, INSERT, UPDATE, DELETE');

CREATE TABLE heartbeats (
  monitor_id       uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL,
  token_hash       bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  expected_every_s int NOT NULL CHECK (expected_every_s BETWEEN 60 AND 604800),
  grace_s          int NOT NULL DEFAULT 60 CHECK (grace_s BETWEEN 0 AND 86400),
  last_ping_at     timestamptz,
  FOREIGN KEY (tenant_id, monitor_id) REFERENCES monitors (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('heartbeats', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT, UPDATE');

CREATE TABLE maintenance_windows (
  id             uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name           text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  starts_at      timestamptz NOT NULL,
  ends_at        timestamptz NOT NULL,
  recurrence     text NOT NULL DEFAULT 'none' CHECK (recurrence IN ('none', 'weekly')),
  suppress_alerts boolean NOT NULL DEFAULT true,
  created_by     uuid,
  created_at     timestamptz NOT NULL DEFAULT now(),
  CHECK (ends_at > starts_at),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, created_by) REFERENCES memberships (tenant_id, user_id)
);
SELECT vel_secure_table('maintenance_windows', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

CREATE TABLE maintenance_window_monitors (
  tenant_id  uuid NOT NULL,
  window_id  uuid NOT NULL,
  monitor_id uuid NOT NULL,
  PRIMARY KEY (window_id, monitor_id),
  FOREIGN KEY (tenant_id, window_id) REFERENCES maintenance_windows (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, monitor_id) REFERENCES monitors (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('maintenance_window_monitors', 'SELECT, INSERT, DELETE', 'SELECT');
