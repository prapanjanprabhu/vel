-- 0010_scheduler: worker registry, state-change outbox, queue de-duplication.

-- Regional workers authenticate with client certificates (private CA). The registry exists for revocation
-- and health: a certificate whose serial is marked revoked is refused even though it chains to the CA.
-- Global, system-role only (no tenant data).
CREATE TABLE workers (
  serial        text PRIMARY KEY CHECK (serial ~ '^[0-9a-f]{1,64}$'),
  region        text NOT NULL REFERENCES regions(id),
  name          text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  version       text CHECK (length(version) <= 40),
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  revoked_at    timestamptz
);
CREATE INDEX workers_region_idx ON workers (region, last_seen_at);
GRANT SELECT, INSERT, UPDATE ON workers TO vel_system;

-- At most one pending (queued or leased) job per monitor and region: a stalled region cannot accumulate a
-- backlog, and a returning worker never replays hours of stale checks.
CREATE UNIQUE INDEX jobs_one_pending_per_monitor_region
  ON jobs (monitor_id, region) WHERE status IN ('queued', 'leased') AND monitor_id IS NOT NULL;

-- Transactional outbox of confirmed status changes. Step 7 (incidents) and Step 8 (alerts) consume it.
CREATE TABLE monitor_events (
  id             uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id      uuid NOT NULL,
  monitor_id     uuid NOT NULL,
  from_status    text NOT NULL CHECK (from_status IN ('up', 'down', 'unknown')),
  to_status      text NOT NULL CHECK (to_status IN ('up', 'down', 'unknown')),
  at             timestamptz NOT NULL DEFAULT now(),
  region_results jsonb NOT NULL DEFAULT '{}'::jsonb,
  processed_at   timestamptz,
  FOREIGN KEY (tenant_id, monitor_id) REFERENCES monitors (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX monitor_events_pending_idx ON monitor_events (at) WHERE processed_at IS NULL;
SELECT vel_secure_table('monitor_events', 'SELECT', 'SELECT, INSERT, UPDATE');
