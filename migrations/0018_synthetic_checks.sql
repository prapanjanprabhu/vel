-- 0018_synthetic_checks: sandboxed browser checks (Step 14, ADR-0026).
-- Builds on synthetic_checks, synthetic_variables and synthetic_runs from 0006. A check always belongs to a
-- verified watched domain and may only visit that host (and its subdomains).

ALTER TABLE synthetic_checks
  ADD COLUMN domain_id   uuid NOT NULL,
  ADD COLUMN next_run_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN last_run_at timestamptz,
  ADD COLUMN last_ok     boolean,
  ADD COLUMN run_requested_at timestamptz,
  ADD COLUMN updated_at  timestamptz NOT NULL DEFAULT now(),
  ADD CONSTRAINT synthetic_checks_domain_fk FOREIGN KEY (tenant_id, domain_id) REFERENCES watched_domains (tenant_id, id) ON DELETE CASCADE,
  ADD CONSTRAINT synthetic_checks_steps_size CHECK (jsonb_typeof(steps) = 'object' AND pg_column_size(steps) <= 40000),
  ADD CONSTRAINT synthetic_checks_regions_ok CHECK (cardinality(regions) BETWEEN 1 AND 3);
CREATE INDEX synthetic_checks_due_idx ON synthetic_checks (next_run_at) WHERE NOT paused;
-- The scheduler (system role) only moves the schedule and the last result; it cannot change what a check does.
GRANT UPDATE (next_run_at, last_run_at, last_ok) ON synthetic_checks TO vel_system;

-- Test-account values are stored encrypted (envelope encryption, AAD-bound to tenant, table, column and row).
ALTER TABLE synthetic_variables
  ADD CONSTRAINT synthetic_variables_size CHECK (length(value_enc) <= 4096);

-- One queued or leased run per check and region at a time: a stalled runner cannot build a backlog.
CREATE TABLE synthetic_jobs (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  lease_id    uuid,
  tenant_id   uuid NOT NULL,
  check_id    uuid NOT NULL,
  region      text NOT NULL REFERENCES regions(id),
  status      text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'leased', 'done', 'dead')),
  run_at      timestamptz NOT NULL DEFAULT now(),
  lease_until timestamptz,
  attempts    int NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  created_at  timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, check_id) REFERENCES synthetic_checks (tenant_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX synthetic_jobs_one_pending ON synthetic_jobs (check_id, region) WHERE status IN ('queued', 'leased');
CREATE UNIQUE INDEX synthetic_jobs_lease_idx ON synthetic_jobs (lease_id) WHERE lease_id IS NOT NULL;
CREATE INDEX synthetic_jobs_claim_idx ON synthetic_jobs (region, run_at) WHERE status IN ('queued', 'leased');
SELECT vel_secure_table('synthetic_jobs', NULL, 'SELECT, INSERT, UPDATE, DELETE');

ALTER TABLE synthetic_runs
  ADD COLUMN steps  jsonb NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN worker text CHECK (length(worker) <= 63);
CREATE INDEX synthetic_runs_check_idx ON synthetic_runs (check_id, started_at DESC);

-- Failure screenshots: small PNGs, kept for 7 days, readable only by the owning tenant.
CREATE TABLE synthetic_screenshots (
  run_id     uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  png        bytea NOT NULL CHECK (length(png) BETWEEN 8 AND 614400),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX synthetic_screenshots_age_idx ON synthetic_screenshots (created_at);
SELECT vel_secure_table('synthetic_screenshots', 'SELECT', 'SELECT, INSERT, DELETE');
