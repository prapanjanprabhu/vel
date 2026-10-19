-- 0017_security_watch: domain and website security watch (Step 13, ADR-0024).
-- Builds on the tables from 0006 (watched_domains, dns_snapshots, ct_findings, tls_grades, header_scans,
-- port_snapshots, content_hashes, weekly_digests). Nothing here is scanned until watched_domains.verified_at is set.

ALTER TABLE watched_domains
  ADD COLUMN last_checked_at          timestamptz,
  ADD COLUMN verify_failures          int NOT NULL DEFAULT 0 CHECK (verify_failures >= 0),
  ADD COLUMN dns_record_types         text[] NOT NULL DEFAULT ARRAY['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT']
        CHECK (cardinality(dns_record_types) BETWEEN 1 AND 6 AND dns_record_types <@ ARRAY['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT']::text[]),
  -- Exposed-port checks are opt-in: an admin must authorise them for this verified domain.
  ADD COLUMN port_scan_authorized_at  timestamptz,
  ADD COLUMN port_scan_authorized_by  uuid,
  ADD COLUMN scan_requested_at        timestamptz;

-- Pages and files whose content is fingerprinted (paths on the verified host only).
CREATE TABLE watched_urls (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id  uuid NOT NULL,
  domain_id  uuid NOT NULL,
  path       text NOT NULL CHECK (length(path) BETWEEN 1 AND 200 AND path ~ '^/[A-Za-z0-9/._~%-]*$'),
  mode       text NOT NULL DEFAULT 'static' CHECK (mode IN ('static', 'dynamic')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (domain_id, path),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, domain_id) REFERENCES watched_domains (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('watched_urls', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

ALTER TABLE content_hashes
  ADD COLUMN status_code    int,
  ADD COLUMN size_bytes     int,
  ADD COLUMN title          text CHECK (length(title) <= 200),
  ADD COLUMN external_hosts text[] NOT NULL DEFAULT '{}',
  ADD COLUMN phrases        text[] NOT NULL DEFAULT '{}';
CREATE INDEX content_hashes_latest_idx ON content_hashes (domain_id, url, taken_at DESC);

ALTER TABLE ct_findings
  ADD COLUMN names     text[] NOT NULL DEFAULT '{}',
  ADD COLUMN not_after timestamptz,
  ADD COLUMN baseline  boolean NOT NULL DEFAULT false;

CREATE INDEX dns_snapshots_latest_idx   ON dns_snapshots   (domain_id, taken_at DESC);
CREATE INDEX tls_grades_latest_idx      ON tls_grades      (domain_id, taken_at DESC);
CREATE INDEX header_scans_latest_idx    ON header_scans    (domain_id, taken_at DESC);
CREATE INDEX port_snapshots_latest_idx  ON port_snapshots  (domain_id, taken_at DESC);

CREATE TABLE domain_expiry (
  domain_id   uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  registrable text NOT NULL CHECK (length(registrable) <= 253),
  expires_at  timestamptz NOT NULL,
  registrar   text CHECK (length(registrar) <= 100),
  checked_at  timestamptz NOT NULL,
  FOREIGN KEY (tenant_id, domain_id) REFERENCES watched_domains (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('domain_expiry', 'SELECT', 'SELECT, INSERT, UPDATE');

-- One row per domain and check says when it runs next. The scanner claims due rows with SKIP LOCKED and a lease,
-- so several API instances never run the same check twice and a crash only delays a check.
CREATE TABLE watch_schedule (
  domain_id   uuid NOT NULL,
  tenant_id   uuid NOT NULL,
  check_name  text NOT NULL CHECK (check_name IN ('reverify', 'dns', 'expiry', 'tls', 'headers', 'content', 'ct', 'ports')),
  next_run_at timestamptz NOT NULL,
  last_run_at timestamptz,
  last_ok     boolean,
  last_error  text CHECK (length(last_error) <= 200),
  lease_until timestamptz,
  PRIMARY KEY (domain_id, check_name),
  FOREIGN KEY (tenant_id, domain_id) REFERENCES watched_domains (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX watch_schedule_due_idx ON watch_schedule (next_run_at);
SELECT vel_secure_table('watch_schedule', 'SELECT', 'SELECT, INSERT, UPDATE, DELETE');
-- "Scan now" only moves next_run_at forward in time order; the API cannot change anything else about a schedule.
GRANT UPDATE (next_run_at) ON watch_schedule TO vel_api;

CREATE TABLE security_findings (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  domain_id    uuid NOT NULL,
  source       text NOT NULL CHECK (source IN ('ownership', 'dns', 'tls', 'headers', 'content', 'expiry', 'ct', 'ports')),
  rule         text NOT NULL CHECK (length(rule) BETWEEN 1 AND 64),
  fingerprint  text NOT NULL CHECK (length(fingerprint) BETWEEN 1 AND 200),
  severity     text NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
  title        text NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
  evidence     jsonb NOT NULL DEFAULT '{}' CHECK (pg_column_size(evidence) <= 16384),
  -- State findings (missing header, weak TLS) resolve themselves when the condition clears; event findings
  -- (DNS changed, new certificate) stay until a person deals with them.
  auto_resolve boolean NOT NULL,
  status       text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved', 'false_positive')),
  first_seen_at timestamptz NOT NULL,
  last_seen_at  timestamptz NOT NULL,
  resolved_at   timestamptz,
  status_by     uuid,
  status_note   text CHECK (length(status_note) <= 500),
  notified_at   timestamptz,
  UNIQUE (tenant_id, domain_id, fingerprint),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, domain_id) REFERENCES watched_domains (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX security_findings_list_idx ON security_findings (tenant_id, status, last_seen_at DESC);
CREATE INDEX security_findings_notify_idx ON security_findings (tenant_id) WHERE notified_at IS NULL AND status = 'open';
SELECT vel_secure_table('security_findings', 'SELECT', 'SELECT, INSERT, UPDATE');
-- People triage findings; only the scanner creates or re-detects them.
GRANT UPDATE (status, status_by, status_note, resolved_at) ON security_findings TO vel_api;

CREATE TABLE security_settings (
  tenant_id      uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  min_severity   text NOT NULL DEFAULT 'medium' CHECK (min_severity IN ('low', 'medium', 'high')),
  digest_enabled boolean NOT NULL DEFAULT true,
  updated_at     timestamptz NOT NULL DEFAULT now()
);
SELECT vel_secure_table('security_settings', 'SELECT, INSERT, UPDATE', 'SELECT');

-- Channels that receive security notifications. Explicit on purpose: incident routes are not reused.
CREATE TABLE security_notify_channels (
  tenant_id  uuid NOT NULL,
  channel_id uuid NOT NULL,
  PRIMARY KEY (tenant_id, channel_id),
  FOREIGN KEY (tenant_id, channel_id) REFERENCES alert_channels (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('security_notify_channels', 'SELECT, INSERT, DELETE', 'SELECT');

-- Weekly digests: one row per tenant and ISO week (period_start is a Monday, UTC).
ALTER TABLE weekly_digests
  ADD COLUMN routed_at timestamptz,
  ADD CONSTRAINT weekly_digests_tenant_id_id_key UNIQUE (tenant_id, id);

-- Security notifications ride the existing delivery pipeline (retries, backoff, caps, suppression, log).
ALTER TABLE notification_deliveries
  ADD COLUMN finding_id uuid,
  ADD COLUMN digest_id  uuid,
  ADD FOREIGN KEY (tenant_id, finding_id) REFERENCES security_findings (tenant_id, id) ON DELETE CASCADE,
  ADD FOREIGN KEY (tenant_id, digest_id)  REFERENCES weekly_digests (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE notification_deliveries DROP CONSTRAINT notification_deliveries_kind_check;
ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_kind_check
  CHECK (kind IN ('opened', 'acknowledged', 'mitigated', 'resolved', 'verification', 'test', 'security_finding', 'security_digest'));

-- Retention: the scanner prunes old snapshots (it always keeps the newest per domain).
GRANT DELETE ON dns_snapshots, tls_grades, header_scans, port_snapshots, content_hashes TO vel_system;

-- Plan limits: how many domains a team may watch.
UPDATE plans SET limits = limits || '{"security_domains": 1}'  WHERE id = 'free';
UPDATE plans SET limits = limits || '{"security_domains": 5}'  WHERE id = 'team';
UPDATE plans SET limits = limits || '{"security_domains": 25}' WHERE id = 'scale';
