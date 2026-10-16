-- 0006_agents_synthetic_watch: agents, metrics (partitioned), auto-heal, synthetic checks, security watch.

CREATE TABLE agents (
  id               uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id        uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name             text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  token_hash       bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  cert_fingerprint text,
  version          text CHECK (length(version) <= 40),
  enrolled_at      timestamptz NOT NULL DEFAULT now(),
  last_seen_at     timestamptz,
  revoked_at       timestamptz,
  UNIQUE (tenant_id, id)
);
SELECT vel_secure_table('agents', 'SELECT, INSERT, UPDATE', 'SELECT, UPDATE');

CREATE TABLE enrollment_tokens (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  token_hash bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  expires_at timestamptz NOT NULL,
  used_at    timestamptz,
  created_by uuid,
  FOREIGN KEY (tenant_id, created_by) REFERENCES memberships (tenant_id, user_id) ON DELETE SET NULL (created_by)
);
SELECT vel_secure_table('enrollment_tokens', 'SELECT, INSERT, UPDATE', 'SELECT, UPDATE');

CREATE TABLE metric_samples (
  tenant_id       uuid NOT NULL,
  agent_id        uuid NOT NULL,
  at              timestamptz NOT NULL,
  cpu_pct         real,
  mem_used_bytes  bigint,
  mem_total_bytes bigint,
  load1           real,
  load5           real,
  load15          real,
  net_rx_bytes    bigint,
  net_tx_bytes    bigint,
  disks           jsonb NOT NULL DEFAULT '[]'::jsonb,
  containers      jsonb NOT NULL DEFAULT '[]'::jsonb,
  PRIMARY KEY (agent_id, at),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents (tenant_id, id) ON DELETE CASCADE
) PARTITION BY RANGE (at);
SELECT vel_secure_table('metric_samples', 'SELECT', 'SELECT, INSERT');

CREATE TABLE metric_rollups_5m (
  tenant_id uuid NOT NULL,
  agent_id  uuid NOT NULL,
  bucket    timestamptz NOT NULL,
  cpu_avg   real,
  cpu_max   real,
  mem_avg   bigint,
  load1_avg real,
  disks     jsonb NOT NULL DEFAULT '[]'::jsonb,
  PRIMARY KEY (agent_id, bucket),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('metric_rollups_5m', 'SELECT', 'SELECT, INSERT, UPDATE, DELETE');

-- Public halves of the task-signing keys (private keys live only in the signer).
CREATE TABLE signing_keys (
  key_id      text PRIMARY KEY CHECK (key_id ~ '^[a-z0-9-]{3,64}$'),
  public_key  bytea NOT NULL CHECK (length(public_key) = 32),
  status      text NOT NULL CHECK (status IN ('active', 'retiring', 'revoked')),
  created_at  timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON signing_keys TO vel_api, vel_system;
GRANT INSERT, UPDATE ON signing_keys TO vel_system;

CREATE TABLE autoheal_tasks (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id    uuid NOT NULL,
  agent_id     uuid NOT NULL,
  action       text NOT NULL CHECK (action IN ('restart_systemd', 'restart_docker', 'call_webhook', 'clear_cache')),
  target       text NOT NULL CHECK (length(target) BETWEEN 1 AND 200),
  nonce        bytea NOT NULL CHECK (length(nonce) = 16),
  issued_at    timestamptz NOT NULL,
  expires_at   timestamptz NOT NULL,
  dry_run      boolean NOT NULL DEFAULT false,
  requested_by uuid,
  approved_by  uuid,
  status       text NOT NULL DEFAULT 'pending' CHECK (status IN
                 ('pending_approval', 'pending', 'delivered', 'succeeded', 'failed', 'rejected', 'expired')),
  signature    bytea,
  key_id       text REFERENCES signing_keys(key_id),
  created_at   timestamptz NOT NULL DEFAULT now(),
  CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '5 minutes'),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, nonce),
  FOREIGN KEY (tenant_id, agent_id)     REFERENCES agents (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, requested_by) REFERENCES memberships (tenant_id, user_id) ON DELETE SET NULL (requested_by),
  FOREIGN KEY (tenant_id, approved_by)  REFERENCES memberships (tenant_id, user_id) ON DELETE SET NULL (approved_by)
);
CREATE INDEX autoheal_tasks_agent_idx ON autoheal_tasks (agent_id, status);
SELECT vel_secure_table('autoheal_tasks', 'SELECT, INSERT, UPDATE', 'SELECT, INSERT, UPDATE');

CREATE TABLE autoheal_results (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id       uuid NOT NULL,
  task_id         uuid NOT NULL UNIQUE,
  outcome         text NOT NULL CHECK (outcome IN ('succeeded', 'failed', 'refused', 'dry_run')),
  detail          text NOT NULL DEFAULT '' CHECK (length(detail) <= 2000),
  agent_signature bytea,
  reported_at     timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, task_id) REFERENCES autoheal_tasks (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('autoheal_results', 'SELECT', 'SELECT, INSERT');

CREATE TABLE synthetic_checks (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  steps       jsonb NOT NULL,
  interval_s  int NOT NULL DEFAULT 900 CHECK (interval_s BETWEEN 300 AND 86400),
  timeout_s   int NOT NULL DEFAULT 60 CHECK (timeout_s BETWEEN 5 AND 120),
  regions     text[] NOT NULL DEFAULT ARRAY['eu'],
  paused      boolean NOT NULL DEFAULT false,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);
SELECT vel_secure_table('synthetic_checks', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

CREATE TABLE synthetic_variables (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id  uuid NOT NULL,
  check_id   uuid NOT NULL,
  name       text NOT NULL CHECK (name ~ '^[A-Z][A-Z0-9_]{0,63}$'),
  value_enc  bytea NOT NULL,
  key_id     text NOT NULL,
  is_secret  boolean NOT NULL DEFAULT true,
  UNIQUE (check_id, name),
  FOREIGN KEY (tenant_id, check_id) REFERENCES synthetic_checks (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('synthetic_variables', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

CREATE TABLE synthetic_runs (
  id             uuid NOT NULL DEFAULT uuidv7(),
  tenant_id      uuid NOT NULL,
  check_id       uuid NOT NULL,
  region         text NOT NULL REFERENCES regions(id),
  started_at     timestamptz NOT NULL,
  ok             boolean NOT NULL,
  duration_ms    int,
  ttfb_ms        int,
  lcp_ms         int,
  cls            real,
  failed_step    int,
  error          text CHECK (length(error) <= 500),
  screenshot_key text,
  PRIMARY KEY (id, started_at),
  FOREIGN KEY (tenant_id, check_id) REFERENCES synthetic_checks (tenant_id, id) ON DELETE CASCADE
) PARTITION BY RANGE (started_at);
SELECT vel_secure_table('synthetic_runs', 'SELECT', 'SELECT, INSERT');

-- Security watch. Scans only run for domains with verified_at set.
CREATE TABLE watched_domains (
  id                  uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  hostname            citext NOT NULL CHECK (length(hostname) <= 253),
  verification_method text NOT NULL CHECK (verification_method IN ('dns_txt', 'http_file')),
  verification_token  text NOT NULL,
  verified_at         timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, hostname),
  UNIQUE (tenant_id, id)
);
SELECT vel_secure_table('watched_domains', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT, UPDATE');

-- Result tables share a shape: (tenant_id, domain_id, taken_at, data).
CREATE TABLE dns_snapshots (
  id uuid PRIMARY KEY DEFAULT uuidv7(), tenant_id uuid NOT NULL, domain_id uuid NOT NULL,
  taken_at timestamptz NOT NULL DEFAULT now(), records jsonb NOT NULL, records_hash bytea NOT NULL,
  FOREIGN KEY (tenant_id, domain_id) REFERENCES watched_domains (tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE ct_findings (
  id uuid PRIMARY KEY DEFAULT uuidv7(), tenant_id uuid NOT NULL, domain_id uuid NOT NULL,
  cert_serial text NOT NULL, issuer text NOT NULL, not_before timestamptz, seen_at timestamptz NOT NULL DEFAULT now(),
  acknowledged_at timestamptz, UNIQUE (domain_id, cert_serial),
  FOREIGN KEY (tenant_id, domain_id) REFERENCES watched_domains (tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE tls_grades (
  id uuid PRIMARY KEY DEFAULT uuidv7(), tenant_id uuid NOT NULL, domain_id uuid NOT NULL,
  taken_at timestamptz NOT NULL DEFAULT now(), grade text NOT NULL CHECK (grade IN ('A+', 'A', 'B', 'C', 'D', 'F')), details jsonb NOT NULL,
  FOREIGN KEY (tenant_id, domain_id) REFERENCES watched_domains (tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE header_scans (
  id uuid PRIMARY KEY DEFAULT uuidv7(), tenant_id uuid NOT NULL, domain_id uuid NOT NULL,
  taken_at timestamptz NOT NULL DEFAULT now(), score int NOT NULL CHECK (score BETWEEN 0 AND 100), findings jsonb NOT NULL,
  FOREIGN KEY (tenant_id, domain_id) REFERENCES watched_domains (tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE port_snapshots (
  id uuid PRIMARY KEY DEFAULT uuidv7(), tenant_id uuid NOT NULL, domain_id uuid NOT NULL,
  taken_at timestamptz NOT NULL DEFAULT now(), open_ports int[] NOT NULL,
  FOREIGN KEY (tenant_id, domain_id) REFERENCES watched_domains (tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE content_hashes (
  id uuid PRIMARY KEY DEFAULT uuidv7(), tenant_id uuid NOT NULL, domain_id uuid NOT NULL,
  url text NOT NULL CHECK (length(url) <= 2048), taken_at timestamptz NOT NULL DEFAULT now(),
  sha256 bytea NOT NULL CHECK (length(sha256) = 32), changed boolean NOT NULL DEFAULT false,
  FOREIGN KEY (tenant_id, domain_id) REFERENCES watched_domains (tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE weekly_digests (
  id uuid PRIMARY KEY DEFAULT uuidv7(), tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  period_start date NOT NULL, body jsonb NOT NULL, sent_at timestamptz, UNIQUE (tenant_id, period_start)
);
SELECT vel_secure_table(t, 'SELECT', 'SELECT, INSERT, UPDATE')
  FROM unnest(ARRAY['dns_snapshots', 'ct_findings', 'tls_grades', 'header_scans', 'port_snapshots',
                    'content_hashes', 'weekly_digests']::regclass[]) AS t;
