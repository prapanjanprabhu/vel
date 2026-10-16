-- 0002_identity: global reference data, tenants, users, memberships, credentials, sessions, API keys.

-- Global reference data (documented exceptions: no tenant_id).
CREATE TABLE plans (
  id          text PRIMARY KEY,
  name        text NOT NULL,
  limits      jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE regions (
  id    text PRIMARY KEY,
  name  text NOT NULL
);
GRANT SELECT ON plans, regions TO vel_api, vel_system;

CREATE TABLE tenants (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  name         text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  slug         citext NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$'),
  plan_id      text NOT NULL DEFAULT 'free' REFERENCES plans(id),
  status       text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleting', 'deleted')),
  dek_wrapped  bytea,
  deleted_at   timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
-- A tenant is visible/insertable only when it is the active tenant. Signup sets
-- app.tenant_id to the freshly generated id before inserting.
CREATE POLICY tenant_self ON tenants TO vel_api
  USING (id = vel_current_tenant()) WITH CHECK (id = vel_current_tenant());
CREATE POLICY system_access ON tenants TO vel_system USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE ON tenants TO vel_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON tenants TO vel_system;

CREATE TABLE users (
  id                uuid PRIMARY KEY DEFAULT uuidv7(),
  email             citext NOT NULL UNIQUE CHECK (length(email) <= 254),
  password_hash     text,
  email_verified_at timestamptz,
  failed_attempts   int NOT NULL DEFAULT 0,
  locked_until      timestamptz,
  disabled_at       timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE memberships (
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role        text NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, user_id)
);
SELECT vel_secure_table('memberships', 'SELECT, INSERT, UPDATE, DELETE', NULL);
-- A signed-in user may list their own memberships across tenants (tenant switcher).
CREATE POLICY own_memberships ON memberships FOR SELECT TO vel_api
  USING (user_id = vel_current_user());

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
-- Pre-authentication lookups (login by email) use SECURITY DEFINER functions added in Step 4;
-- the application role itself can only see the current user and co-members of the active tenant.
CREATE POLICY users_select ON users FOR SELECT TO vel_api
  USING (id = vel_current_user()
         OR id IN (SELECT user_id FROM memberships WHERE tenant_id = vel_current_tenant()));
CREATE POLICY users_insert_self ON users FOR INSERT TO vel_api
  WITH CHECK (id = vel_current_user());
CREATE POLICY users_update_self ON users FOR UPDATE TO vel_api
  USING (id = vel_current_user()) WITH CHECK (id = vel_current_user());
GRANT SELECT, INSERT, UPDATE ON users TO vel_api;

CREATE TABLE webauthn_credentials (
  id             uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id  bytea NOT NULL UNIQUE,
  public_key     bytea NOT NULL,
  sign_count     bigint NOT NULL DEFAULT 0,
  transports     text[] NOT NULL DEFAULT '{}',
  name           text NOT NULL DEFAULT 'passkey' CHECK (length(name) <= 100),
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_used_at   timestamptz
);
SELECT vel_secure_user_table('webauthn_credentials', 'SELECT, INSERT, UPDATE, DELETE');

CREATE TABLE totp_credentials (
  user_id       uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  secret_enc    bytea NOT NULL,
  key_id        text NOT NULL,
  confirmed_at  timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now()
);
SELECT vel_secure_user_table('totp_credentials', 'SELECT, INSERT, UPDATE, DELETE');

CREATE TABLE recovery_codes (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash  text NOT NULL,
  used_at    timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
SELECT vel_secure_user_table('recovery_codes', 'SELECT, INSERT, UPDATE, DELETE');

CREATE TABLE sessions (
  id_hash          bytea PRIMARY KEY CHECK (length(id_hash) = 32),
  user_id          uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  active_tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  csrf_hash        bytea NOT NULL CHECK (length(csrf_hash) = 32),
  created_at       timestamptz NOT NULL DEFAULT now(),
  last_seen_at     timestamptz NOT NULL DEFAULT now(),
  expires_at       timestamptz NOT NULL,
  ip_hash          bytea,
  ua_hash          bytea
);
CREATE INDEX sessions_user_idx ON sessions (user_id);
CREATE INDEX sessions_expiry_idx ON sessions (expires_at);
SELECT vel_secure_user_table('sessions', 'SELECT, INSERT, UPDATE, DELETE');

CREATE TABLE api_keys (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name         text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  prefix       text NOT NULL UNIQUE CHECK (length(prefix) BETWEEN 8 AND 16),
  key_hash     bytea NOT NULL CHECK (length(key_hash) = 32),
  role         text NOT NULL CHECK (role IN ('admin', 'member', 'viewer')),
  scopes       text[] NOT NULL DEFAULT '{}',
  created_by   uuid,
  last_used_at timestamptz,
  expires_at   timestamptz,
  revoked_at   timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, created_by) REFERENCES memberships (tenant_id, user_id)
);
SELECT vel_secure_table('api_keys', 'SELECT, INSERT, UPDATE, DELETE', NULL);

CREATE TABLE invitations (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  email        citext NOT NULL CHECK (length(email) <= 254),
  role         text NOT NULL CHECK (role IN ('admin', 'member', 'viewer')),
  token_hash   bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  invited_by   uuid,
  expires_at   timestamptz NOT NULL,
  accepted_at  timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, invited_by) REFERENCES memberships (tenant_id, user_id)
);
SELECT vel_secure_table('invitations', 'SELECT, INSERT, UPDATE, DELETE', NULL);
