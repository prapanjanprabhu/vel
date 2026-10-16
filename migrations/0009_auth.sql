-- 0009_auth: pre-authentication lookups, short-lived ceremony/MFA challenges, WebAuthn credential record.
--
-- Pre-auth problem: before a request is authenticated there is no user/tenant context, so RLS (correctly)
-- hides every identity row from vel_api. Three narrow SECURITY DEFINER functions, owned by the
-- non-login role vel_auth_fn, perform exactly the lookups login needs. Nothing else bypasses RLS.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vel_auth_fn') THEN
    CREATE ROLE vel_auth_fn NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
  END IF;
END $$;
GRANT vel_auth_fn TO CURRENT_USER;
GRANT USAGE ON SCHEMA public TO vel_auth_fn;

GRANT SELECT ON users, sessions, api_keys, memberships, tenants, totp_credentials TO vel_auth_fn;
CREATE POLICY auth_fn_read ON users            FOR SELECT TO vel_auth_fn USING (true);
CREATE POLICY auth_fn_read ON sessions         FOR SELECT TO vel_auth_fn USING (true);
CREATE POLICY auth_fn_read ON api_keys         FOR SELECT TO vel_auth_fn USING (true);
CREATE POLICY auth_fn_read ON memberships      FOR SELECT TO vel_auth_fn USING (true);
CREATE POLICY auth_fn_read ON tenants          FOR SELECT TO vel_auth_fn USING (true);
CREATE POLICY auth_fn_read ON totp_credentials FOR SELECT TO vel_auth_fn USING (true);

-- WebAuthn validation needs the full credential record (flags such as backup eligibility), not just the key.
ALTER TABLE webauthn_credentials ADD COLUMN credential_json jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE webauthn_credentials ALTER COLUMN credential_json DROP DEFAULT;

-- Replay protection for TOTP: a time step may be used once.
ALTER TABLE totp_credentials ADD COLUMN last_step bigint;

-- Single-use, short-lived server-side state for MFA step-up and WebAuthn ceremonies.
-- Global (no tenant): documented exception. Only a hash of the id is stored; the id is a 256-bit secret
-- handed to the client, and each row is consumed atomically with DELETE ... RETURNING.
CREATE TABLE auth_challenges (
  id_hash    bytea PRIMARY KEY CHECK (length(id_hash) = 32),
  kind       text NOT NULL CHECK (kind IN ('mfa', 'webauthn_register', 'webauthn_login')),
  user_id    uuid REFERENCES users(id) ON DELETE CASCADE,
  payload    jsonb NOT NULL DEFAULT '{}'::jsonb,
  attempts   int NOT NULL DEFAULT 0,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX auth_challenges_expiry_idx ON auth_challenges (expires_at);
GRANT SELECT, INSERT, UPDATE, DELETE ON auth_challenges TO vel_api;
GRANT SELECT, DELETE ON auth_challenges TO vel_system;

CREATE FUNCTION auth_user_by_email(p_email citext)
  RETURNS TABLE (id uuid, password_hash text, locked_until timestamptz, disabled_at timestamptz,
                 email_verified_at timestamptz, has_totp boolean)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
    SELECT u.id, u.password_hash, u.locked_until, u.disabled_at, u.email_verified_at,
           EXISTS (SELECT 1 FROM totp_credentials t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL)
      FROM users u WHERE u.email = p_email
  $$;

CREATE FUNCTION auth_session_by_hash(p_hash bytea)
  RETURNS TABLE (user_id uuid, active_tenant_id uuid, created_at timestamptz, last_seen_at timestamptz,
                 expires_at timestamptz, user_disabled boolean, role text, tenant_active boolean)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
    SELECT s.user_id, s.active_tenant_id, s.created_at, s.last_seen_at, s.expires_at,
           (u.disabled_at IS NOT NULL), m.role, coalesce(t.status = 'active', false)
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      LEFT JOIN memberships m ON m.user_id = s.user_id AND m.tenant_id = s.active_tenant_id
      LEFT JOIN tenants t ON t.id = s.active_tenant_id
     WHERE s.id_hash = p_hash
  $$;

CREATE FUNCTION auth_api_key_by_prefix(p_prefix text)
  RETURNS TABLE (id uuid, tenant_id uuid, key_hash bytea, role text, scopes text[],
                 expires_at timestamptz, revoked_at timestamptz, tenant_active boolean)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
    SELECT k.id, k.tenant_id, k.key_hash, k.role, k.scopes, k.expires_at, k.revoked_at, (t.status = 'active')
      FROM api_keys k JOIN tenants t ON t.id = k.tenant_id
     WHERE k.prefix = p_prefix
  $$;

ALTER FUNCTION auth_user_by_email(citext)        OWNER TO vel_auth_fn;
ALTER FUNCTION auth_session_by_hash(bytea)       OWNER TO vel_auth_fn;
ALTER FUNCTION auth_api_key_by_prefix(text)      OWNER TO vel_auth_fn;
REVOKE ALL ON FUNCTION auth_user_by_email(citext), auth_session_by_hash(bytea), auth_api_key_by_prefix(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_user_by_email(citext), auth_session_by_hash(bytea), auth_api_key_by_prefix(text) TO vel_api;
