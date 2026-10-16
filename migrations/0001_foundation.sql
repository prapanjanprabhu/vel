-- 0001_foundation: roles, tenant-context functions, RLS helper.
-- Forward-only. Conventions are documented in docs/data-model.md and ADR-0002/0014.

CREATE EXTENSION IF NOT EXISTS citext;

-- Roles (cluster-global, so creation is idempotent). None of them can log in
-- until an operator sets a password out-of-band (never in migrations).
DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['vel_api', 'vel_system', 'vel_statuspage', 'vel_audit_fn'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION', r);
    END IF;
  END LOOP;
END $$;

-- The migrating role must be able to hand function ownership to vel_audit_fn.
GRANT vel_audit_fn TO CURRENT_USER;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO vel_api, vel_system, vel_statuspage, vel_audit_fn;

-- Tenant / user context. Set per transaction by the application:
--   SELECT set_config('app.tenant_id', $1, true), set_config('app.user_id', $2, true)
-- Unset or empty -> NULL -> every policy comparison is NULL -> zero rows.
-- A malformed value raises, failing closed.
CREATE FUNCTION vel_current_tenant() RETURNS uuid
  LANGUAGE sql STABLE PARALLEL SAFE
  AS $$ SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid $$;

CREATE FUNCTION vel_current_user() RETURNS uuid
  LANGUAGE sql STABLE PARALLEL SAFE
  AS $$ SELECT NULLIF(current_setting('app.user_id', true), '')::uuid $$;

REVOKE ALL ON FUNCTION vel_current_tenant(), vel_current_user() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vel_current_tenant(), vel_current_user()
  TO vel_api, vel_system, vel_statuspage, vel_audit_fn;

-- Length-prefixed concatenation used by the audit hash chain (unambiguous encoding).
CREATE FUNCTION vel_lp(t text) RETURNS text
  LANGUAGE sql IMMUTABLE PARALLEL SAFE
  AS $$ SELECT length(convert_to(coalesce(t, ''), 'UTF8'))::text || ':' || coalesce(t, '') $$;
REVOKE ALL ON FUNCTION vel_lp(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vel_lp(text) TO vel_api, vel_system, vel_audit_fn;

-- vel_secure_table: the ONLY way tenant tables get exposed to application roles.
--   tbl        table (must have tenant_id)
--   api_privs  privileges for the tenant-scoped API role, or NULL for none
--   sys_privs  privileges for the system role (cross-tenant background work), or NULL for none
CREATE FUNCTION vel_secure_table(tbl regclass, api_privs text, sys_privs text) RETURNS void
  LANGUAGE plpgsql
  AS $$
BEGIN
  EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
  EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
  IF api_privs IS NOT NULL THEN
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %s TO vel_api
      USING (tenant_id = vel_current_tenant()) WITH CHECK (tenant_id = vel_current_tenant())$p$, tbl);
    EXECUTE format('GRANT %s ON %s TO vel_api', api_privs, tbl);
  END IF;
  IF sys_privs IS NOT NULL THEN
    EXECUTE format($p$CREATE POLICY system_access ON %s TO vel_system USING (true) WITH CHECK (true)$p$, tbl);
    EXECUTE format('GRANT %s ON %s TO vel_system', sys_privs, tbl);
  END IF;
END $$;

-- vel_secure_user_table: user-scoped identity tables (credentials, sessions).
CREATE FUNCTION vel_secure_user_table(tbl regclass, api_privs text) RETURNS void
  LANGUAGE plpgsql
  AS $$
BEGIN
  EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
  EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
  EXECUTE format($p$CREATE POLICY user_isolation ON %s TO vel_api
    USING (user_id = vel_current_user()) WITH CHECK (user_id = vel_current_user())$p$, tbl);
  EXECUTE format('GRANT %s ON %s TO vel_api', api_privs, tbl);
END $$;

REVOKE ALL ON FUNCTION vel_secure_table(regclass, text, text), vel_secure_user_table(regclass, text) FROM PUBLIC;
