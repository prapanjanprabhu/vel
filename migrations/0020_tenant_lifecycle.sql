-- 0020_tenant_lifecycle: team export and deletion with a grace period (Step 17, ADR-0029).
-- Deleting a team removes its tenants row; every tenant-owned table cascades from it, and the wrapped data key
-- lives on that row, so the encrypted audit payloads that remain (the hash chain is kept) become unreadable.

ALTER TABLE tenants
  ADD COLUMN deletion_requested_at timestamptz,
  ADD COLUMN purge_after           timestamptz,
  ADD CONSTRAINT tenants_deletion_consistent CHECK ((status = 'deleting') = (purge_after IS NOT NULL));
CREATE INDEX tenants_purge_idx ON tenants (purge_after) WHERE status = 'deleting';

-- A team that is scheduled for deletion stays reachable for its owner (to export, or to change their mind), so the
-- session lookup must report the status itself, not only "active or not".
DROP FUNCTION auth_session_by_hash(bytea);
CREATE FUNCTION auth_session_by_hash(p_hash bytea)
  RETURNS TABLE (user_id uuid, active_tenant_id uuid, created_at timestamptz, last_seen_at timestamptz,
                 expires_at timestamptz, user_disabled boolean, role text, tenant_active boolean, tenant_status text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
    SELECT s.user_id, s.active_tenant_id, s.created_at, s.last_seen_at, s.expires_at,
           (u.disabled_at IS NOT NULL), m.role, coalesce(t.status = 'active', false), t.status
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      LEFT JOIN memberships m ON m.user_id = s.user_id AND m.tenant_id = s.active_tenant_id
      LEFT JOIN tenants t ON t.id = s.active_tenant_id
     WHERE s.id_hash = p_hash
  $$;
ALTER FUNCTION auth_session_by_hash(bytea) OWNER TO vel_auth_fn;
REVOKE ALL ON FUNCTION auth_session_by_hash(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_session_by_hash(bytea) TO vel_api;

-- The API role is the process that handles customer requests, so it must not be able to change what a team has paid
-- for or schedule its own destruction on its own terms. Column grants limit what it can touch; the trigger fixes
-- the rest: new teams always start on the free plan, and the only status change it may make is to request deletion
-- (the grace period is set here, not by the caller) or to cancel that request.
REVOKE UPDATE ON tenants FROM vel_api;
GRANT UPDATE (dek_wrapped, status, deletion_requested_at, purge_after) ON tenants TO vel_api;

CREATE FUNCTION tenants_api_guard() RETURNS trigger
  LANGUAGE plpgsql
  AS $$
BEGIN
  IF current_user <> 'vel_api' THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'INSERT' THEN
    NEW.plan_id := 'free';
    NEW.status := 'active';
    NEW.deletion_requested_at := NULL;
    NEW.purge_after := NULL;
    RETURN NEW;
  END IF;
  IF NEW.status IS DISTINCT FROM OLD.status THEN
    IF OLD.status = 'active' AND NEW.status = 'deleting' THEN
      NEW.deletion_requested_at := now();
      NEW.purge_after := now() + interval '14 days';
    ELSIF OLD.status = 'deleting' AND NEW.status = 'active' THEN
      NEW.deletion_requested_at := NULL;
      NEW.purge_after := NULL;
    ELSE
      RAISE EXCEPTION 'tenant status change not allowed' USING ERRCODE = '42501';
    END IF;
  ELSIF NEW.purge_after IS DISTINCT FROM OLD.purge_after OR NEW.deletion_requested_at IS DISTINCT FROM OLD.deletion_requested_at THEN
    RAISE EXCEPTION 'the deletion schedule cannot be edited' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER tenants_api_guard BEFORE INSERT OR UPDATE ON tenants FOR EACH ROW EXECUTE FUNCTION tenants_api_guard();
