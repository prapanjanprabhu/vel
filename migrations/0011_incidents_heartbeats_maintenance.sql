-- 0011: incident source, maintenance-window evaluation, heartbeat support.

ALTER TABLE incidents ADD COLUMN source text NOT NULL DEFAULT 'manual' CHECK (source IN ('monitor', 'manual'));
CREATE INDEX incidents_state_idx ON incidents (tenant_id, state, opened_at DESC);

-- A window may only repeat weekly if it is shorter than a week, and cannot be absurdly long otherwise.
ALTER TABLE maintenance_windows
  ADD CONSTRAINT maintenance_window_length CHECK (
    (recurrence = 'none' AND ends_at - starts_at <= interval '30 days') OR
    (recurrence = 'weekly' AND ends_at - starts_at < interval '7 days'));

-- True when `p_monitor` is inside an alert-suppressing maintenance window at `p_at`.
-- A window with no rows in maintenance_window_monitors covers every monitor of its tenant.
-- Runs as the caller, so RLS scopes it to the caller's tenant (or all tenants for the system role).
CREATE FUNCTION vel_in_maintenance(p_monitor uuid, p_at timestamptz) RETURNS boolean
  LANGUAGE sql STABLE
  AS $$
    SELECT EXISTS (
      SELECT 1
        FROM monitors m
        JOIN maintenance_windows w ON w.tenant_id = m.tenant_id AND w.suppress_alerts
       WHERE m.id = p_monitor
         AND p_at >= w.starts_at
         AND (
           (w.recurrence = 'none' AND p_at < w.ends_at)
           OR (w.recurrence = 'weekly'
               AND mod(extract(epoch FROM (p_at - w.starts_at))::numeric, 604800)
                   < extract(epoch FROM (w.ends_at - w.starts_at))::numeric)
         )
         AND (
           NOT EXISTS (SELECT 1 FROM maintenance_window_monitors x WHERE x.window_id = w.id)
           OR EXISTS (SELECT 1 FROM maintenance_window_monitors x WHERE x.window_id = w.id AND x.monitor_id = m.id)
         )
    )
  $$;
REVOKE ALL ON FUNCTION vel_in_maintenance(uuid, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vel_in_maintenance(uuid, timestamptz) TO vel_api, vel_system;

-- Heartbeats are updated by the public ping endpoint, which runs as the system role. Rows are created by the
-- tenant-scoped API together with the monitor.
