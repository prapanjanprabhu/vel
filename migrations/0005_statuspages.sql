-- 0005_statuspages: pages, components, custom domains, public incident updates.
-- The read-only status page service uses role vel_statuspage: column-level SELECT grants plus
-- policies that expose only public data. It has no INSERT/UPDATE/DELETE anywhere (ADR-0010).

CREATE TABLE status_pages (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  slug         citext NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$'),
  title        text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
  logo_asset_key text,
  is_public    boolean NOT NULL DEFAULT true,
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);
SELECT vel_secure_table('status_pages', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

CREATE TABLE status_page_components (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id    uuid NOT NULL,
  page_id      uuid NOT NULL,
  monitor_id   uuid NOT NULL,
  display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
  position     int  NOT NULL DEFAULT 0,
  UNIQUE (page_id, monitor_id),
  FOREIGN KEY (tenant_id, page_id)    REFERENCES status_pages (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, monitor_id) REFERENCES monitors (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('status_page_components', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

CREATE TABLE custom_domains (
  id                 uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id          uuid NOT NULL,
  page_id            uuid NOT NULL,
  hostname           citext NOT NULL UNIQUE CHECK (length(hostname) <= 253),
  verification_token text NOT NULL,
  verified_at        timestamptz,
  last_checked_at    timestamptz,
  FOREIGN KEY (tenant_id, page_id) REFERENCES status_pages (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('custom_domains', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT, UPDATE');

CREATE TABLE incident_public_updates (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id    uuid NOT NULL,
  incident_id  uuid NOT NULL,
  page_id      uuid NOT NULL,
  status       text NOT NULL CHECK (status IN ('investigating', 'identified', 'monitoring', 'resolved')),
  body         text NOT NULL CHECK (length(body) BETWEEN 1 AND 5000),   -- plain text; sanitized at render
  published_at timestamptz NOT NULL DEFAULT now(),
  published_by uuid,
  FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, page_id)     REFERENCES status_pages (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, published_by) REFERENCES memberships (tenant_id, user_id) ON DELETE SET NULL (published_by)
);
CREATE INDEX incident_public_updates_idx ON incident_public_updates (page_id, published_at DESC);
SELECT vel_secure_table('incident_public_updates', 'SELECT, INSERT', 'SELECT');

-- ---- vel_statuspage: public read-only surface ------------------------------------------------
GRANT SELECT (id, slug, title, logo_asset_key, is_public)      ON status_pages            TO vel_statuspage;
GRANT SELECT (id, page_id, monitor_id, display_name, position) ON status_page_components  TO vel_statuspage;
GRANT SELECT (hostname, page_id, verified_at)                  ON custom_domains          TO vel_statuspage;
GRANT SELECT (monitor_id, status, since)                       ON monitor_state           TO vel_statuspage;
GRANT SELECT (monitor_id, region, hour, up_count, total_count) ON check_rollups_hourly    TO vel_statuspage;
GRANT SELECT (id, title, state, severity, opened_at, resolved_at) ON incidents            TO vel_statuspage;
GRANT SELECT (id, incident_id, page_id, status, body, published_at) ON incident_public_updates TO vel_statuspage;

CREATE POLICY public_pages ON status_pages FOR SELECT TO vel_statuspage
  USING (is_public);
CREATE POLICY public_components ON status_page_components FOR SELECT TO vel_statuspage
  USING (EXISTS (SELECT 1 FROM status_pages p WHERE p.id = page_id));      -- p is RLS-filtered to public pages
CREATE POLICY verified_domains ON custom_domains FOR SELECT TO vel_statuspage
  USING (verified_at IS NOT NULL);
CREATE POLICY public_monitor_state ON monitor_state FOR SELECT TO vel_statuspage
  USING (EXISTS (SELECT 1 FROM status_page_components c WHERE c.monitor_id = monitor_state.monitor_id));
CREATE POLICY public_rollups ON check_rollups_hourly FOR SELECT TO vel_statuspage
  USING (EXISTS (SELECT 1 FROM status_page_components c WHERE c.monitor_id = check_rollups_hourly.monitor_id));
CREATE POLICY public_updates ON incident_public_updates FOR SELECT TO vel_statuspage
  USING (EXISTS (SELECT 1 FROM status_pages p WHERE p.id = page_id));
CREATE POLICY public_incidents ON incidents FOR SELECT TO vel_statuspage
  USING (EXISTS (SELECT 1 FROM incident_public_updates u WHERE u.incident_id = incidents.id));
