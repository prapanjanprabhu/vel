-- 0014_statuspage_domains: safe custom-domain claims.
--
-- 0005 made custom_domains.hostname globally UNIQUE. That lets anyone squat on a hostname they do not own simply by
-- claiming it first, locking the real owner out. Claims are now unlimited per hostname; only a hostname whose DNS
-- TXT proof has been checked (verified_at IS NOT NULL) is unique. A claim without proof serves nothing (the
-- status page role's policy only exposes verified rows), so squatting buys an attacker nothing.

ALTER TABLE custom_domains DROP CONSTRAINT custom_domains_hostname_key;

ALTER TABLE custom_domains ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE custom_domains ADD COLUMN verify_failures int NOT NULL DEFAULT 0 CHECK (verify_failures >= 0);

-- Defence in depth for the API's own validation: a plain lower-case DNS name (punycode for IDNs), at least two labels.
ALTER TABLE custom_domains ADD CONSTRAINT custom_domains_hostname_syntax
  CHECK (hostname ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$');

CREATE UNIQUE INDEX custom_domains_verified_hostname ON custom_domains (hostname) WHERE verified_at IS NOT NULL;
CREATE UNIQUE INDEX custom_domains_page_hostname ON custom_domains (page_id, hostname);
CREATE INDEX custom_domains_recheck_idx ON custom_domains (last_checked_at NULLS FIRST) WHERE verified_at IS NOT NULL;


-- ---- public incident text is written for the public, never copied from the internal incident ----------------
-- The 0005 grants let the status page role read incidents.title. Internal titles ("db failover, customer X
-- impacted") would become public the moment any public update existed. Instead every public update carries its own
-- headline, and the role loses all access to the incidents table: what visitors see is exactly what a person
-- chose to publish.
ALTER TABLE incident_public_updates ADD COLUMN headline text NOT NULL DEFAULT 'Incident';
ALTER TABLE incident_public_updates ALTER COLUMN headline DROP DEFAULT;
ALTER TABLE incident_public_updates ADD CONSTRAINT incident_public_updates_headline_len CHECK (length(headline) BETWEEN 1 AND 200);
GRANT SELECT (headline) ON incident_public_updates TO vel_statuspage;

DROP POLICY public_incidents ON incidents;
REVOKE SELECT (id, title, state, severity, opened_at, resolved_at) ON incidents FROM vel_statuspage;
