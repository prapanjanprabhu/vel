-- 0007_audit_billing: tamper-evident audit log (ADR-0007) and billing tables.

-- No FK to tenants on purpose: the chain must survive tenant deletion (payload is crypto-shredded).
CREATE TABLE audit_log (
  tenant_id   uuid NOT NULL,
  seq         bigint NOT NULL CHECK (seq >= 1),
  at          timestamptz NOT NULL,
  actor_kind  text NOT NULL CHECK (actor_kind IN ('user', 'api_key', 'agent', 'system', 'link')),
  actor_id    text NOT NULL DEFAULT '',
  action      text NOT NULL CHECK (length(action) BETWEEN 1 AND 100),
  resource    text NOT NULL DEFAULT '' CHECK (length(resource) <= 200),
  payload_enc bytea NOT NULL DEFAULT '\x'::bytea,
  prev_hash   bytea NOT NULL CHECK (length(prev_hash) = 32),
  entry_hash  bytea NOT NULL CHECK (length(entry_hash) = 32),
  PRIMARY KEY (tenant_id, seq)
);

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_read ON audit_log FOR SELECT TO vel_api
  USING (tenant_id = vel_current_tenant());
CREATE POLICY system_read ON audit_log FOR SELECT TO vel_system USING (true);
CREATE POLICY fn_all ON audit_log TO vel_audit_fn USING (true) WITH CHECK (true);
-- App roles can read only; the sole write path is audit_append().
GRANT SELECT ON audit_log TO vel_api, vel_system;
GRANT SELECT, INSERT ON audit_log TO vel_audit_fn;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM PUBLIC, vel_api, vel_system, vel_statuspage;

-- Defense in depth: even the table owner cannot rewrite history through SQL without
-- first dropping the trigger (which itself is a visible schema change).
CREATE FUNCTION audit_log_immutable() RETURNS trigger
  LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only' USING ERRCODE = '42501';
END $$;
CREATE TRIGGER audit_log_no_update_delete BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

-- entry_hash = SHA-256( prev_hash || UTF8( lp(tenant_id) lp(seq) lp(at_utc_iso_micros)
--                       lp(actor_kind) lp(actor_id) lp(action) lp(resource) ) || payload_enc )
-- where lp(x) = byte_length(x) ':' x. The verifier in Step 12 must mirror this exactly.
CREATE FUNCTION audit_append(
  p_tenant uuid, p_actor_kind text, p_actor_id text, p_action text, p_resource text, p_payload bytea
) RETURNS TABLE (seq bigint, entry_hash bytea)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
DECLARE
  v_prev bytea;
  v_seq  bigint;
  v_at   timestamptz := date_trunc('microseconds', clock_timestamp());
  v_hash bytea;
BEGIN
  -- The caller must be acting inside this tenant's context; SECURITY DEFINER must not
  -- become a way to write into another tenant's chain.
  IF p_tenant IS NULL OR p_tenant IS DISTINCT FROM vel_current_tenant() THEN
    RAISE EXCEPTION 'audit_append: tenant context mismatch' USING ERRCODE = '42501';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended('vel_audit:' || p_tenant::text, 0));

  SELECT a.seq, a.entry_hash INTO v_seq, v_prev
    FROM audit_log a WHERE a.tenant_id = p_tenant ORDER BY a.seq DESC LIMIT 1;
  IF NOT FOUND THEN
    v_seq := 0;
    v_prev := decode(repeat('00', 32), 'hex');
  END IF;
  v_seq := v_seq + 1;

  v_hash := sha256(
    v_prev
    || convert_to(
         vel_lp(p_tenant::text) || vel_lp(v_seq::text)
         || vel_lp(to_char(v_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
         || vel_lp(p_actor_kind) || vel_lp(p_actor_id) || vel_lp(p_action) || vel_lp(p_resource),
         'UTF8')
    || coalesce(p_payload, '\x'::bytea));

  INSERT INTO audit_log (tenant_id, seq, at, actor_kind, actor_id, action, resource, payload_enc, prev_hash, entry_hash)
  VALUES (p_tenant, v_seq, v_at, p_actor_kind, coalesce(p_actor_id, ''), p_action, coalesce(p_resource, ''),
          coalesce(p_payload, '\x'::bytea), v_prev, v_hash);

  RETURN QUERY SELECT v_seq, v_hash;
END $$;
ALTER FUNCTION audit_append(uuid, text, text, text, text, bytea) OWNER TO vel_audit_fn;
REVOKE ALL ON FUNCTION audit_append(uuid, text, text, text, text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit_append(uuid, text, text, text, text, bytea) TO vel_api, vel_system;

-- Global Merkle batches + OpenTimestamps proofs. Written only by the system role.
CREATE TABLE audit_batches (
  hour        timestamptz PRIMARY KEY,
  merkle_root bytea NOT NULL CHECK (length(merkle_root) = 32),
  leaf_count  int NOT NULL CHECK (leaf_count >= 0),
  ots_proof   bytea,
  anchored_at timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON audit_batches TO vel_api, vel_system;
GRANT INSERT, UPDATE ON audit_batches TO vel_system;

CREATE TABLE subscriptions (
  tenant_id                uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  provider                 text NOT NULL CHECK (provider IN ('stripe', 'razorpay')),
  provider_customer_id     text,
  provider_subscription_id text,
  status                   text NOT NULL CHECK (status IN ('trialing', 'active', 'past_due', 'canceled')),
  plan_id                  text NOT NULL REFERENCES plans(id),
  current_period_end       timestamptz,
  updated_at               timestamptz NOT NULL DEFAULT now()
);
SELECT vel_secure_table('subscriptions', 'SELECT', 'SELECT, INSERT, UPDATE');

CREATE TABLE usage_counters (
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  period    date NOT NULL,
  metric    text NOT NULL CHECK (length(metric) <= 64),
  value     bigint NOT NULL DEFAULT 0 CHECK (value >= 0),
  PRIMARY KEY (tenant_id, period, metric)
);
SELECT vel_secure_table('usage_counters', 'SELECT', 'SELECT, INSERT, UPDATE');

-- Webhooks arrive before a tenant is known: global, system-role only, idempotent by provider event id.
CREATE TABLE billing_events (
  id                uuid PRIMARY KEY DEFAULT uuidv7(),
  provider          text NOT NULL CHECK (provider IN ('stripe', 'razorpay')),
  provider_event_id text NOT NULL,
  received_at       timestamptz NOT NULL DEFAULT now(),
  processed_at      timestamptz,
  payload           jsonb NOT NULL,
  UNIQUE (provider, provider_event_id)
);
GRANT SELECT, INSERT, UPDATE ON billing_events TO vel_system;
