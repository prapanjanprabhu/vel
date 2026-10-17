-- 0015_audit_anchoring: hourly Merkle batches with stored leaves, per-tenant anchor summaries, OpenTimestamps state.
--
-- Every hour (after a grace period) the system role hashes all audit entries written in that hour into one RFC 6962
-- Merkle tree and stamps the root with OpenTimestamps. Each tenant can later prove that an entry existed no later
-- than the Bitcoin block that confirmed the batch, and can detect deletion or insertion of anchored history by
-- comparing its own chain with the per-tenant summary recorded here.

-- Leaves are opaque SHA-256 values (tenant, seq and entry hash are folded in), kept so a tenant can compute an
-- inclusion path without being able to read any other tenant's rows. 32 bytes per entry, concatenated in leaf order.
ALTER TABLE audit_batches ADD COLUMN leaves bytea NOT NULL DEFAULT '\x'::bytea;
ALTER TABLE audit_batches ADD CONSTRAINT audit_batches_leaves_len CHECK (length(leaves) = leaf_count * 32);
ALTER TABLE audit_batches ADD COLUMN bitcoin_height bigint CHECK (bitcoin_height > 0);
ALTER TABLE audit_batches ADD COLUMN ots_checked_at timestamptz;
ALTER TABLE audit_batches ADD CONSTRAINT audit_batches_hour_aligned CHECK (hour = date_trunc('hour', hour AT TIME ZONE 'UTC') AT TIME ZONE 'UTC');
ALTER TABLE audit_batches ALTER COLUMN leaves DROP DEFAULT;

-- Batches are append-only evidence: once written, the root, leaves and hour never change; only the OpenTimestamps
-- proof (pending -> Bitcoin-confirmed) and its bookkeeping columns may be updated.
REVOKE UPDATE ON audit_batches FROM vel_system;
GRANT UPDATE (ots_proof, anchored_at, bitcoin_height, ots_checked_at) ON audit_batches TO vel_system;
CREATE FUNCTION audit_batches_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'audit_batches is append-only' USING ERRCODE = '42501';
  END IF;
  IF NEW.hour IS DISTINCT FROM OLD.hour OR NEW.merkle_root IS DISTINCT FROM OLD.merkle_root
     OR NEW.leaf_count IS DISTINCT FROM OLD.leaf_count OR NEW.leaves IS DISTINCT FROM OLD.leaves
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'audit_batches evidence columns are immutable' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER audit_batches_guard BEFORE UPDATE OR DELETE ON audit_batches
  FOR EACH ROW EXECUTE FUNCTION audit_batches_immutable();
CREATE TRIGGER audit_batches_no_truncate BEFORE TRUNCATE ON audit_batches
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();
REVOKE DELETE, TRUNCATE ON audit_batches FROM PUBLIC, vel_api, vel_system, vel_statuspage;

-- Per-tenant summary of what each batch covered. No FK to tenants: like audit_log, it must survive tenant deletion.
CREATE TABLE audit_batch_tenants (
  hour        timestamptz NOT NULL REFERENCES audit_batches (hour),
  tenant_id   uuid NOT NULL,
  first_seq   bigint NOT NULL CHECK (first_seq >= 1),
  last_seq    bigint NOT NULL CHECK (last_seq >= first_seq),
  entry_count int    NOT NULL CHECK (entry_count >= 1),
  last_hash   bytea  NOT NULL CHECK (length(last_hash) = 32),
  PRIMARY KEY (hour, tenant_id)
);
SELECT vel_secure_table('audit_batch_tenants', 'SELECT', 'SELECT, INSERT');
REVOKE UPDATE, DELETE, TRUNCATE ON audit_batch_tenants FROM PUBLIC, vel_api, vel_system, vel_statuspage;

-- Batching reads one hour of entries by time.
CREATE INDEX audit_log_at_idx ON audit_log (at, tenant_id, seq);
