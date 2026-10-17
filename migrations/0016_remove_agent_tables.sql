-- 0016_remove_agent_tables: Vel does not ship a customer-server agent (ADR-0023).
-- Server metrics, agent enrollment and remote remediation belong to a different product. The tables were
-- created by 0006 for an earlier plan and never held data in any release; remove them so the schema
-- matches the product boundary.

DROP TABLE IF EXISTS autoheal_results;
DROP TABLE IF EXISTS autoheal_tasks;
DROP TABLE IF EXISTS metric_rollups_5m;
DROP TABLE IF EXISTS metric_samples;
DROP TABLE IF EXISTS enrollment_tokens;
DROP TABLE IF EXISTS agents;
DROP TABLE IF EXISTS signing_keys;

-- The partition helpers keep their allow-list (they are SECURITY DEFINER); metric_samples leaves it.
CREATE OR REPLACE FUNCTION vel_ensure_daily_partitions(p_parent text, p_from date, p_to date) RETURNS int
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
DECLARE
  d date;
  n int := 0;
  child text;
BEGIN
  IF p_parent NOT IN ('check_results', 'synthetic_runs') THEN
    RAISE EXCEPTION 'partition management not allowed for %', p_parent USING ERRCODE = '42501';
  END IF;
  IF p_to < p_from OR p_to - p_from > 31 THEN
    RAISE EXCEPTION 'invalid partition range' USING ERRCODE = '22023';
  END IF;
  FOR d IN SELECT g::date FROM generate_series(p_from, p_to, interval '1 day') AS g LOOP
    child := format('%s_p%s', p_parent, to_char(d, 'YYYYMMDD'));
    IF to_regclass(format('public.%I', child)) IS NULL THEN
      EXECUTE format(
        'CREATE TABLE public.%I PARTITION OF public.%I FOR VALUES FROM (%L) TO (%L)',
        child, p_parent,
        (d::timestamp AT TIME ZONE 'UTC'), ((d + 1)::timestamp AT TIME ZONE 'UTC'));
      n := n + 1;
    END IF;
  END LOOP;
  RETURN n;
END $$;

CREATE OR REPLACE FUNCTION vel_drop_expired_partitions(p_parent text, p_keep_days int) RETURNS int
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
DECLARE
  r record;
  n int := 0;
  cutoff date := (now() AT TIME ZONE 'UTC')::date - p_keep_days;
  day text;
BEGIN
  IF p_parent NOT IN ('check_results', 'synthetic_runs') THEN
    RAISE EXCEPTION 'partition management not allowed for %', p_parent USING ERRCODE = '42501';
  END IF;
  IF p_keep_days < 1 THEN
    RAISE EXCEPTION 'p_keep_days must be >= 1' USING ERRCODE = '22023';
  END IF;
  FOR r IN
    SELECT c.relname
      FROM pg_inherits i
      JOIN pg_class c ON c.oid = i.inhrelid
      JOIN pg_class p ON p.oid = i.inhparent
     WHERE p.relname = p_parent AND c.relname ~ ('^' || p_parent || '_p[0-9]{8}$')
  LOOP
    day := right(r.relname, 8);
    IF to_date(day, 'YYYYMMDD') < cutoff THEN
      EXECUTE format('DROP TABLE public.%I', r.relname);
      n := n + 1;
    END IF;
  END LOOP;
  RETURN n;
END $$;
