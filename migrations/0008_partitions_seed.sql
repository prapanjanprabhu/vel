-- 0008_partitions_seed: daily partition management (ADR-0012) and reference data.

-- Only these parents may be managed; the function is SECURITY DEFINER, so the allow-list matters.
CREATE FUNCTION vel_ensure_daily_partitions(p_parent text, p_from date, p_to date) RETURNS int
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
DECLARE
  d date;
  n int := 0;
  child text;
BEGIN
  IF p_parent NOT IN ('check_results', 'metric_samples', 'synthetic_runs') THEN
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

-- Drops whole partitions older than p_keep_days (O(1) retention, no DELETE).
CREATE FUNCTION vel_drop_expired_partitions(p_parent text, p_keep_days int) RETURNS int
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
DECLARE
  r record;
  n int := 0;
  cutoff date := (now() AT TIME ZONE 'UTC')::date - p_keep_days;
  day text;
BEGIN
  IF p_parent NOT IN ('check_results', 'metric_samples', 'synthetic_runs') THEN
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

REVOKE ALL ON FUNCTION vel_ensure_daily_partitions(text, date, date), vel_drop_expired_partitions(text, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vel_ensure_daily_partitions(text, date, date), vel_drop_expired_partitions(text, int) TO vel_system;

-- Initial partitions: yesterday .. +3 days.
SELECT vel_ensure_daily_partitions(t, (now() AT TIME ZONE 'UTC')::date - 1, (now() AT TIME ZONE 'UTC')::date + 3)
  FROM unnest(ARRAY['check_results', 'metric_samples', 'synthetic_runs']) AS t;

INSERT INTO regions (id, name) VALUES ('in', 'India'), ('eu', 'Europe'), ('us', 'United States');

INSERT INTO plans (id, name, limits) VALUES
  ('free',  'Free',  '{"monitors": 5,   "min_interval_s": 300, "status_pages": 1,  "members": 2,  "synthetic_checks": 0}'),
  ('team',  'Team',  '{"monitors": 50,  "min_interval_s": 60,  "status_pages": 5,  "members": 10, "synthetic_checks": 5}'),
  ('scale', 'Scale', '{"monitors": 250, "min_interval_s": 60,  "status_pages": 20, "members": 50, "synthetic_checks": 25}');
