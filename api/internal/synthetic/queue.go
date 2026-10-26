package synthetic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/envelope"
	"github.com/vel-app/vel/pkg/synthetic"
)

// Queue tuning.
const (
	// MaxAttempts is how often a run is handed out before it is given up on (runner crashed twice).
	MaxAttempts = 2
	leaseSlack  = 45 * time.Second
	// MaxClaim bounds one claim.
	MaxClaim = 5
)

// ErrUnknownLease means the lease does not exist, belongs to another region, expired or was already answered.
var ErrUnknownLease = errors.New("unknown lease")

// Job is what a runner receives. It carries no tenant identifier; secrets are the decrypted variables.
type Job struct {
	LeaseID      uuid.UUID         `json:"lease_id"`
	Host         string            `json:"host"`
	Definition   json.RawMessage   `json:"definition"`
	TimeoutS     int               `json:"timeout_s"`
	Variables    map[string]string `json:"variables"`
	LeaseExpires time.Time         `json:"lease_expires_at"`
}

// Queue runs with the system role: it schedules, hands out and records runs.
type Queue struct {
	pool *pgxpool.Pool
	keys *envelope.Keyring
	now  func() time.Time
}

// NewQueue creates a Queue. pool must connect as the system role.
func NewQueue(pool *pgxpool.Pool, keys *envelope.Keyring) *Queue {
	return &Queue{pool: pool, keys: keys, now: time.Now}
}

// SetClock replaces the time source (tests).
func (q *Queue) SetClock(now func() time.Time) { q.now = now }

// Schedule queues one run per region for every due check on a verified domain and moves next_run_at forward.
// It returns the number of runs queued.
func (q *Queue) Schedule(ctx context.Context) (int, error) {
	n := 0
	err := pgx.BeginFunc(ctx, q.pool, func(tx pgx.Tx) error {
		now := q.now()
		rows, err := tx.Query(ctx, `SELECT c.id, c.tenant_id, c.regions, c.interval_s FROM synthetic_checks c
			JOIN watched_domains d ON d.id = c.domain_id AND d.tenant_id = c.tenant_id
			WHERE NOT c.paused AND c.next_run_at <= $1 AND d.verified_at IS NOT NULL
			  AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = c.tenant_id AND t.status = 'active')
			ORDER BY c.next_run_at LIMIT 100 FOR UPDATE OF c SKIP LOCKED`, now)
		if err != nil {
			return err
		}
		type due struct {
			id, tenant uuid.UUID
			regions    []string
			interval   int
		}
		var list []due
		for rows.Next() {
			var d due
			if err := rows.Scan(&d.id, &d.tenant, &d.regions, &d.interval); err != nil {
				rows.Close()
				return err
			}
			list = append(list, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, d := range list {
			for _, region := range d.regions {
				tag, err := tx.Exec(ctx, `INSERT INTO synthetic_jobs (tenant_id, check_id, region, run_at, created_at) VALUES ($1, $2, $3, $4, $4) ON CONFLICT DO NOTHING`, d.tenant, d.id, region, now)
				if err != nil {
					return err
				}
				n += int(tag.RowsAffected())
			}
			if _, err := tx.Exec(ctx, `UPDATE synthetic_checks SET next_run_at = $2 WHERE id = $1`, d.id, now.Add(time.Duration(d.interval)*time.Second)); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

func (q *Queue) variables(ctx context.Context, tx pgx.Tx, tenantID, checkID uuid.UUID) (all map[string]string, secrets []string, err error) {
	rows, err := tx.Query(ctx, `SELECT id, name, value_enc, is_secret FROM synthetic_variables WHERE check_id = $1`, checkID)
	if err != nil {
		return nil, nil, err
	}
	type enc struct {
		id     uuid.UUID
		name   string
		blob   []byte
		secret bool
	}
	var list []enc
	for rows.Next() {
		var e enc
		if err := rows.Scan(&e.id, &e.name, &e.blob, &e.secret); err != nil {
			rows.Close()
			return nil, nil, err
		}
		list = append(list, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	all = map[string]string{}
	if len(list) == 0 {
		return all, nil, nil
	}
	dek, _, err := loadDEK(ctx, tx, q.keys, tenantID)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range list {
		plain, err := dek.Open(e.blob, aad(tenantID, e.id))
		if err != nil {
			return nil, nil, fmt.Errorf("variable %s cannot be decrypted", e.name)
		}
		all[e.name] = string(plain)
		if e.secret {
			secrets = append(secrets, string(plain))
		}
	}
	return all, secrets, nil
}

// Claim leases up to max runs for a region. Runs whose variables are missing are recorded as failed here and
// never reach a runner.
func (q *Queue) Claim(ctx context.Context, region string, max int) ([]Job, error) {
	if max < 1 || max > MaxClaim {
		return nil, errors.New("invalid max")
	}
	var out []Job
	err := pgx.BeginFunc(ctx, q.pool, func(tx pgx.Tx) error {
		now := q.now()
		// Runs that were handed out too often are dead: the runner keeps crashing on them.
		if _, err := tx.Exec(ctx, `UPDATE synthetic_jobs SET status = 'dead' WHERE region = $1 AND status = 'leased' AND lease_until < $2 AND attempts >= $3`, region, now, MaxAttempts); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT j.id, j.tenant_id, j.check_id, c.steps, c.timeout_s, d.hostname, j.attempts
			FROM synthetic_jobs j
			JOIN synthetic_checks c ON c.id = j.check_id AND c.tenant_id = j.tenant_id
			JOIN watched_domains d ON d.id = c.domain_id AND d.tenant_id = c.tenant_id
			WHERE j.region = $1 AND NOT c.paused AND d.verified_at IS NOT NULL
			  AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = j.tenant_id AND t.status = 'active')
			  AND ((j.status = 'queued' AND j.run_at <= $2) OR (j.status = 'leased' AND j.lease_until < $2))
			ORDER BY j.run_at LIMIT $3 FOR UPDATE OF j SKIP LOCKED`, region, now, max)
		if err != nil {
			return err
		}
		type pick struct {
			id, tenant, check uuid.UUID
			steps             json.RawMessage
			timeout           int
			host              string
			attempts          int
		}
		var picks []pick
		for rows.Next() {
			var p pick
			if err := rows.Scan(&p.id, &p.tenant, &p.check, &p.steps, &p.timeout, &p.host, &p.attempts); err != nil {
				rows.Close()
				return err
			}
			picks = append(picks, p)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, p := range picks {
			spec, err := synthetic.Parse(p.steps)
			if err != nil {
				if err := q.failUnrunnable(ctx, tx, p.id, p.tenant, p.check, region, "the stored definition is no longer valid", now); err != nil {
					return err
				}
				continue
			}
			vars, _, err := q.variables(ctx, tx, p.tenant, p.check)
			if err != nil {
				return err
			}
			var missing string
			for _, name := range spec.Variables() {
				if _, ok := vars[name]; !ok {
					missing = name
					break
				}
			}
			if missing != "" {
				if err := q.failUnrunnable(ctx, tx, p.id, p.tenant, p.check, region, "variable "+missing+" is not set", now); err != nil {
					return err
				}
				continue
			}
			used := map[string]string{}
			for _, name := range spec.Variables() {
				used[name] = vars[name]
			}
			lease := uuid.Must(uuid.NewV7())
			until := now.Add(time.Duration(p.timeout)*time.Second + leaseSlack)
			if _, err := tx.Exec(ctx, `UPDATE synthetic_jobs SET status = 'leased', lease_id = $2, lease_until = $3, attempts = attempts + 1 WHERE id = $1`, p.id, lease, until); err != nil {
				return err
			}
			out = append(out, Job{LeaseID: lease, Host: p.host, Definition: p.steps, TimeoutS: p.timeout, Variables: used, LeaseExpires: until})
		}
		return nil
	})
	return out, err
}

func (q *Queue) failUnrunnable(ctx context.Context, tx pgx.Tx, jobID, tenantID, checkID uuid.UUID, region, reason string, now time.Time) error {
	if _, err := tx.Exec(ctx, `INSERT INTO synthetic_runs (id, tenant_id, check_id, region, started_at, ok, duration_ms, failed_step, error, worker)
		VALUES ($1, $2, $3, $4, $5, false, 0, 1, $6, 'scheduler')`, uuid.Must(uuid.NewV7()), tenantID, checkID, region, now, reason); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE synthetic_checks SET last_run_at = $2, last_ok = false WHERE id = $1`, checkID, now); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE synthetic_jobs SET status = 'done' WHERE id = $1`, jobID)
	return err
}

// Complete records a runner's report. A lease is answered once; the region must match the lease.
func (q *Queue) Complete(ctx context.Context, region, worker string, lease uuid.UUID, res synthetic.Result) error {
	return pgx.BeginFunc(ctx, q.pool, func(tx pgx.Tx) error {
		now := q.now()
		var jobID, tenantID, checkID uuid.UUID
		var steps json.RawMessage
		err := tx.QueryRow(ctx, `SELECT j.id, j.tenant_id, j.check_id, c.steps FROM synthetic_jobs j
			JOIN synthetic_checks c ON c.id = j.check_id AND c.tenant_id = j.tenant_id
			WHERE j.lease_id = $1 AND j.region = $2 AND j.status = 'leased' AND j.lease_until >= $3 FOR UPDATE OF j`, lease, region, now).Scan(&jobID, &tenantID, &checkID, &steps)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnknownLease
		}
		if err != nil {
			return err
		}
		spec, err := synthetic.Parse(steps)
		if err != nil {
			return err
		}
		_, secrets, err := q.variables(ctx, tx, tenantID, checkID)
		if err != nil {
			return err
		}
		if err := res.Sanitize(secrets, len(spec.Steps)); err != nil {
			return fmt.Errorf("%w: %w", ErrBadResult, err)
		}
		stepsJSON, _ := json.Marshal(res.Steps)
		runID := uuid.Must(uuid.NewV7())
		started := now.Add(-time.Duration(res.DurationMS) * time.Millisecond)
		if _, err := tx.Exec(ctx, `INSERT INTO synthetic_runs (id, tenant_id, check_id, region, started_at, ok, duration_ms, ttfb_ms, lcp_ms, cls, failed_step, error, steps, worker)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NULLIF($12, ''), $13, $14)`,
			runID, tenantID, checkID, region, started, res.OK, res.DurationMS, res.TTFBMS, res.LCPMS, res.CLS, res.FailedStep, res.Error, stepsJSON, worker); err != nil {
			return err
		}
		if len(res.Screenshot) > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO synthetic_screenshots (run_id, tenant_id, png, created_at) VALUES ($1, $2, $3, $4)`, runID, tenantID, res.Screenshot, now); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE synthetic_checks SET last_run_at = $2, last_ok = $3 WHERE id = $1`, checkID, now, res.OK); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE synthetic_jobs SET status = 'done' WHERE id = $1`, jobID)
		return err
	})
}

// ErrBadResult marks a report that failed validation.
var ErrBadResult = errors.New("invalid result")

// Prune removes finished queue entries, never-claimed ones and screenshots older than a week.
func (q *Queue) Prune(ctx context.Context) (int64, error) {
	now := q.now()
	var total int64
	for _, c := range []struct {
		sql string
		arg time.Time
	}{
		{`DELETE FROM synthetic_jobs WHERE status IN ('done', 'dead') AND created_at < $1`, now.Add(-time.Hour)},
		{`DELETE FROM synthetic_jobs WHERE status = 'queued' AND run_at < $1`, now.Add(-30 * time.Minute)},
		{`DELETE FROM synthetic_screenshots WHERE created_at < $1`, now.Add(-7 * 24 * time.Hour)},
	} {
		tag, err := q.pool.Exec(ctx, c.sql, c.arg)
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
	}
	return total, nil
}
