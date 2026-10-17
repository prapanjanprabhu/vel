// Package jobs is the check-job queue (ADR-0003) and result pipeline. It runs as the vel_system database role
// because scheduling is inherently cross-tenant; every statement is explicit about the rows it touches.
//
// Lifecycle: the scheduler enqueues one job per monitor and region -> a worker claims it (a lease, taken with
// FOR UPDATE SKIP LOCKED) -> the worker posts a result, which is stored and fed to the quorum evaluator in the
// same transaction -> the reaper requeues jobs whose lease expired (max 3 attempts, then dead).
package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/quorum"
	"github.com/vel-app/vel/pkg/checks"
)

// Defaults.
const (
	DefaultLease = 90 * time.Second
	MaxAttempts  = 3
	MaxClaim     = 50
)

// ErrUnknownLease means the lease does not exist, belongs to another region, or was already answered.
var ErrUnknownLease = errors.New("unknown, expired or already answered lease")

// Store implements the queue on PostgreSQL.
type Store struct {
	pool  *pgxpool.Pool // role vel_system
	now   func() time.Time
	lease time.Duration
}

// NewStore creates a Store. pool must connect as vel_system.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool, now: time.Now, lease: DefaultLease}
}

// SetClock replaces the time source (tests).
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// Enqueue creates one pending job per region for every due, unpaused monitor of an active tenant and moves
// each monitor's next_run_at forward without drift. It returns the number of jobs created.
func (s *Store) Enqueue(ctx context.Context, limit int) (int, error) {
	now := s.now()
	var n int
	err := s.pool.QueryRow(ctx, `
		WITH due AS (
		  SELECT m.id, m.tenant_id, m.regions, m.interval_s, m.next_run_at
		    FROM monitors m JOIN tenants t ON t.id = m.tenant_id AND t.status = 'active'
		   WHERE NOT m.paused AND m.next_run_at <= $1
		   ORDER BY m.next_run_at LIMIT $2
		     FOR UPDATE OF m SKIP LOCKED
		), bumped AS (
		  UPDATE monitors m
		     SET next_run_at = GREATEST(due.next_run_at + make_interval(secs => due.interval_s), $1)
		    FROM due WHERE m.id = due.id
		  RETURNING m.id, m.tenant_id, m.regions
		), ins AS (
		  INSERT INTO jobs (tenant_id, kind, region, monitor_id, run_at)
		  SELECT b.tenant_id, 'check', r, b.id, $1 FROM bumped b, unnest(b.regions) AS r
		  ON CONFLICT DO NOTHING
		  RETURNING 1
		)
		SELECT count(*) FROM ins`, now, limit).Scan(&n)
	return n, err
}

// Claimed is a leased job together with what the worker needs to execute it.
type Claimed struct {
	LeaseID      uuid.UUID
	Type         checks.Type
	Target       string
	TimeoutS     int
	Config       json.RawMessage
	LeaseExpires time.Time
}

// Claim leases up to max queued jobs for region. Concurrent claimers never receive the same job.
func (s *Store) Claim(ctx context.Context, region string, max int) ([]Claimed, error) {
	if max < 1 {
		return nil, nil
	}
	max = min(max, MaxClaim)
	now := s.now()
	rows, err := s.pool.Query(ctx, `
		WITH picked AS (
		  SELECT j.id FROM jobs j JOIN monitors m ON m.id = j.monitor_id AND NOT m.paused
		   WHERE j.region = $1 AND j.status = 'queued' AND j.run_at <= $2
		   ORDER BY j.run_at LIMIT $3
		     FOR UPDATE OF j SKIP LOCKED
		), upd AS (
		  UPDATE jobs j
		     SET status = 'leased', lease_id = gen_random_uuid(), lease_expires_at = $4, attempts = j.attempts + 1
		    FROM picked WHERE j.id = picked.id
		  RETURNING j.lease_id, j.lease_expires_at, j.monitor_id
		)
		SELECT upd.lease_id, upd.lease_expires_at, m.type, m.target, m.timeout_s, m.config
		  FROM upd JOIN monitors m ON m.id = upd.monitor_id`,
		region, now, max, now.Add(s.lease))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Claimed
	for rows.Next() {
		var c Claimed
		var typ string
		if err := rows.Scan(&c.LeaseID, &c.LeaseExpires, &typ, &c.Target, &c.TimeoutS, &c.Config); err != nil {
			return nil, err
		}
		c.Type = checks.Type(typ)
		out = append(out, c)
	}
	return out, rows.Err()
}

var validClasses = map[string]bool{
	"": true, "status": true, "keyword": true, "timeout": true, "dns": true, "connect": true, "blocked": true,
	"redirect": true, "response_too_large": true, "tls": true, "tls_expired": true, "tls_expiring": true,
	"tls_hostname": true, "tls_untrusted": true, "invalid": true, "internal": true, "canceled": true,
}

// sanitize bounds everything a worker reports: a compromised worker must not be able to store arbitrary data.
func sanitize(r checks.Result) (checks.Result, error) {
	if !validClasses[r.ErrorClass] {
		return r, errors.New("unknown error_class")
	}
	r.StatusCode = max(0, min(r.StatusCode, 599))
	r.LatencyMS = max(0, min(r.LatencyMS, 10*60*1000))
	r.TTFBMS = max(0, min(r.TTFBMS, 10*60*1000))
	r.Bytes = max(0, min(r.Bytes, 1<<40))
	if r.OK && r.ErrorClass != "" {
		return r, errors.New("a successful result cannot carry an error class")
	}
	if !r.OK && r.ErrorClass == "" {
		r.ErrorClass = "connect"
	}
	return r, nil
}

// Outcome describes what a result did to the monitor's confirmed state.
type Outcome struct {
	Decision quorum.Decision
}

// Complete stores a worker's result for a lease and runs the quorum evaluation in the same transaction.
func (s *Store) Complete(ctx context.Context, region string, lease uuid.UUID, res checks.Result) (*Outcome, error) {
	res, err := sanitize(res)
	if err != nil {
		return nil, err
	}
	now := s.now()
	var out *Outcome
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var tenantID, monitorID uuid.UUID
		err := tx.QueryRow(ctx, `UPDATE jobs SET status = 'done'
			WHERE lease_id = $1 AND region = $2 AND status = 'leased' RETURNING tenant_id, monitor_id`, lease, region).Scan(&tenantID, &monitorID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnknownLease
		}
		if err != nil {
			return err
		}
		var intervalS int
		var regions []string
		if err := tx.QueryRow(ctx, `SELECT interval_s, regions FROM monitors WHERE id = $1`, monitorID).Scan(&intervalS, &regions); err != nil {
			return err
		}
		var status, class any
		if res.StatusCode != 0 {
			status = res.StatusCode
		}
		if res.ErrorClass != "" {
			class = res.ErrorClass
		}
		if _, err := tx.Exec(ctx, `INSERT INTO check_results (tenant_id, monitor_id, region, checked_at, ok, status_code, latency_ms, ttfb_ms, error_class, cert_not_after, bytes)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			tenantID, monitorID, region, now, res.OK, status, res.LatencyMS, res.TTFBMS, class, res.CertNotAfter, res.Bytes); err != nil {
			return err
		}
		d, err := s.evaluate(ctx, tx, tenantID, monitorID, regions, time.Duration(intervalS)*time.Second, now)
		if err != nil {
			return err
		}
		out = &Outcome{Decision: d}
		return nil
	})
	return out, err
}

type regionState struct {
	OK    bool      `json:"ok"`
	At    time.Time `json:"at"`
	Class string    `json:"class,omitempty"`
}

func (s *Store) evaluate(ctx context.Context, tx pgx.Tx, tenantID, monitorID uuid.UUID, regions []string, interval time.Duration, now time.Time) (quorum.Decision, error) {
	if _, err := tx.Exec(ctx, `INSERT INTO monitor_state (monitor_id, tenant_id, status, since) VALUES ($1, $2, 'unknown', $3) ON CONFLICT (monitor_id) DO NOTHING`,
		monitorID, tenantID, now); err != nil {
		return quorum.Decision{}, err
	}
	// Row lock: results for one monitor are evaluated one at a time.
	var prev string
	if err := tx.QueryRow(ctx, `SELECT status FROM monitor_state WHERE monitor_id = $1 FOR UPDATE`, monitorID).Scan(&prev); err != nil {
		return quorum.Decision{}, err
	}
	// Only results inside the freshness window can matter; the time bound also prunes partitions.
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (region) region, ok, checked_at, coalesce(error_class, '')
		FROM check_results WHERE monitor_id = $1 AND checked_at > $2 ORDER BY region, checked_at DESC`,
		monitorID, now.Add(-quorum.FreshWindow(interval)))
	if err != nil {
		return quorum.Decision{}, err
	}
	var results []quorum.Result
	snapshot := map[string]regionState{}
	for rows.Next() {
		var r quorum.Result
		if err := rows.Scan(&r.Region, &r.OK, &r.At, &r.Class); err != nil {
			rows.Close()
			return quorum.Decision{}, err
		}
		results = append(results, r)
		snapshot[r.Region] = regionState{OK: r.OK, At: r.At, Class: r.Class}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return quorum.Decision{}, err
	}

	d := quorum.Evaluate(quorum.Status(prev), regions, results, now, interval)
	snap, err := json.Marshal(snapshot)
	if err != nil {
		return d, err
	}
	if d.Changed {
		if _, err := tx.Exec(ctx, `UPDATE monitor_state SET status = $2, since = $3, region_results = $4, updated_at = $3 WHERE monitor_id = $1`,
			monitorID, string(d.Status), now, snap); err != nil {
			return d, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO monitor_events (tenant_id, monitor_id, from_status, to_status, at, region_results) VALUES ($1, $2, $3, $4, $5, $6)`,
			tenantID, monitorID, prev, string(d.Status), now, snap); err != nil {
			return d, err
		}
		return d, nil
	}
	_, err = tx.Exec(ctx, `UPDATE monitor_state SET region_results = $2, updated_at = $3 WHERE monitor_id = $1`, monitorID, snap, now)
	return d, err
}

// Reap requeues jobs whose lease expired (up to MaxAttempts) and kills the rest. A dead job frees its slot so
// the next scheduling round creates a fresh one; the missing result simply leaves that region "stale".
func (s *Store) Reap(ctx context.Context) (requeued, dead int, err error) {
	err = s.pool.QueryRow(ctx, `
		WITH r AS (
		  UPDATE jobs SET status = CASE WHEN attempts >= $2 THEN 'dead' ELSE 'queued' END,
		                  lease_id = NULL, lease_expires_at = NULL
		   WHERE status = 'leased' AND lease_expires_at < $1
		  RETURNING status
		)
		SELECT count(*) FILTER (WHERE status = 'queued'), count(*) FILTER (WHERE status = 'dead') FROM r`,
		s.now(), MaxAttempts).Scan(&requeued, &dead)
	return requeued, dead, err
}

// Prune removes finished jobs after an hour and queued jobs that never found a worker after 30 minutes.
func (s *Store) Prune(ctx context.Context) (int64, error) {
	now := s.now()
	tag, err := s.pool.Exec(ctx, `DELETE FROM jobs WHERE (status IN ('done', 'dead') AND created_at < $1) OR (status = 'queued' AND run_at < $2)`,
		now.Add(-time.Hour), now.Add(-30*time.Minute))
	return tag.RowsAffected(), err
}

// Maintain keeps daily partitions available and drops expired ones (ADR-0012).
func (s *Store) Maintain(ctx context.Context) error {
	retention := map[string]int{"check_results": 7, "metric_samples": 7, "synthetic_runs": 30}
	for table, keep := range retention {
		if _, err := s.pool.Exec(ctx, `SELECT vel_ensure_daily_partitions($1, ($2::timestamptz AT TIME ZONE 'UTC')::date - 1, ($2::timestamptz AT TIME ZONE 'UTC')::date + 3)`, table, s.now()); err != nil {
			return fmt.Errorf("ensure partitions %s: %w", table, err)
		}
		if _, err := s.pool.Exec(ctx, `SELECT vel_drop_expired_partitions($1, $2)`, table, keep); err != nil {
			return fmt.Errorf("drop partitions %s: %w", table, err)
		}
	}
	return nil
}
