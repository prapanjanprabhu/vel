// Package rollup aggregates raw check results into hourly per-region rollups. The public status page and the
// long-term uptime numbers read rollups only; raw results are kept for a few days (ADR-0012).
//
// The aggregation is idempotent: it recomputes whole hours from the raw rows and overwrites, so it can run on
// several API instances, be retried, and pick up late-arriving results without double counting.
package rollup

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RawRetention is how far back raw results exist; the first run after a start backfills this much.
const RawRetention = 7 * 24 * time.Hour

// Recent is how far back every later run recomputes. Results arrive within seconds of being measured, so the
// current and previous hour cover stragglers and the hour boundary.
const Recent = 2 * time.Hour

// advisoryKey makes concurrent instances take turns instead of contending for the same rows.
const advisoryKey int64 = 0x76656c726f6c6c31

// Service runs rollups on the system (cross-tenant) pool.
type Service struct {
	pool *pgxpool.Pool
	now  func() time.Time
	// backfilled is set after the first successful run.
	backfilled bool
}

// NewService creates a Service. pool must connect as the system role.
func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool, now: time.Now} }

// SetClock replaces the time source (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// Run recomputes the rollups for the window: the full raw retention on the first call, the recent hours after
// that. It returns the number of (monitor, region, hour) rows written; 0 if another instance holds the lock.
func (s *Service) Run(ctx context.Context) (int64, error) {
	window := Recent
	if !s.backfilled {
		window = RawRetention
	}
	n, err := s.Recompute(ctx, s.now().Add(-window))
	if err == nil {
		s.backfilled = true
	}
	return n, err
}

// Recompute rebuilds every hour from the one containing `from` onwards.
func (s *Service) Recompute(ctx context.Context, from time.Time) (int64, error) {
	start := from.UTC().Truncate(time.Hour)
	var written int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var got bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, advisoryKey).Scan(&got); err != nil {
			return err
		}
		if !got {
			return nil
		}
		// Hours are cut explicitly in UTC: date_trunc on a timestamptz uses the session time zone, which is wrong for
		// zones with a 30- or 45-minute offset.
		tag, err := tx.Exec(ctx, `
			INSERT INTO check_rollups_hourly (tenant_id, monitor_id, region, hour, up_count, total_count, p50_ms, p95_ms)
			SELECT tenant_id, monitor_id, region,
			       (date_trunc('hour', checked_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') AS hour,
			       count(*) FILTER (WHERE ok)::int,
			       count(*)::int,
			       percentile_disc(0.5)  WITHIN GROUP (ORDER BY latency_ms)::int,
			       percentile_disc(0.95) WITHIN GROUP (ORDER BY latency_ms)::int
			  FROM check_results
			 WHERE checked_at >= $1
			 GROUP BY tenant_id, monitor_id, region, 4
			 ORDER BY monitor_id, region, 4
			ON CONFLICT (monitor_id, region, hour) DO UPDATE
			   SET up_count = EXCLUDED.up_count, total_count = EXCLUDED.total_count,
			       p50_ms = EXCLUDED.p50_ms, p95_ms = EXCLUDED.p95_ms`, start)
		written = tag.RowsAffected()
		return err
	})
	return written, err
}
