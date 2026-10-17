package monitors

import (
	"context"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
)

// Result is one stored check outcome.
type Result struct {
	CheckedAt    time.Time  `json:"checked_at"`
	Region       string     `json:"region"`
	OK           bool       `json:"ok"`
	StatusCode   *int       `json:"status_code"`
	LatencyMS    *int       `json:"latency_ms"`
	TTFBMS       *int       `json:"ttfb_ms"`
	ErrorClass   *string    `json:"error_class"`
	CertNotAfter *time.Time `json:"cert_not_after"`
}

// Results returns the latest check results of a monitor, newest first. before (optional) pages backwards.
func (s *Service) Results(ctx context.Context, p *auth.Principal, id uuid.UUID, limit int, before time.Time) ([]Result, error) {
	if err := s.require(p, rbac.MonitorRead); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, 500)
	if before.IsZero() {
		before = s.now().Add(time.Minute)
	}
	out := []Result{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		if _, err := s.fetch(ctx, tx, id); err != nil { // 404 for other tenants' monitors, via RLS
			return err
		}
		rows, err := tx.Query(ctx, `SELECT checked_at, region, ok, status_code, latency_ms, ttfb_ms, error_class, cert_not_after
			FROM check_results WHERE monitor_id = $1 AND checked_at < $2 ORDER BY checked_at DESC LIMIT $3`, id, before, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Result
			if err := rows.Scan(&r.CheckedAt, &r.Region, &r.OK, &r.StatusCode, &r.LatencyMS, &r.TTFBMS, &r.ErrorClass, &r.CertNotAfter); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// RegionUptime is the share of successful checks of one region.
type RegionUptime struct {
	Region string `json:"region"`
	Checks int    `json:"checks"`
	OK     int    `json:"ok"`
}

// Uptime summarises a monitor over a recent window (raw results are kept for 7 days).
type Uptime struct {
	Hours        int            `json:"hours"`
	Checks       int            `json:"checks"`
	OK           int            `json:"ok"`
	UptimePct    *float64       `json:"uptime_pct"` // nil when there are no checks yet
	AvgLatencyMS *int           `json:"avg_latency_ms"`
	P95LatencyMS *int           `json:"p95_latency_ms"`
	ByRegion     []RegionUptime `json:"by_region"`
}

// Uptime computes the summary for the last `hours` hours (1-168).
func (s *Service) Uptime(ctx context.Context, p *auth.Principal, id uuid.UUID, hours int) (*Uptime, error) {
	if err := s.require(p, rbac.MonitorRead); err != nil {
		return nil, err
	}
	if hours <= 0 {
		hours = 24
	}
	if hours > 168 {
		return nil, invalid("hours must be between 1 and 168")
	}
	u := &Uptime{Hours: hours, ByRegion: []RegionUptime{}}
	since := s.now().Add(-time.Duration(hours) * time.Hour)
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		if _, err := s.fetch(ctx, tx, id); err != nil {
			return err
		}
		var avg, p95 *float64
		if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE ok), avg(latency_ms) FILTER (WHERE ok),
				percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE ok AND latency_ms IS NOT NULL)
			FROM check_results WHERE monitor_id = $1 AND checked_at >= $2`, id, since).Scan(&u.Checks, &u.OK, &avg, &p95); err != nil {
			return err
		}
		if u.Checks > 0 {
			pct := float64(u.OK) / float64(u.Checks) * 100
			pct, _ = strconv.ParseFloat(strconv.FormatFloat(pct, 'f', 3, 64), 64)
			u.UptimePct = &pct
		}
		if avg != nil {
			v := int(*avg + 0.5)
			u.AvgLatencyMS = &v
		}
		if p95 != nil {
			v := int(*p95 + 0.5)
			u.P95LatencyMS = &v
		}
		rows, err := tx.Query(ctx, `SELECT region, count(*), count(*) FILTER (WHERE ok) FROM check_results WHERE monitor_id = $1 AND checked_at >= $2 GROUP BY region ORDER BY region`, id, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r RegionUptime
			if err := rows.Scan(&r.Region, &r.Checks, &r.OK); err != nil {
				return err
			}
			u.ByRegion = append(u.ByRegion, r)
		}
		return rows.Err()
	})
	return u, err
}
