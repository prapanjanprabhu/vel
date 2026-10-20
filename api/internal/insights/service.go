package insights

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
)

// Errors mapped to HTTP statuses.
var (
	ErrInvalid  = errors.New("invalid request")
	ErrNotFound = errors.New("not found")
)

// MaxDays bounds a report to the retention of the hourly rollups.
const MaxDays = 400

// maxIncidents bounds how many incidents one report reads.
const maxIncidents = 5000

// Service builds reports with the tenant-scoped API role (read-only).
type Service struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// NewService creates a Service.
func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool, now: time.Now} }

// SetClock replaces the time source (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// Period describes the reported time range.
type Period struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	Days int       `json:"days"`
}

// MonitorRow is one line of the report.
type MonitorRow struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Type            string     `json:"type"`
	Paused          bool       `json:"paused"`
	Checks          int        `json:"checks"`
	SuccessRate     *float64   `json:"success_rate"`     // percent of individual checks that passed
	Uptime          *float64   `json:"uptime"`           // percent of time without a confirmed incident
	DowntimeMinutes int        `json:"downtime_minutes"` // overlapping incidents counted once
	Incidents       int        `json:"incidents"`
	MTTRMinutes     *int       `json:"mttr_minutes"`
	P50TypicalMS    *int       `json:"p50_typical_ms"` // median of the hourly p50 values
	P95TypicalMS    *int       `json:"p95_typical_ms"` // median of the hourly p95 values
	P95WorstMS      *int       `json:"p95_worst_ms"`   // highest hourly p95
	LastIncidentAt  *time.Time `json:"last_incident_at"`
}

// SyntheticRow summarises a browser check.
type SyntheticRow struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Runs     int     `json:"runs"`
	Failures int     `json:"failures"`
	FailRate float64 `json:"fail_rate"`
}

// Totals is the headline of a report.
type Totals struct {
	Monitors        int      `json:"monitors"`
	Incidents       int      `json:"incidents"`
	DowntimeMinutes int      `json:"downtime_minutes"`
	MTTRMinutes     *int     `json:"mttr_minutes"`
	Uptime          *float64 `json:"uptime"` // average of the monitors' uptime, weighted equally
	Findings        int      `json:"findings"`
}

// Report is the whole reliability report.
type Report struct {
	Period    Period         `json:"period"`
	SLO       float64        `json:"slo"`
	Totals    Totals         `json:"totals"`
	Monitors  []MonitorRow   `json:"monitors"`
	Insights  []Insight      `json:"insights"`
	Clusters  []Cluster      `json:"clusters"`
	Expiries  []Expiry       `json:"expiries"`
	Synthetic []SyntheticRow `json:"synthetic"`
	Notes     []string       `json:"notes"`
}

// IncidentRow is an incident for the timeline export.
type IncidentRow struct {
	ID         string     `json:"id"`
	Monitor    string     `json:"monitor"`
	Title      string     `json:"title"`
	Severity   string     `json:"severity"`
	State      string     `json:"state"`
	OpenedAt   time.Time  `json:"opened_at"`
	AckedAt    *time.Time `json:"acknowledged_at"`
	ResolvedAt *time.Time `json:"resolved_at"`
}

var reportNotes = []string{
	"Uptime is the share of the period without a confirmed incident (two regions agreeing). Success rate is the share of individual checks that passed. They differ on purpose.",
	"Latency figures are medians of hourly percentiles, not exact percentiles over the whole period.",
	"Vel receives no deployment events, so it never attributes an incident or a slowdown to a deployment.",
}

func pct(a, b int) *float64 {
	if b == 0 {
		return nil
	}
	v := math.Round(float64(a)/float64(b)*100000) / 1000
	return &v
}

func minutes(d time.Duration) int { return int(d.Round(time.Minute) / time.Minute) }

func (s *Service) window(days int) (Period, error) {
	if days == 0 {
		days = 30
	}
	if days < 1 || days > MaxDays {
		return Period{}, fmt.Errorf("%w: days must be between 1 and %d", ErrInvalid, MaxDays)
	}
	to := s.now().UTC()
	return Period{From: to.Add(-time.Duration(days) * 24 * time.Hour), To: to, Days: days}, nil
}

type monitorInfo struct {
	id, name, typ, target string
	paused                bool
	created               time.Time
}

func loadMonitors(ctx context.Context, tx pgx.Tx) ([]monitorInfo, error) {
	rows, err := tx.Query(ctx, `SELECT id, name, type, target, paused, created_at FROM monitors ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []monitorInfo
	for rows.Next() {
		var m monitorInfo
		var id uuid.UUID
		if err := rows.Scan(&id, &m.name, &m.typ, &m.target, &m.paused, &m.created); err != nil {
			return nil, err
		}
		m.id = id.String()
		out = append(out, m)
	}
	return out, rows.Err()
}

func loadIncidents(ctx context.Context, tx pgx.Tx, from, to time.Time, monitor *uuid.UUID, monitorOnly bool) ([]Incident, error) {
	rows, err := tx.Query(ctx, `SELECT id, monitor_id, title, severity, state, opened_at, acknowledged_at, resolved_at FROM incidents
		WHERE opened_at < $2 AND COALESCE(resolved_at, 'infinity') > $1 AND (NOT $5 OR monitor_id IS NOT NULL) AND ($3::uuid IS NULL OR monitor_id = $3)
		ORDER BY opened_at LIMIT $4`, from, to, monitor, maxIncidents, monitorOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		var in Incident
		var id uuid.UUID
		var mid *uuid.UUID
		if err := rows.Scan(&id, &mid, &in.Title, &in.Severity, &in.State, &in.OpenedAt, &in.AckedAt, &in.ResolvedAt); err != nil {
			return nil, err
		}
		in.ID = id.String()
		if mid != nil {
			in.MonitorID = mid.String()
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

type rollup struct {
	up, total       int
	p50, p95, worst *int
}

func loadRollups(ctx context.Context, tx pgx.Tx, from, to time.Time) (map[string]rollup, error) {
	rows, err := tx.Query(ctx, `SELECT monitor_id, sum(up_count)::int, sum(total_count)::int,
			percentile_disc(0.5) WITHIN GROUP (ORDER BY p50_ms), percentile_disc(0.5) WITHIN GROUP (ORDER BY p95_ms), max(p95_ms)
		FROM check_rollups_hourly WHERE hour >= date_trunc('hour', $1::timestamptz) AND hour < $2 GROUP BY monitor_id`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]rollup{}
	for rows.Next() {
		var id uuid.UUID
		var r rollup
		if err := rows.Scan(&id, &r.up, &r.total, &r.p50, &r.p95, &r.worst); err != nil {
			return nil, err
		}
		out[id.String()] = r
	}
	return out, rows.Err()
}

type p95Window struct{ p95, samples int }

func loadP95(ctx context.Context, tx pgx.Tx, from, to time.Time) (map[string]p95Window, error) {
	rows, err := tx.Query(ctx, `SELECT monitor_id, percentile_disc(0.5) WITHIN GROUP (ORDER BY p95_ms), count(p95_ms)
		FROM check_rollups_hourly WHERE hour >= $1 AND hour < $2 AND p95_ms IS NOT NULL GROUP BY monitor_id`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]p95Window{}
	for rows.Next() {
		var id uuid.UUID
		var w p95Window
		if err := rows.Scan(&id, &w.p95, &w.samples); err != nil {
			return nil, err
		}
		out[id.String()] = w
	}
	return out, rows.Err()
}

// Report builds the reliability report for the last `days` days. slo is a percentage (0 means the default).
func (s *Service) Report(ctx context.Context, p *auth.Principal, days int, slo float64) (*Report, error) {
	if !p.Can(rbac.MonitorRead) {
		return nil, auth.ErrForbidden
	}
	if slo == 0 {
		slo = DefaultSLO
	}
	if slo < 50 || slo > 100 {
		return nil, fmt.Errorf("%w: the uptime target must be between 50 and 100 percent", ErrInvalid)
	}
	per, err := s.window(days)
	if err != nil {
		return nil, err
	}
	now := per.To
	rep := &Report{Period: per, SLO: slo, Monitors: []MonitorRow{}, Insights: []Insight{}, Clusters: []Cluster{}, Expiries: []Expiry{}, Synthetic: []SyntheticRow{}, Notes: reportNotes}
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		mons, err := loadMonitors(ctx, tx)
		if err != nil {
			return err
		}
		incidents, err := loadIncidents(ctx, tx, per.From, per.To, nil, true)
		if err != nil {
			return err
		}
		roll, err := loadRollups(ctx, tx, per.From, per.To)
		if err != nil {
			return err
		}
		recent, err := loadP95(ctx, tx, now.Add(-7*24*time.Hour), now)
		if err != nil {
			return err
		}
		prior, err := loadP95(ctx, tx, now.Add(-14*24*time.Hour), now.Add(-7*24*time.Hour))
		if err != nil {
			return err
		}
		refs := map[string]MonitorRef{}
		byMon := map[string][]Incident{}
		for _, in := range incidents {
			byMon[in.MonitorID] = append(byMon[in.MonitorID], in)
		}
		var uptimeSum float64
		uptimeN := 0
		var totalDown time.Duration
		var mttrSum time.Duration
		mttrN, incTotal := 0, 0
		for _, m := range mons {
			refs[m.id] = MonitorRef{ID: m.id, Name: m.name, Target: m.target}
			r := roll[m.id]
			mine := byMon[m.id]
			down := Downtime(mine, per.From, per.To, now)
			row := MonitorRow{ID: m.id, Name: m.name, Type: m.typ, Paused: m.paused, Checks: r.total, DowntimeMinutes: minutes(down), P50TypicalMS: r.p50, P95TypicalMS: r.p95, P95WorstMS: r.worst}
			row.SuccessRate = pct(r.up, r.total)
			// A monitor that did not exist for the whole period is measured over the time it did exist.
			start := per.From
			if m.created.After(start) {
				start = m.created
			}
			var uptime float64
			if r.total > 0 || len(mine) > 0 {
				uptime = Uptime(down, per.To.Sub(start))
				u := math.Round(uptime*1000) / 1000
				row.Uptime = &u
				uptimeSum += uptime
				uptimeN++
			}
			for _, in := range mine {
				if !in.OpenedAt.Before(per.From) {
					row.Incidents++
					at := in.OpenedAt
					if row.LastIncidentAt == nil || at.After(*row.LastIncidentAt) {
						row.LastIncidentAt = &at
					}
				}
			}
			if d, n := MeanTimeToResolve(mine, per.From, per.To); n > 0 {
				v := minutes(d)
				row.MTTRMinutes = &v
				mttrSum += d * time.Duration(n)
				mttrN += n
			}
			totalDown += down
			incTotal += row.Incidents
			rep.Monitors = append(rep.Monitors, row)
			facts := MonitorFacts{ID: m.id, Name: m.name, Paused: m.paused, Created: m.created, Checks: r.total, Incident: mine, Uptime: 100, From: per.From, To: per.To, SLO: slo,
				P95Recent: recent[m.id].p95, SamplesRecent: recent[m.id].samples, P95Prior: prior[m.id].p95, SamplesPrior: prior[m.id].samples}
			if row.Uptime != nil {
				facts.Uptime = *row.Uptime
			}
			rep.Insights = append(rep.Insights, MonitorInsights(facts)...)
		}
		rep.Clusters = Correlate(incidents, refs)
		if rep.Clusters == nil {
			rep.Clusters = []Cluster{}
		}

		// Browser checks.
		srows, err := tx.Query(ctx, `SELECT c.id, c.name, count(r.id)::int, count(r.id) FILTER (WHERE NOT r.ok)::int
			FROM synthetic_checks c LEFT JOIN synthetic_runs r ON r.check_id = c.id AND r.tenant_id = c.tenant_id AND r.started_at >= $1 AND r.started_at < $2
			GROUP BY c.id, c.name ORDER BY c.name`, per.From, per.To)
		if err != nil {
			return err
		}
		for srows.Next() {
			var id uuid.UUID
			var row SyntheticRow
			if err := srows.Scan(&id, &row.Name, &row.Runs, &row.Failures); err != nil {
				srows.Close()
				return err
			}
			row.ID = id.String()
			if row.Runs > 0 {
				row.FailRate = math.Round(float64(row.Failures)/float64(row.Runs)*1000) / 1000
			}
			rep.Synthetic = append(rep.Synthetic, row)
			if in := SyntheticInsight(row.ID, row.Name, row.Runs, row.Failures); in != nil {
				rep.Insights = append(rep.Insights, *in)
			}
		}
		srows.Close()
		if err := srows.Err(); err != nil {
			return err
		}

		// Expiries: the certificate each monitor most recently saw, and registered domains.
		erows, err := tx.Query(ctx, `SELECT DISTINCT ON (r.monitor_id) m.name, r.cert_not_after FROM check_results r
			JOIN monitors m ON m.id = r.monitor_id AND m.tenant_id = r.tenant_id
			WHERE r.cert_not_after IS NOT NULL AND r.checked_at > $1 ORDER BY r.monitor_id, r.checked_at DESC`, now.Add(-3*24*time.Hour))
		if err != nil {
			return err
		}
		for erows.Next() {
			var e Expiry
			if err := erows.Scan(&e.Subject, &e.ExpiresAt); err != nil {
				erows.Close()
				return err
			}
			e.Kind = "certificate"
			rep.Expiries = append(rep.Expiries, e)
		}
		erows.Close()
		if err := erows.Err(); err != nil {
			return err
		}
		drows, err := tx.Query(ctx, `SELECT d.hostname, e.expires_at FROM domain_expiry e JOIN watched_domains d ON d.id = e.domain_id AND d.tenant_id = e.tenant_id`)
		if err != nil {
			return err
		}
		for drows.Next() {
			var e Expiry
			if err := drows.Scan(&e.Subject, &e.ExpiresAt); err != nil {
				drows.Close()
				return err
			}
			e.Kind = "domain"
			rep.Expiries = append(rep.Expiries, e)
		}
		drows.Close()
		if err := drows.Err(); err != nil {
			return err
		}
		if uptimeN > 0 {
			u := math.Round(uptimeSum/float64(uptimeN)*1000) / 1000
			rep.Totals.Uptime = &u
		}
		rep.Totals.Monitors, rep.Totals.Incidents, rep.Totals.DowntimeMinutes = len(mons), incTotal, minutes(totalDown)
		if mttrN > 0 {
			v := minutes(mttrSum / time.Duration(mttrN))
			rep.Totals.MTTRMinutes = &v
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for i := range rep.Expiries {
		e := &rep.Expiries[i]
		e.DaysLeft = int(math.Floor(e.ExpiresAt.Sub(now).Hours() / 24))
		e.Severity = ExpirySeverity(e.DaysLeft)
	}
	sort.Slice(rep.Expiries, func(i, j int) bool { return rep.Expiries[i].ExpiresAt.Before(rep.Expiries[j].ExpiresAt) })
	rep.Insights = append(rep.Insights, ExpiryInsights(rep.Expiries)...)
	SortInsights(rep.Insights)
	rep.Totals.Findings = len(rep.Insights)
	return rep, nil
}

// IncidentTimeline lists incidents in the period with their monitor names, oldest first (for export).
func (s *Service) IncidentTimeline(ctx context.Context, p *auth.Principal, days int) ([]IncidentRow, Period, error) {
	if !p.Can(rbac.IncidentRead) {
		return nil, Period{}, auth.ErrForbidden
	}
	per, err := s.window(days)
	if err != nil {
		return nil, per, err
	}
	var out []IncidentRow
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		mons, err := loadMonitors(ctx, tx)
		if err != nil {
			return err
		}
		names := map[string]string{}
		for _, m := range mons {
			names[m.id] = m.name
		}
		ins, err := loadIncidents(ctx, tx, per.From, per.To, nil, false)
		if err != nil {
			return err
		}
		for _, in := range ins {
			out = append(out, IncidentRow{ID: in.ID, Monitor: names[in.MonitorID], Title: in.Title, Severity: in.Severity, State: in.State, OpenedAt: in.OpenedAt, AckedAt: in.AckedAt, ResolvedAt: in.ResolvedAt})
		}
		return nil
	})
	return out, per, err
}
