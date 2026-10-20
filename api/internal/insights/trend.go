package insights

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
)

// Day is one day (UTC) of a monitor's history.
type Day struct {
	Date            string   `json:"date"`
	Checks          int      `json:"checks"`
	SuccessRate     *float64 `json:"success_rate"`
	P95MS           *int     `json:"p95_ms"`
	DowntimeMinutes int      `json:"downtime_minutes"`
}

// Annotation marks something that happened on the timeline.
type Annotation struct {
	Kind  string     `json:"kind"` // incident or maintenance
	Title string     `json:"title"`
	Start time.Time  `json:"start"`
	End   *time.Time `json:"end"`
	Note  string     `json:"note,omitempty"`
}

// Trend is a monitor's daily history with annotations.
type Trend struct {
	Period      Period       `json:"period"`
	Monitor     string       `json:"monitor"`
	Days        []Day        `json:"days"`
	Annotations []Annotation `json:"annotations"`
}

// ExpandWindow returns the occurrences of a maintenance window that overlap [from, to). A weekly window repeats
// every 7×24 hours from its first start.
func ExpandWindow(start, end time.Time, recurrence string, from, to time.Time) []Interval {
	if !end.After(start) {
		return nil
	}
	length := end.Sub(start)
	var out []Interval
	if recurrence != "weekly" {
		if start.Before(to) && end.After(from) {
			out = append(out, Interval{start, end})
		}
		return out
	}
	week := 7 * 24 * time.Hour
	k := time.Duration(0)
	if from.After(start) {
		k = (from.Sub(start) / week) * week
	}
	for s := start.Add(k); s.Before(to); s = s.Add(week) {
		if s.Add(length).After(from) {
			out = append(out, Interval{s, s.Add(length)})
		}
		if len(out) >= 200 {
			break
		}
	}
	return out
}

// Trend returns the daily series for one monitor.
func (s *Service) Trend(ctx context.Context, p *auth.Principal, monitorID uuid.UUID, days int) (*Trend, error) {
	if !p.Can(rbac.MonitorRead) {
		return nil, auth.ErrForbidden
	}
	per, err := s.window(days)
	if err != nil {
		return nil, err
	}
	out := &Trend{Period: per, Days: []Day{}, Annotations: []Annotation{}}
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT name FROM monitors WHERE id = $1`, monitorID).Scan(&out.Monitor); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		incidents, err := loadIncidents(ctx, tx, per.From, per.To, &monitorID, true)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT date_trunc('day', hour AT TIME ZONE 'UTC'), sum(up_count)::int, sum(total_count)::int, percentile_disc(0.5) WITHIN GROUP (ORDER BY p95_ms)
			FROM check_rollups_hourly WHERE monitor_id = $1 AND hour >= date_trunc('hour', $2::timestamptz) AND hour < $3 GROUP BY 1 ORDER BY 1`, monitorID, per.From, per.To)
		if err != nil {
			return err
		}
		have := map[string]Day{}
		for rows.Next() {
			var d time.Time
			var day Day
			var up int
			if err := rows.Scan(&d, &up, &day.Checks, &day.P95MS); err != nil {
				rows.Close()
				return err
			}
			day.Date = d.Format("2006-01-02")
			day.SuccessRate = pct(up, day.Checks)
			have[day.Date] = day
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		// One entry per day in the period, so a gap in data is visible as a gap, not hidden.
		first := time.Date(per.From.Year(), per.From.Month(), per.From.Day(), 0, 0, 0, 0, time.UTC)
		for d := first; d.Before(per.To); d = d.AddDate(0, 0, 1) {
			day := have[d.Format("2006-01-02")]
			day.Date = d.Format("2006-01-02")
			day.DowntimeMinutes = minutes(Downtime(incidents, d, d.AddDate(0, 0, 1), per.To))
			out.Days = append(out.Days, day)
		}
		for _, in := range incidents {
			a := Annotation{Kind: "incident", Title: in.Title, Start: in.OpenedAt, End: in.ResolvedAt, Note: in.Severity}
			out.Annotations = append(out.Annotations, a)
		}
		// Maintenance windows that cover this monitor (a window with no monitors covers all of them).
		mrows, err := tx.Query(ctx, `SELECT w.name, w.starts_at, w.ends_at, w.recurrence FROM maintenance_windows w
			WHERE NOT EXISTS (SELECT 1 FROM maintenance_window_monitors x WHERE x.window_id = w.id)
			   OR EXISTS (SELECT 1 FROM maintenance_window_monitors x WHERE x.window_id = w.id AND x.monitor_id = $1)`, monitorID)
		if err != nil {
			return err
		}
		defer mrows.Close()
		for mrows.Next() {
			var name, rec string
			var st, en time.Time
			if err := mrows.Scan(&name, &st, &en, &rec); err != nil {
				return err
			}
			for _, iv := range ExpandWindow(st, en, rec, per.From, per.To) {
				e := iv.End
				out.Annotations = append(out.Annotations, Annotation{Kind: "maintenance", Title: name, Start: iv.Start, End: &e})
			}
		}
		return mrows.Err()
	})
	if err != nil {
		return nil, err
	}
	for i := range out.Days {
		if out.Days[i].SuccessRate != nil {
			v := math.Round(*out.Days[i].SuccessRate*1000) / 1000
			out.Days[i].SuccessRate = &v
		}
	}
	sortAnnotations(out.Annotations)
	return out, nil
}

func sortAnnotations(a []Annotation) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j].Start.Before(a[j-1].Start); j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}
