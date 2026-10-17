package site

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// queryTimeout bounds every database call so a slow database cannot pile up request goroutines.
const queryTimeout = 3 * time.Second

// Store reads public data as the vel_statuspage role. Row-level security and column grants already limit what
// the role can see; the queries below add no trust of their own.
type Store struct{ pool *pgxpool.Pool }

// NewStore wraps a pool that connects as vel_statuspage.
func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// PageBySlug finds a public page by its address on the shared host.
func (s *Store) PageBySlug(ctx context.Context, slug string) (*PageRef, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var p PageRef
	err := s.pool.QueryRow(ctx, `SELECT id, slug, title FROM status_pages WHERE slug = $1`, slug).Scan(&p.ID, &p.Slug, &p.Title)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &p, err
}

// PageByHost finds the public page served on a verified custom domain.
func (s *Store) PageByHost(ctx context.Context, host string) (*PageRef, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var p PageRef
	err := s.pool.QueryRow(ctx, `SELECT p.id, p.slug, p.title FROM custom_domains d JOIN status_pages p ON p.id = d.page_id WHERE d.hostname = $1`, host).
		Scan(&p.ID, &p.Slug, &p.Title)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &p, err
}

// HostServed reports whether a hostname is a verified custom domain of a public page. The TLS "ask" endpoint
// uses it so certificates are issued only for domains customers have proven they own.
func (s *Store) HostServed(ctx context.Context, host string) (bool, error) {
	_, err := s.PageByHost(ctx, host)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Load builds the view of one page as of `now`.
func (s *Store) Load(ctx context.Context, ref PageRef, now time.Time) (*View, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*queryTimeout)
	defer cancel()
	v := &View{Page: ref, GeneratedAt: now.UTC()}

	rows, err := s.pool.Query(ctx, `SELECT id, monitor_id, display_name FROM status_page_components WHERE page_id = $1 ORDER BY position, id LIMIT $2`, ref.ID, MaxComponents)
	if err != nil {
		return nil, err
	}
	var monitorIDs []uuid.UUID
	byMonitor := map[uuid.UUID]int{}
	for rows.Next() {
		var c Component
		var m uuid.UUID
		if err := rows.Scan(&c.ID, &m, &c.Name); err != nil {
			rows.Close()
			return nil, err
		}
		c.Status = StatusUnknown
		byMonitor[m] = len(v.Components)
		monitorIDs = append(monitorIDs, m)
		v.Components = append(v.Components, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if len(monitorIDs) > 0 {
		rows, err = s.pool.Query(ctx, `SELECT monitor_id, status, since FROM monitor_state WHERE monitor_id = ANY($1)`, monitorIDs)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var m uuid.UUID
			var status string
			var since time.Time
			if err := rows.Scan(&m, &status, &since); err != nil {
				rows.Close()
				return nil, err
			}
			if i, ok := byMonitor[m]; ok {
				v.Components[i].Status = MapStatus(status)
				v.Components[i].Since = &since
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}

		// Daily sums are computed in SQL in UTC so the bars line up with the rollup hours.
		from := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -(HistoryDays - 1))
		rows, err = s.pool.Query(ctx, `SELECT monitor_id, (date_trunc('day', hour AT TIME ZONE 'UTC'))::date, sum(up_count)::bigint, sum(total_count)::bigint
			FROM check_rollups_hourly WHERE monitor_id = ANY($1) AND hour >= $2 GROUP BY 1, 2`, monitorIDs, from)
		if err != nil {
			return nil, err
		}
		perMonitor := map[uuid.UUID][]Rollup{}
		for rows.Next() {
			var r Rollup
			if err := rows.Scan(&r.MonitorID, &r.Day, &r.Up, &r.Total); err != nil {
				rows.Close()
				return nil, err
			}
			perMonitor[r.MonitorID] = append(perMonitor[r.MonitorID], r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		for m, i := range byMonitor {
			c := &v.Components[i]
			c.Days, c.Uptime, c.HasData = BuildDays(perMonitor[m], now)
		}
	}

	rows, err = s.pool.Query(ctx, `SELECT id, incident_id, status, headline, body, published_at FROM incident_public_updates
		WHERE page_id = $1 AND published_at >= $2 ORDER BY published_at DESC, id DESC LIMIT $3`, ref.ID, now.AddDate(0, 0, -HistoryDays), MaxUpdates)
	if err != nil {
		return nil, err
	}
	var raw []RawUpdate
	for rows.Next() {
		var u RawUpdate
		if err := rows.Scan(&u.ID, &u.IncidentID, &u.Status, &u.Headline, &u.Body, &u.PublishedAt); err != nil {
			rows.Close()
			return nil, err
		}
		raw = append(raw, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	v.Active, v.Past = GroupIncidents(raw, now)
	v.Overall = Overall(v.Components, v.Active)
	return v, nil
}
