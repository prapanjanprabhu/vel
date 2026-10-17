package incidents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Processor turns confirmed monitor status changes (the monitor_events outbox) into incidents. It runs as the
// system role. Every event is handled in its own transaction under FOR UPDATE SKIP LOCKED, so several API
// instances can run it concurrently and a crash never loses or duplicates an event.
type Processor struct {
	pool *pgxpool.Pool
	log  *slog.Logger
	now  func() time.Time
}

// NewProcessor creates a Processor on the system pool.
func NewProcessor(pool *pgxpool.Pool, log *slog.Logger) *Processor {
	return &Processor{pool: pool, log: log, now: time.Now}
}

// SetClock replaces the time source (tests).
func (p *Processor) SetClock(now func() time.Time) { p.now = now }

var system = Actor{Kind: "system"}

// Stats reports what one run did.
type Stats struct {
	Events, Opened, Resolved, Suppressed, Swept int
}

// Run processes pending events and then sweeps for down monitors that still lack an incident.
func (p *Processor) Run(ctx context.Context) (Stats, error) {
	var st Stats
	for i := 0; i < 200; i++ {
		more, err := p.processOne(ctx, &st)
		if err != nil {
			return st, err
		}
		if !more {
			break
		}
	}
	err := p.sweep(ctx, &st)
	return st, err
}

type event struct {
	id, tenant, monitor uuid.UUID
	to                  string
	at                  time.Time
	regions             []byte
}

func (p *Processor) processOne(ctx context.Context, st *Stats) (bool, error) {
	more := false
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var e event
		err := tx.QueryRow(ctx, `SELECT id, tenant_id, monitor_id, to_status, at, region_results FROM monitor_events
			WHERE processed_at IS NULL ORDER BY at, id LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&e.id, &e.tenant, &e.monitor, &e.to, &e.at, &e.regions)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		more = true
		// Transaction-local tenant context lets audit_append write into this tenant's chain.
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, e.tenant.String()); err != nil {
			return err
		}
		st.Events++
		switch e.to {
		case "down":
			quiet, err := inMaintenance(ctx, tx, e.monitor, e.at)
			if err != nil {
				return err
			}
			if quiet {
				st.Suppressed++
			} else if opened, err := p.open(ctx, tx, e.tenant, e.monitor, e.at, describe(e.regions)); err != nil {
				return err
			} else if opened {
				st.Opened++
			}
		case "up":
			if resolved, err := p.autoResolve(ctx, tx, e.tenant, e.monitor, e.at); err != nil {
				return err
			} else if resolved {
				st.Resolved++
			}
		}
		_, err = tx.Exec(ctx, `UPDATE monitor_events SET processed_at = $2 WHERE id = $1`, e.id, p.now())
		return err
	})
	return more, err
}

func inMaintenance(ctx context.Context, tx pgx.Tx, monitor uuid.UUID, at time.Time) (bool, error) {
	var q bool
	err := tx.QueryRow(ctx, `SELECT vel_in_maintenance($1, $2)`, monitor, at).Scan(&q)
	return q, err
}

// open creates a monitor incident unless the monitor already has an unresolved one.
func (p *Processor) open(ctx context.Context, tx pgx.Tx, tenantID, monitor uuid.UUID, at time.Time, why string) (bool, error) {
	var name string
	if err := tx.QueryRow(ctx, `SELECT name FROM monitors WHERE id = $1`, monitor).Scan(&name); errors.Is(err, pgx.ErrNoRows) {
		return false, nil // deleted in the meantime
	} else if err != nil {
		return false, err
	}
	id := uuid.Must(uuid.NewV7())
	tag, err := tx.Exec(ctx, `INSERT INTO incidents (id, tenant_id, monitor_id, title, severity, state, source, opened_at)
		VALUES ($1, $2, $3, $4, 'major', 'open', 'monitor', $5) ON CONFLICT DO NOTHING`, id, tenantID, monitor, name+" is down", at)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	if err := addEvent(ctx, tx, tenantID, id, system, at, "opened", why); err != nil {
		return false, err
	}
	return true, audit(ctx, tx, tenantID, system, "incident.open", id)
}

func (p *Processor) autoResolve(ctx context.Context, tx pgx.Tx, tenantID, monitor uuid.UUID, at time.Time) (bool, error) {
	rows, err := tx.Query(ctx, `UPDATE incidents SET state = 'resolved', resolved_at = $3
		WHERE tenant_id = $1 AND monitor_id = $2 AND source = 'monitor' AND state <> 'resolved' RETURNING id`, tenantID, monitor, at)
	if err != nil {
		return false, err
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return false, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}
	for _, id := range ids {
		if err := addEvent(ctx, tx, tenantID, id, system, at, "auto_resolved", "The monitor recovered (confirmed by quorum)."); err != nil {
			return false, err
		}
		if err := audit(ctx, tx, tenantID, system, "incident.resolved", id); err != nil {
			return false, err
		}
	}
	return len(ids) > 0, nil
}

// sweep opens incidents for monitors that are DOWN in a new episode and have none: this covers outages that
// began inside a maintenance window and outlasted it. An episode that already produced an incident (even one a
// person resolved by hand) never reopens; the next outage starts a new episode with a newer `since`.
func (p *Processor) sweep(ctx context.Context, st *Stats) error {
	now := p.now()
	rows, err := p.pool.Query(ctx, `
		SELECT s.monitor_id, s.tenant_id, s.since, s.region_results
		  FROM monitor_state s
		  JOIN monitors m ON m.id = s.monitor_id AND NOT m.paused
		  JOIN tenants t ON t.id = s.tenant_id AND t.status = 'active'
		 WHERE s.status = 'down'
		   AND NOT EXISTS (SELECT 1 FROM incidents i WHERE i.monitor_id = s.monitor_id AND (i.state <> 'resolved' OR i.opened_at >= s.since))
		   AND NOT vel_in_maintenance(s.monitor_id, $1)
		 LIMIT 100`, now)
	if err != nil {
		return err
	}
	type cand struct {
		monitor, tenant uuid.UUID
		since           time.Time
		regions         []byte
	}
	var cands []cand
	for rows.Next() {
		var c cand
		if err := rows.Scan(&c.monitor, &c.tenant, &c.since, &c.regions); err != nil {
			rows.Close()
			return err
		}
		cands = append(cands, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, c := range cands {
		err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, c.tenant.String()); err != nil {
				return err
			}
			// Re-check under the transaction: another instance may have opened it meanwhile.
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM incidents WHERE monitor_id = $1 AND (state <> 'resolved' OR opened_at >= $2))`, c.monitor, c.since).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return nil
			}
			opened, err := p.open(ctx, tx, c.tenant, c.monitor, now, "Still down after maintenance ended. "+describe(c.regions))
			if opened {
				st.Swept++
			}
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// describe renders a monitor_events/monitor_state snapshot for the incident timeline.
func describe(snapshot []byte) string {
	var generic map[string]json.RawMessage
	if json.Unmarshal(snapshot, &generic) != nil {
		return ""
	}
	if hb, ok := generic["heartbeat"]; ok {
		var h struct {
			Kind   string `json:"kind"`
			Missed bool   `json:"missed"`
		}
		_ = json.Unmarshal(hb, &h)
		if h.Kind == "fail" {
			return "The monitored job reported a failure."
		}
		return "No heartbeat arrived within the expected time."
	}
	var regions map[string]struct {
		OK    bool   `json:"ok"`
		Class string `json:"class"`
	}
	if json.Unmarshal(snapshot, &regions) != nil {
		return ""
	}
	var failing []string
	for r, v := range regions {
		if !v.OK {
			c := v.Class
			if c == "" {
				c = "failed"
			}
			failing = append(failing, fmt.Sprintf("%s (%s)", r, c))
		}
	}
	if len(failing) == 0 {
		return ""
	}
	sort.Strings(failing)
	return "Confirmed down by quorum. Failing regions: " + strings.Join(failing, ", ") + "."
}
