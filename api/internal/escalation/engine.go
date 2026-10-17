package escalation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/oncall"
)

// Engine advances running escalations. It runs as the system role; every escalation is handled in its own
// transaction under FOR UPDATE SKIP LOCKED, so several API instances can run it and none double-pages.
type Engine struct {
	pool *pgxpool.Pool
	log  *slog.Logger
	now  func() time.Time
}

// NewEngine creates an Engine on the system pool.
func NewEngine(pool *pgxpool.Pool, log *slog.Logger) *Engine {
	return &Engine{pool: pool, log: log, now: time.Now}
}

// SetClock replaces the time source (tests).
func (e *Engine) SetClock(now func() time.Time) { e.now = now }

// Stats reports what one run did.
type Stats struct {
	Steps, Stopped, Exhausted, Deliveries int
}

// Run executes every due escalation step.
func (e *Engine) Run(ctx context.Context) (Stats, error) {
	var st Stats
	for i := 0; i < 100; i++ {
		more, err := e.processOne(ctx, &st)
		if err != nil {
			return st, err
		}
		if !more {
			break
		}
	}
	return st, nil
}

var systemActor = "system"

func addEvent(ctx context.Context, tx pgx.Tx, tenantID, incident uuid.UUID, at time.Time, kind, body string) error {
	_, err := tx.Exec(ctx, `INSERT INTO incident_events (tenant_id, incident_id, at, actor_kind, kind, body) VALUES ($1, $2, $3, $4, $5, $6)`,
		tenantID, incident, at, systemActor, kind, body)
	return err
}

func (e *Engine) processOne(ctx context.Context, st *Stats) (bool, error) {
	more := false
	err := pgx.BeginFunc(ctx, e.pool, func(tx pgx.Tx) error {
		now := e.now()
		var id, tenantID, incidentID, policyID uuid.UUID
		var stepNo int
		err := tx.QueryRow(ctx, `SELECT id, tenant_id, incident_id, policy_id, step_no FROM incident_escalations
			WHERE state = 'active' AND next_at <= $1 ORDER BY next_at LIMIT 1 FOR UPDATE SKIP LOCKED`, now).Scan(&id, &tenantID, &incidentID, &policyID, &stepNo)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		more = true

		var incState string
		if err := tx.QueryRow(ctx, `SELECT state FROM incidents WHERE id = $1`, incidentID).Scan(&incState); err != nil {
			return err
		}
		if incState != "open" {
			final := "acknowledged"
			if incState == "resolved" {
				final = "resolved"
			}
			st.Stopped++
			_, err := tx.Exec(ctx, `UPDATE incident_escalations SET state = $2 WHERE id = $1`, id, final)
			return err
		}

		next := stepNo + 1
		var kind string
		var target uuid.UUID
		var wait int
		err = tx.QueryRow(ctx, `SELECT target_kind, target_id, wait_minutes FROM escalation_steps WHERE policy_id = $1 AND step_no = $2`, policyID, next).Scan(&kind, &target, &wait)
		if errors.Is(err, pgx.ErrNoRows) { // the policy was shortened while the incident was open
			st.Exhausted++
			if err := addEvent(ctx, tx, tenantID, incidentID, now, "escalation_exhausted", "That was the last escalation step; nobody else will be paged automatically."); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE incident_escalations SET state = 'exhausted' WHERE id = $1`, id)
			return err
		}
		if err != nil {
			return err
		}

		channels, who, err := e.resolve(ctx, tx, tenantID, kind, target, now)
		if err != nil {
			return err
		}
		paged := 0
		for _, ch := range channels {
			tag, err := tx.Exec(ctx, `INSERT INTO notification_deliveries (tenant_id, incident_id, channel_id, kind, dedup_key, status, next_attempt_at, created_at)
				VALUES ($1, $2, $3, 'opened', $4, 'pending', $5, $5) ON CONFLICT (tenant_id, dedup_key) DO NOTHING`,
				tenantID, incidentID, ch, fmt.Sprintf("esc:%s:%d:%s", id, next, ch), now)
			if err != nil {
				return err
			}
			paged += int(tag.RowsAffected())
		}
		st.Steps++
		st.Deliveries += paged
		if paged > 0 {
			err = addEvent(ctx, tx, tenantID, incidentID, now, "escalated", fmt.Sprintf("Escalation step %d: paged %s through %d channel(s).", next, who, paged))
		} else {
			err = addEvent(ctx, tx, tenantID, incidentID, now, "escalation_skipped", fmt.Sprintf("Escalation step %d: nobody could be paged (%s).", next, who))
		}
		if err != nil {
			return err
		}

		var more2 bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM escalation_steps WHERE policy_id = $1 AND step_no = $2)`, policyID, next+1).Scan(&more2); err != nil {
			return err
		}
		if more2 {
			_, err = tx.Exec(ctx, `UPDATE incident_escalations SET step_no = $2, next_at = $3 WHERE id = $1`, id, next, now.Add(time.Duration(wait)*time.Minute))
			return err
		}
		st.Exhausted++
		if _, err := tx.Exec(ctx, `UPDATE incident_escalations SET step_no = $2, state = 'exhausted', next_at = $3 WHERE id = $1`, id, next, now); err != nil {
			return err
		}
		return addEvent(ctx, tx, tenantID, incidentID, now, "escalation_exhausted", "That was the last escalation step; nobody else will be paged automatically.")
	})
	return more, err
}

// resolve turns a step target into verified channels and a description for the timeline.
func (e *Engine) resolve(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, kind string, target uuid.UUID, now time.Time) ([]uuid.UUID, string, error) {
	switch kind {
	case TargetChannel:
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM alert_channels WHERE id = $1 AND tenant_id = $2 AND verified_at IS NOT NULL)`, target, tenantID).Scan(&ok); err != nil {
			return nil, "", err
		}
		if !ok {
			return nil, "channel " + target.String() + " is missing or not verified", nil
		}
		return []uuid.UUID{target}, "channel " + target.String(), nil
	case TargetUser:
		return e.userChannels(ctx, tx, tenantID, target, "user "+target.String())
	case TargetSchedule:
		cur, err := oncall.WhoIsOnCall(ctx, tx, target, now)
		if errors.Is(err, oncall.ErrNotFound) {
			return nil, "schedule " + target.String() + " no longer exists", nil
		}
		if err != nil {
			return nil, "", err
		}
		if cur.UserID == nil {
			return nil, "nobody is on call for schedule " + target.String(), nil
		}
		return e.userChannels(ctx, tx, tenantID, *cur.UserID, "user "+cur.UserID.String()+" (on call, "+cur.Source+")")
	}
	return nil, "unknown target", nil
}

func (e *Engine) userChannels(ctx context.Context, tx pgx.Tx, tenantID, user uuid.UUID, desc string) ([]uuid.UUID, string, error) {
	rows, err := tx.Query(ctx, `SELECT c.id FROM user_contact_channels uc JOIN alert_channels c ON c.id = uc.channel_id AND c.tenant_id = uc.tenant_id
		WHERE uc.user_id = $1 AND uc.tenant_id = $2 AND c.verified_at IS NOT NULL ORDER BY uc.position`, user, tenantID)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, "", err
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	if len(out) == 0 {
		return nil, desc + " has no verified contact channel", nil
	}
	return out, desc, nil
}
