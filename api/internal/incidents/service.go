// Package incidents implements the incident lifecycle: open -> acknowledged -> mitigated -> resolved, with an
// owner, a severity and an append-only timeline. Incidents are opened and resolved automatically from confirmed
// monitor status changes (Processor) and can also be created and driven by people (Service).
//
// Service works on any pool: the tenant-scoped API role for normal requests, or the system role for signed-link
// actions (Step 9), because every statement runs inside tenant.WithTx with an explicit tenant.
package incidents

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
)

// States and severities.
const (
	StateOpen         = "open"
	StateAcknowledged = "acknowledged"
	StateMitigated    = "mitigated"
	StateResolved     = "resolved"
)

var severities = map[string]bool{"minor": true, "major": true, "critical": true}

// transitions lists the legal moves; resolved is terminal (a new outage opens a new incident).
var transitions = map[string][]string{
	StateOpen:         {StateAcknowledged, StateMitigated, StateResolved},
	StateAcknowledged: {StateMitigated, StateResolved},
	StateMitigated:    {StateResolved},
}

// Errors.
var (
	ErrNotFound          = errors.New("incident not found")
	ErrInvalid           = errors.New("invalid incident request")
	ErrInvalidTransition = errors.New("invalid state transition")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Incident is the API representation.
type Incident struct {
	ID             uuid.UUID  `json:"id"`
	MonitorID      *uuid.UUID `json:"monitor_id"`
	Title          string     `json:"title"`
	Severity       string     `json:"severity"`
	State          string     `json:"state"`
	Source         string     `json:"source"`
	OwnerUserID    *uuid.UUID `json:"owner_user_id"`
	OpenedAt       time.Time  `json:"opened_at"`
	AcknowledgedAt *time.Time `json:"acknowledged_at"`
	MitigatedAt    *time.Time `json:"mitigated_at"`
	ResolvedAt     *time.Time `json:"resolved_at"`
}

// Event is one timeline entry.
type Event struct {
	ID        uuid.UUID  `json:"id"`
	At        time.Time  `json:"at"`
	ActorKind string     `json:"actor_kind"`
	ActorID   *uuid.UUID `json:"actor_id"`
	Kind      string     `json:"kind"`
	Body      string     `json:"body"`
}

// Detail is an incident with its timeline.
type Detail struct {
	Incident
	Events []Event `json:"events"`
}

// Actor identifies who performs an action (for the timeline and the audit log).
type Actor struct {
	Kind string // "user", "api", "link" or "system"
	ID   uuid.UUID
}

// ActorOf derives the actor from an authenticated principal.
func ActorOf(p *auth.Principal) Actor {
	if p.Kind == "apikey" {
		return Actor{Kind: "api", ID: p.KeyID}
	}
	return Actor{Kind: "user", ID: p.UserID}
}

func (a Actor) auditKind() string {
	switch a.Kind {
	case "api":
		return "api_key"
	case "link", "system":
		return a.Kind
	}
	return "user"
}

func (a Actor) id() any {
	if a.ID == uuid.Nil {
		return nil
	}
	return a.ID
}

// Service implements incident operations.
type Service struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// NewService creates a Service on pool.
func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool, now: time.Now} }

// SetClock replaces the time source (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

func audit(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, a Actor, action string, incident uuid.UUID) error {
	id := a.ID.String()
	if a.ID == uuid.Nil {
		id = ""
	}
	_, err := tx.Exec(ctx, `SELECT audit_append($1, $2, $3, $4, $5, NULL)`, tenantID, a.auditKind(), id, action, "incident/"+incident.String())
	return err
}

func addEvent(ctx context.Context, tx pgx.Tx, tenantID, incident uuid.UUID, a Actor, at time.Time, kind, body string) error {
	k := a.Kind
	if k == "" {
		k = "system"
	}
	_, err := tx.Exec(ctx, `INSERT INTO incident_events (tenant_id, incident_id, at, actor_kind, actor_id, kind, body) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		tenantID, incident, at, k, a.id(), kind, body)
	return err
}

const selectCols = `id, monitor_id, title, severity, state, source, owner_user_id, opened_at, acknowledged_at, mitigated_at, resolved_at`

func scan(row pgx.Row) (*Incident, error) {
	var i Incident
	err := row.Scan(&i.ID, &i.MonitorID, &i.Title, &i.Severity, &i.State, &i.Source, &i.OwnerUserID, &i.OpenedAt, &i.AcknowledgedAt, &i.MitigatedAt, &i.ResolvedAt)
	return &i, err
}

func cleanText(s string, min, max int, what string) (string, error) {
	s = strings.TrimSpace(s)
	if n := len([]rune(s)); n < min || n > max {
		return "", invalid("%s must be %d-%d characters", what, min, max)
	}
	if strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }) >= 0 {
		return "", invalid("%s must not contain control characters", what)
	}
	return s, nil
}

func mapFK(err error, what string) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23503" {
		return invalid("%s does not exist in this team", what)
	}
	return err
}

// CreateInput opens an incident by hand.
type CreateInput struct {
	Title     string     `json:"title"`
	Severity  string     `json:"severity"`
	MonitorID *uuid.UUID `json:"monitor_id"`
	Note      string     `json:"note"`
}

// Create opens a manual incident.
func (s *Service) Create(ctx context.Context, p *auth.Principal, in CreateInput) (*Incident, error) {
	if !p.Can(rbac.IncidentWrite) {
		return nil, auth.ErrForbidden
	}
	title, err := cleanText(in.Title, 1, 300, "title")
	if err != nil {
		return nil, err
	}
	sev := in.Severity
	if sev == "" {
		sev = "major"
	}
	if !severities[sev] {
		return nil, invalid("severity must be minor, major or critical")
	}
	note := ""
	if strings.TrimSpace(in.Note) != "" {
		if note, err = cleanText(in.Note, 1, 5000, "note"); err != nil {
			return nil, err
		}
	}
	actor := ActorOf(p)
	var out *Incident
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		id := uuid.Must(uuid.NewV7())
		now := s.now()
		var mon any
		if in.MonitorID != nil {
			mon = *in.MonitorID
		}
		if _, err := tx.Exec(ctx, `INSERT INTO incidents (id, tenant_id, monitor_id, title, severity, state, source, opened_at) VALUES ($1, $2, $3, $4, $5, 'open', 'manual', $6)`,
			id, p.TenantID, mon, title, sev, now); err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && pe.Code == "23505" {
				return invalid("this monitor already has an unresolved incident")
			}
			return mapFK(err, "monitor")
		}
		if err := addEvent(ctx, tx, p.TenantID, id, actor, now, "opened", note); err != nil {
			return err
		}
		if err := audit(ctx, tx, p.TenantID, actor, "incident.create", id); err != nil {
			return err
		}
		out, err = scan(tx.QueryRow(ctx, `SELECT `+selectCols+` FROM incidents WHERE id = $1`, id))
		return err
	})
	return out, err
}

// Get returns an incident with its timeline.
func (s *Service) Get(ctx context.Context, p *auth.Principal, id uuid.UUID) (*Detail, error) {
	if !p.Can(rbac.IncidentRead) {
		return nil, auth.ErrForbidden
	}
	var d Detail
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		inc, err := scan(tx.QueryRow(ctx, `SELECT `+selectCols+` FROM incidents WHERE id = $1`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		d.Incident = *inc
		rows, err := tx.Query(ctx, `SELECT id, at, actor_kind, actor_id, kind, body FROM incident_events WHERE incident_id = $1 ORDER BY at, id`, id)
		if err != nil {
			return err
		}
		defer rows.Close()
		d.Events = []Event{}
		for rows.Next() {
			var e Event
			if err := rows.Scan(&e.ID, &e.At, &e.ActorKind, &e.ActorID, &e.Kind, &e.Body); err != nil {
				return err
			}
			d.Events = append(d.Events, e)
		}
		return rows.Err()
	})
	return &d, err
}

// List returns incidents newest first. state may be "", "active" (not resolved) or a single state.
func (s *Service) List(ctx context.Context, p *auth.Principal, state string, after uuid.UUID, limit int) ([]Incident, uuid.UUID, error) {
	if !p.Can(rbac.IncidentRead) {
		return nil, uuid.Nil, auth.ErrForbidden
	}
	switch state {
	case "", "active", StateOpen, StateAcknowledged, StateMitigated, StateResolved:
	default:
		return nil, uuid.Nil, invalid("unknown state filter")
	}
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 100)
	cursor := any(nil)
	if after != uuid.Nil {
		cursor = after
	}
	out := []Incident{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+selectCols+` FROM incidents
			WHERE ($1 = '' OR ($1 = 'active' AND state <> 'resolved') OR state = $1)
			  AND ($2::uuid IS NULL OR id < $2)
			ORDER BY id DESC LIMIT $3`, state, cursor, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			i, err := scan(rows)
			if err != nil {
				return err
			}
			out = append(out, *i)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, uuid.Nil, err
	}
	next := uuid.Nil
	if len(out) > limit {
		out = out[:limit]
		next = out[limit-1].ID
	}
	return out, next, nil
}

// Transition moves an incident to a new state. It is the single implementation behind the HTTP actions and the
// signed links of Step 9, so every path obeys the same state machine and writes the same timeline and audit
// records. The row is locked, so concurrent transitions are serialised and the loser gets ErrInvalidTransition.
func (s *Service) Transition(ctx context.Context, tenantID, id uuid.UUID, to string, actor Actor, note string) (*Incident, error) {
	if note != "" {
		var err error
		if note, err = cleanText(note, 1, 5000, "note"); err != nil {
			return nil, err
		}
	}
	var out *Incident
	err := tenant.ForTenant(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		var cur string
		var owner *uuid.UUID
		err := tx.QueryRow(ctx, `SELECT state, owner_user_id FROM incidents WHERE id = $1 FOR UPDATE`, id).Scan(&cur, &owner)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		legal := false
		for _, n := range transitions[cur] {
			if n == to {
				legal = true
			}
		}
		if !legal {
			return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, cur, to)
		}
		now := s.now()
		col := map[string]string{StateAcknowledged: "acknowledged_at", StateMitigated: "mitigated_at", StateResolved: "resolved_at"}[to]
		q := `UPDATE incidents SET state = $2, ` + col + ` = $3`
		args := []any{id, to, now}
		// Whoever acknowledges an unowned incident takes ownership of it.
		if to == StateAcknowledged && owner == nil && actor.Kind == "user" && actor.ID != uuid.Nil {
			q += `, owner_user_id = $4`
			args = append(args, actor.ID)
		}
		if _, err := tx.Exec(ctx, q+` WHERE id = $1`, args...); err != nil {
			return mapFK(err, "owner")
		}
		if err := addEvent(ctx, tx, tenantID, id, actor, now, to, note); err != nil {
			return err
		}
		if err := audit(ctx, tx, tenantID, actor, "incident."+to, id); err != nil {
			return err
		}
		out, err = scan(tx.QueryRow(ctx, `SELECT `+selectCols+` FROM incidents WHERE id = $1`, id))
		return err
	})
	return out, err
}

// Patch changes mutable fields of an unresolved incident.
type Patch struct {
	Title       *string    `json:"title"`
	Severity    *string    `json:"severity"`
	OwnerUserID *uuid.UUID `json:"owner_user_id"`
	ClearOwner  bool       `json:"clear_owner"`
}

// Update applies a Patch.
func (s *Service) Update(ctx context.Context, p *auth.Principal, id uuid.UUID, patch Patch) (*Incident, error) {
	if !p.Can(rbac.IncidentWrite) {
		return nil, auth.ErrForbidden
	}
	if patch.OwnerUserID != nil && patch.ClearOwner {
		return nil, invalid("set owner_user_id or clear_owner, not both")
	}
	actor := ActorOf(p)
	var out *Incident
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		cur, err := scan(tx.QueryRow(ctx, `SELECT `+selectCols+` FROM incidents WHERE id = $1 FOR UPDATE`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if cur.State == StateResolved {
			return fmt.Errorf("%w: the incident is resolved", ErrInvalidTransition)
		}
		now := s.now()
		if patch.Title != nil {
			t, err := cleanText(*patch.Title, 1, 300, "title")
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE incidents SET title = $2 WHERE id = $1`, id, t); err != nil {
				return err
			}
			if err := addEvent(ctx, tx, p.TenantID, id, actor, now, "title_changed", t); err != nil {
				return err
			}
		}
		if patch.Severity != nil {
			if !severities[*patch.Severity] {
				return invalid("severity must be minor, major or critical")
			}
			if _, err := tx.Exec(ctx, `UPDATE incidents SET severity = $2 WHERE id = $1`, id, *patch.Severity); err != nil {
				return err
			}
			if err := addEvent(ctx, tx, p.TenantID, id, actor, now, "severity_changed", cur.Severity+" -> "+*patch.Severity); err != nil {
				return err
			}
		}
		if patch.OwnerUserID != nil {
			if _, err := tx.Exec(ctx, `UPDATE incidents SET owner_user_id = $2 WHERE id = $1`, id, *patch.OwnerUserID); err != nil {
				return mapFK(err, "owner")
			}
			if err := addEvent(ctx, tx, p.TenantID, id, actor, now, "owner_changed", patch.OwnerUserID.String()); err != nil {
				return err
			}
		}
		if patch.ClearOwner {
			if _, err := tx.Exec(ctx, `UPDATE incidents SET owner_user_id = NULL WHERE id = $1`, id); err != nil {
				return err
			}
			if err := addEvent(ctx, tx, p.TenantID, id, actor, now, "owner_changed", "unassigned"); err != nil {
				return err
			}
		}
		if err := audit(ctx, tx, p.TenantID, actor, "incident.update", id); err != nil {
			return err
		}
		out, err = scan(tx.QueryRow(ctx, `SELECT `+selectCols+` FROM incidents WHERE id = $1`, id))
		return err
	})
	return out, err
}

// AddNote appends a note to the timeline (allowed after resolution: postmortems add context later).
func (s *Service) AddNote(ctx context.Context, p *auth.Principal, id uuid.UUID, body string) (*Event, error) {
	if !p.Can(rbac.IncidentWrite) {
		return nil, auth.ErrForbidden
	}
	body, err := cleanText(body, 1, 5000, "note")
	if err != nil {
		return nil, err
	}
	actor := ActorOf(p)
	var ev Event
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM incidents WHERE id = $1`, id).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		now := s.now()
		err := tx.QueryRow(ctx, `INSERT INTO incident_events (tenant_id, incident_id, at, actor_kind, actor_id, kind, body) VALUES ($1, $2, $3, $4, $5, 'note', $6)
			RETURNING id, at, actor_kind, actor_id, kind, body`, p.TenantID, id, now, actor.Kind, actor.id(), body).Scan(&ev.ID, &ev.At, &ev.ActorKind, &ev.ActorID, &ev.Kind, &ev.Body)
		if err != nil {
			return err
		}
		return audit(ctx, tx, p.TenantID, actor, "incident.note", id)
	})
	return &ev, err
}
