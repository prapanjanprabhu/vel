// Package maintenance manages maintenance windows: planned periods during which confirmed outages do not open
// incidents or send alerts. Checks keep running and results keep being recorded, so uptime history stays honest.
// A window with no monitors applies to every monitor of the team; "weekly" windows repeat every 7 days.
package maintenance

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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

// Errors.
var (
	ErrNotFound = errors.New("maintenance window not found")
	ErrInvalid  = errors.New("invalid maintenance window")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

const (
	weekly     = "weekly"
	none       = "none"
	week       = 7 * 24 * time.Hour
	maxMonitor = 100
)

// Window is the API representation.
type Window struct {
	ID             uuid.UUID   `json:"id"`
	Name           string      `json:"name"`
	StartsAt       time.Time   `json:"starts_at"`
	EndsAt         time.Time   `json:"ends_at"`
	Recurrence     string      `json:"recurrence"`
	SuppressAlerts bool        `json:"suppress_alerts"`
	MonitorIDs     []uuid.UUID `json:"monitor_ids"`
	Active         bool        `json:"active"`
	CreatedAt      time.Time   `json:"created_at"`
}

// Input creates a window.
type Input struct {
	Name           string      `json:"name"`
	StartsAt       time.Time   `json:"starts_at"`
	EndsAt         time.Time   `json:"ends_at"`
	Recurrence     string      `json:"recurrence"`
	SuppressAlerts *bool       `json:"suppress_alerts"`
	MonitorIDs     []uuid.UUID `json:"monitor_ids"`
}

// Service persists windows.
type Service struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// NewService creates a Service on the tenant-scoped pool.
func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool, now: time.Now} }

// SetClock replaces the time source (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// IsActive reports whether a window covers instant t (mirrors vel_in_maintenance in SQL).
func IsActive(start, end time.Time, recurrence string, t time.Time) bool {
	if t.Before(start) {
		return false
	}
	if recurrence == weekly {
		return t.Sub(start)%week < end.Sub(start)
	}
	return t.Before(end)
}

func (s *Service) validate(in Input) (Input, error) {
	name := strings.TrimSpace(in.Name)
	if n := len([]rune(name)); n < 1 || n > 200 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return in, invalid("name must be 1-200 printable characters")
	}
	in.Name = name
	if in.Recurrence == "" {
		in.Recurrence = none
	}
	if in.Recurrence != none && in.Recurrence != weekly {
		return in, invalid("recurrence must be none or weekly")
	}
	if in.StartsAt.IsZero() || in.EndsAt.IsZero() || !in.EndsAt.After(in.StartsAt) {
		return in, invalid("ends_at must be after starts_at")
	}
	d := in.EndsAt.Sub(in.StartsAt)
	if in.Recurrence == weekly && d >= week {
		return in, invalid("a weekly window must be shorter than 7 days")
	}
	if in.Recurrence == none && d > 30*24*time.Hour {
		return in, invalid("a window can last at most 30 days")
	}
	if in.Recurrence == none && !in.EndsAt.After(s.now()) {
		return in, invalid("the window has already ended")
	}
	if len(in.MonitorIDs) > maxMonitor {
		return in, invalid("at most %d monitors per window", maxMonitor)
	}
	seen := map[uuid.UUID]bool{}
	for _, id := range in.MonitorIDs {
		if seen[id] {
			return in, invalid("duplicate monitor id")
		}
		seen[id] = true
	}
	return in, nil
}

func auditAction(ctx context.Context, tx pgx.Tx, p *auth.Principal, action string, id uuid.UUID) error {
	kind, actor := "user", p.UserID.String()
	if p.Kind == "apikey" {
		kind, actor = "api_key", p.KeyID.String()
	}
	_, err := tx.Exec(ctx, `SELECT audit_append($1, $2, $3, $4, $5, NULL)`, p.TenantID, kind, actor, action, "maintenance/"+id.String())
	return err
}

// Create stores a window.
func (s *Service) Create(ctx context.Context, p *auth.Principal, in Input) (*Window, error) {
	if !p.Can(rbac.MonitorWrite) {
		return nil, auth.ErrForbidden
	}
	in, err := s.validate(in)
	if err != nil {
		return nil, err
	}
	suppress := true
	if in.SuppressAlerts != nil {
		suppress = *in.SuppressAlerts
	}
	var out *Window
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		id := uuid.Must(uuid.NewV7())
		var createdBy any
		if p.Kind == "session" {
			createdBy = p.UserID
		}
		if _, err := tx.Exec(ctx, `INSERT INTO maintenance_windows (id, tenant_id, name, starts_at, ends_at, recurrence, suppress_alerts, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			id, p.TenantID, in.Name, in.StartsAt, in.EndsAt, in.Recurrence, suppress, createdBy); err != nil {
			return err
		}
		for _, m := range in.MonitorIDs {
			if _, err := tx.Exec(ctx, `INSERT INTO maintenance_window_monitors (tenant_id, window_id, monitor_id) VALUES ($1, $2, $3)`, p.TenantID, id, m); err != nil {
				var pe *pgconn.PgError
				if errors.As(err, &pe) && pe.Code == "23503" {
					return invalid("monitor %s does not exist in this team", m)
				}
				return err
			}
		}
		if err := auditAction(ctx, tx, p, "maintenance.create", id); err != nil {
			return err
		}
		out, err = s.fetch(ctx, tx, id)
		return err
	})
	return out, err
}

func (s *Service) fetch(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*Window, error) {
	var w Window
	err := tx.QueryRow(ctx, `SELECT id, name, starts_at, ends_at, recurrence, suppress_alerts, created_at FROM maintenance_windows WHERE id = $1`, id).
		Scan(&w.ID, &w.Name, &w.StartsAt, &w.EndsAt, &w.Recurrence, &w.SuppressAlerts, &w.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT monitor_id FROM maintenance_window_monitors WHERE window_id = $1 ORDER BY monitor_id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	w.MonitorIDs = []uuid.UUID{}
	for rows.Next() {
		var m uuid.UUID
		if err := rows.Scan(&m); err != nil {
			return nil, err
		}
		w.MonitorIDs = append(w.MonitorIDs, m)
	}
	w.Active = IsActive(w.StartsAt, w.EndsAt, w.Recurrence, s.now())
	return &w, rows.Err()
}

// Get returns one window.
func (s *Service) Get(ctx context.Context, p *auth.Principal, id uuid.UUID) (*Window, error) {
	if !p.Can(rbac.MonitorRead) {
		return nil, auth.ErrForbidden
	}
	var w *Window
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) (err error) {
		w, err = s.fetch(ctx, tx, id)
		return err
	})
	return w, err
}

// List returns windows that are active, upcoming, or recurring (ended one-off windows are hidden).
func (s *Service) List(ctx context.Context, p *auth.Principal) ([]Window, error) {
	if !p.Can(rbac.MonitorRead) {
		return nil, auth.ErrForbidden
	}
	out := []Window{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM maintenance_windows WHERE recurrence = 'weekly' OR ends_at > $1 ORDER BY starts_at, id LIMIT 200`, s.now())
		if err != nil {
			return err
		}
		var ids []uuid.UUID
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			w, err := s.fetch(ctx, tx, id)
			if err != nil {
				return err
			}
			out = append(out, *w)
		}
		return nil
	})
	return out, err
}

// Delete removes a window (it stops suppressing immediately).
func (s *Service) Delete(ctx context.Context, p *auth.Principal, id uuid.UUID) error {
	if !p.Can(rbac.MonitorWrite) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM maintenance_windows WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return auditAction(ctx, tx, p, "maintenance.delete", id)
	})
}

// Handler exposes /v1/maintenance-windows.
type Handler struct {
	svc  *Service
	auth *auth.Server
}

// NewHandler wires the service to the auth middleware.
func NewHandler(svc *Service, a *auth.Server) *Handler { return &Handler{svc: svc, auth: a} }

// Routes registers the endpoints.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/maintenance-windows", h.auth.Authed(rbac.MonitorWrite, h.create))
	mux.HandleFunc("GET /v1/maintenance-windows", h.auth.Authed(rbac.MonitorRead, h.list))
	mux.HandleFunc("GET /v1/maintenance-windows/{id}", h.auth.Authed(rbac.MonitorRead, h.get))
	mux.HandleFunc("DELETE /v1/maintenance-windows/{id}", h.auth.Authed(rbac.MonitorWrite, h.delete))
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_window", strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
	case errors.Is(err, ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "Maintenance window not found.")
	default:
		h.auth.Fail(w, r, err)
	}
}

func pathID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		auth.WriteError(w, http.StatusNotFound, "not_found", "Maintenance window not found.")
		return uuid.Nil, false
	}
	return id, true
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in Input
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	win, err := h.svc.Create(r.Context(), p, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusCreated, win)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ws, err := h.svc.List(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"maintenance_windows": ws})
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	win, err := h.svc.Get(r.Context(), p, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, win)
}

func (h *Handler) delete(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.svc.Delete(r.Context(), p, id); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
