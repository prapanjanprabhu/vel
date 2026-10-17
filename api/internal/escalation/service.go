// Package escalation implements escalation policies ("notify A, wait N minutes, then B, then C") and the engine
// that advances them. A step targets a person (paged through the contact channels they attached), an on-call
// schedule (whoever is on call at that moment, paged the same way) or a channel directly. Escalation stops as soon
// as the incident is acknowledged, mitigated or resolved.
package escalation

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
)

// Errors.
var (
	ErrNotFound = errors.New("not found")
	ErrInvalid  = errors.New("invalid request")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Limits.
const (
	MaxPolicies = 25
	MaxSteps    = 10
	MaxWait     = 1440 // minutes
)

// Target kinds.
const (
	TargetUser     = "user"
	TargetSchedule = "schedule"
	TargetChannel  = "channel"
)

// Step is one escalation step. WaitMinutes is how long to wait for an acknowledgement before the next step.
type Step struct {
	TargetKind  string    `json:"target_kind"`
	TargetID    uuid.UUID `json:"target_id"`
	WaitMinutes int       `json:"wait_minutes"`
}

// Policy is the API representation (steps are numbered 1..n in order).
type Policy struct {
	ID    uuid.UUID `json:"id"`
	Name  string    `json:"name"`
	Steps []Step    `json:"steps"`
}

// Input creates or replaces a policy.
type Input struct {
	Name  string `json:"name"`
	Steps []Step `json:"steps"`
}

// Service implements policy CRUD on the tenant-scoped pool.
type Service struct{ pool *pgxpool.Pool }

// NewService creates a Service.
func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

func audit(ctx context.Context, tx pgx.Tx, p *auth.Principal, action, resource string) error {
	kind, id := "user", p.UserID.String()
	if p.Kind == "apikey" {
		kind, id = "api_key", p.KeyID.String()
	}
	_, err := tx.Exec(ctx, `SELECT audit_append($1, $2, $3, $4, $5, NULL)`, p.TenantID, kind, id, action, resource)
	return err
}

func validate(in Input) (Input, error) {
	name := strings.TrimSpace(in.Name)
	if n := len([]rune(name)); n < 1 || n > 100 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return in, invalid("name must be 1-100 printable characters")
	}
	in.Name = name
	if len(in.Steps) < 1 || len(in.Steps) > MaxSteps {
		return in, invalid("a policy needs between 1 and %d steps", MaxSteps)
	}
	for i, st := range in.Steps {
		switch st.TargetKind {
		case TargetUser, TargetSchedule, TargetChannel:
		default:
			return in, invalid("step %d: target_kind must be user, schedule or channel", i+1)
		}
		if st.TargetID == uuid.Nil {
			return in, invalid("step %d: target_id is required", i+1)
		}
		if st.WaitMinutes < 0 || st.WaitMinutes > MaxWait {
			return in, invalid("step %d: wait_minutes must be between 0 and %d", i+1, MaxWait)
		}
	}
	return in, nil
}

// checkTargets verifies that every step target exists in the caller's tenant (RLS scopes the lookups).
func checkTargets(ctx context.Context, tx pgx.Tx, steps []Step) error {
	for i, st := range steps {
		var q string
		switch st.TargetKind {
		case TargetUser:
			q = `SELECT EXISTS (SELECT 1 FROM memberships WHERE user_id = $1)`
		case TargetSchedule:
			q = `SELECT EXISTS (SELECT 1 FROM oncall_schedules WHERE id = $1)`
		case TargetChannel:
			q = `SELECT EXISTS (SELECT 1 FROM alert_channels WHERE id = $1)`
		}
		var ok bool
		if err := tx.QueryRow(ctx, q, st.TargetID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return invalid("step %d: the %s does not exist in this team", i+1, st.TargetKind)
		}
	}
	return nil
}

func writeSteps(ctx context.Context, tx pgx.Tx, tenantID, policy uuid.UUID, steps []Step) error {
	if _, err := tx.Exec(ctx, `DELETE FROM escalation_steps WHERE policy_id = $1`, policy); err != nil {
		return err
	}
	for i, st := range steps {
		if _, err := tx.Exec(ctx, `INSERT INTO escalation_steps (tenant_id, policy_id, step_no, target_kind, target_id, wait_minutes) VALUES ($1, $2, $3, $4, $5, $6)`,
			tenantID, policy, i+1, st.TargetKind, st.TargetID, st.WaitMinutes); err != nil {
			return err
		}
	}
	return nil
}

func fetch(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*Policy, error) {
	p := Policy{ID: id, Steps: []Step{}}
	if err := tx.QueryRow(ctx, `SELECT name FROM escalation_policies WHERE id = $1`, id).Scan(&p.Name); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT target_kind, target_id, wait_minutes FROM escalation_steps WHERE policy_id = $1 ORDER BY step_no`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s Step
		if err := rows.Scan(&s.TargetKind, &s.TargetID, &s.WaitMinutes); err != nil {
			return nil, err
		}
		p.Steps = append(p.Steps, s)
	}
	return &p, rows.Err()
}

// Create adds a policy.
func (s *Service) Create(ctx context.Context, p *auth.Principal, in Input) (*Policy, error) {
	if !p.Can(rbac.OnCallWrite) {
		return nil, auth.ErrForbidden
	}
	in, err := validate(in)
	if err != nil {
		return nil, err
	}
	var out *Policy
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM escalation_policies`).Scan(&n); err != nil {
			return err
		}
		if n >= MaxPolicies {
			return invalid("a team can have at most %d policies", MaxPolicies)
		}
		if err := checkTargets(ctx, tx, in.Steps); err != nil {
			return err
		}
		id := uuid.Must(uuid.NewV7())
		if _, err := tx.Exec(ctx, `INSERT INTO escalation_policies (id, tenant_id, name) VALUES ($1, $2, $3)`, id, p.TenantID, in.Name); err != nil {
			return err
		}
		if err := writeSteps(ctx, tx, p.TenantID, id, in.Steps); err != nil {
			return err
		}
		if err := audit(ctx, tx, p, "escalation.policy.create", "policy/"+id.String()); err != nil {
			return err
		}
		out, err = fetch(ctx, tx, id)
		return err
	})
	return out, err
}

// Replace overwrites a policy's name and steps. Escalations already running keep using the stored steps by
// number, so editing a policy mid-incident takes effect from the next step.
func (s *Service) Replace(ctx context.Context, p *auth.Principal, id uuid.UUID, in Input) (*Policy, error) {
	if !p.Can(rbac.OnCallWrite) {
		return nil, auth.ErrForbidden
	}
	in, err := validate(in)
	if err != nil {
		return nil, err
	}
	var out *Policy
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		if err := checkTargets(ctx, tx, in.Steps); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE escalation_policies SET name = $2 WHERE id = $1`, id, in.Name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		if err := writeSteps(ctx, tx, p.TenantID, id, in.Steps); err != nil {
			return err
		}
		if err := audit(ctx, tx, p, "escalation.policy.update", "policy/"+id.String()); err != nil {
			return err
		}
		out, err = fetch(ctx, tx, id)
		return err
	})
	return out, err
}

// Get returns one policy.
func (s *Service) Get(ctx context.Context, p *auth.Principal, id uuid.UUID) (*Policy, error) {
	if !p.Can(rbac.OnCallRead) {
		return nil, auth.ErrForbidden
	}
	var out *Policy
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) (err error) {
		out, err = fetch(ctx, tx, id)
		return err
	})
	return out, err
}

// List returns all policies.
func (s *Service) List(ctx context.Context, p *auth.Principal) ([]Policy, error) {
	if !p.Can(rbac.OnCallRead) {
		return nil, auth.ErrForbidden
	}
	out := []Policy{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM escalation_policies ORDER BY name, id`)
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
			pol, err := fetch(ctx, tx, id)
			if err != nil {
				return err
			}
			out = append(out, *pol)
		}
		return nil
	})
	return out, err
}

// Delete removes a policy together with the routes that point at it.
func (s *Service) Delete(ctx context.Context, p *auth.Principal, id uuid.UUID) error {
	if !p.Can(rbac.OnCallWrite) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM escalation_policies WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return audit(ctx, tx, p, "escalation.policy.delete", "policy/"+id.String())
	})
}

// Handler exposes /v1/escalation-policies.
type Handler struct {
	svc  *Service
	auth *auth.Server
}

// NewHandler wires the service to the auth middleware.
func NewHandler(svc *Service, a *auth.Server) *Handler { return &Handler{svc: svc, auth: a} }

// Routes registers the endpoints.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/escalation-policies", h.auth.Authed(rbac.OnCallWrite, h.create))
	mux.HandleFunc("GET /v1/escalation-policies", h.auth.Authed(rbac.OnCallRead, h.list))
	mux.HandleFunc("GET /v1/escalation-policies/{id}", h.auth.Authed(rbac.OnCallRead, h.get))
	mux.HandleFunc("PUT /v1/escalation-policies/{id}", h.auth.Authed(rbac.OnCallWrite, h.replace))
	mux.HandleFunc("DELETE /v1/escalation-policies/{id}", h.auth.Authed(rbac.OnCallWrite, h.delete))
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_request", strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
	case errors.Is(err, ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "Not found.")
	default:
		h.auth.Fail(w, r, err)
	}
}

func pathID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		auth.WriteError(w, http.StatusNotFound, "not_found", "Not found.")
		return uuid.Nil, false
	}
	return id, true
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in Input
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	pol, err := h.svc.Create(r.Context(), p, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusCreated, pol)
}

func (h *Handler) replace(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in Input
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	pol, err := h.svc.Replace(r.Context(), p, id, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, pol)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	list, err := h.svc.List(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"policies": list})
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	pol, err := h.svc.Get(r.Context(), p, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, pol)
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
