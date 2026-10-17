package postmortem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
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
	ErrNotFound    = errors.New("not found")
	ErrInvalid     = errors.New("invalid request")
	ErrNotResolved = errors.New("the incident must be resolved first")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Limits.
const (
	MaxRootCause   = 10000
	MaxImpact      = 5000
	MaxActionItems = 50
)

// ActionItem is a follow-up task.
type ActionItem struct {
	Title       string     `json:"title"`
	OwnerUserID *uuid.UUID `json:"owner_user_id,omitempty"`
	DueDate     string     `json:"due_date,omitempty"` // YYYY-MM-DD
	Done        bool       `json:"done"`
}

// Postmortem is the API representation.
type Postmortem struct {
	IncidentID  uuid.UUID    `json:"incident_id"`
	Draft       string       `json:"draft"`
	RootCause   string       `json:"root_cause"`
	Impact      string       `json:"impact"`
	ActionItems []ActionItem `json:"action_items"`
	Published   bool         `json:"published"`
	UpdatedAt   time.Time    `json:"updated_at"`
}

// Update is a partial update of the human-written fields.
type Update struct {
	RootCause   *string       `json:"root_cause"`
	Impact      *string       `json:"impact"`
	ActionItems *[]ActionItem `json:"action_items"`
	Published   *bool         `json:"published"`
}

// Service implements postmortem operations on the tenant-scoped pool.
type Service struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// NewService creates a Service.
func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool, now: time.Now} }

// SetClock replaces the time source (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

func audit(ctx context.Context, tx pgx.Tx, p *auth.Principal, action string, incident uuid.UUID) error {
	kind, id := "user", p.UserID.String()
	if p.Kind == "apikey" {
		kind, id = "api_key", p.KeyID.String()
	}
	_, err := tx.Exec(ctx, `SELECT audit_append($1, $2, $3, $4, $5, NULL)`, p.TenantID, kind, id, action, "incident/"+incident.String())
	return err
}

func load(ctx context.Context, tx pgx.Tx, incident uuid.UUID) (*Postmortem, error) {
	var pm Postmortem
	var items []byte
	err := tx.QueryRow(ctx, `SELECT incident_id, draft, root_cause, impact, action_items, published, updated_at FROM postmortems WHERE incident_id = $1`, incident).
		Scan(&pm.IncidentID, &pm.Draft, &pm.RootCause, &pm.Impact, &items, &pm.Published, &pm.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	pm.ActionItems = []ActionItem{}
	if err := json.Unmarshal(items, &pm.ActionItems); err != nil {
		return nil, err
	}
	return &pm, nil
}

func source(ctx context.Context, tx pgx.Tx, incident uuid.UUID) (Source, string, error) {
	var src Source
	var state string
	var monitor *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id, title, severity, source, state, monitor_id, opened_at, acknowledged_at, mitigated_at, resolved_at FROM incidents WHERE id = $1`, incident).
		Scan(&src.ID, &src.Title, &src.Severity, &src.Source, &state, &monitor, &src.OpenedAt, &src.AcknowledgedAt, &src.MitigatedAt, &src.ResolvedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return src, "", ErrNotFound
	}
	if err != nil {
		return src, "", err
	}
	if monitor != nil {
		_ = tx.QueryRow(ctx, `SELECT name FROM monitors WHERE id = $1`, *monitor).Scan(&src.MonitorName)
	}
	rows, err := tx.Query(ctx, `SELECT at, actor_kind, kind, body FROM incident_events WHERE incident_id = $1 ORDER BY at, id`, incident)
	if err != nil {
		return src, "", err
	}
	defer rows.Close()
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.At, &e.ActorKind, &e.Kind, &e.Body); err != nil {
			return src, "", err
		}
		src.Events = append(src.Events, e)
	}
	return src, state, rows.Err()
}

// Generate creates the postmortem draft for a resolved incident, or regenerates the draft of an existing one
// without touching the human-written fields.
func (s *Service) Generate(ctx context.Context, p *auth.Principal, incident uuid.UUID) (*Postmortem, error) {
	if !p.Can(rbac.IncidentWrite) {
		return nil, auth.ErrForbidden
	}
	var out *Postmortem
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		src, state, err := source(ctx, tx, incident)
		if err != nil {
			return err
		}
		if state != "resolved" {
			return ErrNotResolved
		}
		draft := Generate(src)
		if _, err := tx.Exec(ctx, `INSERT INTO postmortems (tenant_id, incident_id, draft, updated_at) VALUES ($1, $2, $3, $4)
			ON CONFLICT (incident_id) DO UPDATE SET draft = EXCLUDED.draft, updated_at = EXCLUDED.updated_at`, p.TenantID, incident, draft, s.now()); err != nil {
			return err
		}
		if err := audit(ctx, tx, p, "postmortem.generate", incident); err != nil {
			return err
		}
		out, err = load(ctx, tx, incident)
		return err
	})
	return out, err
}

// Get returns the postmortem of an incident.
func (s *Service) Get(ctx context.Context, p *auth.Principal, incident uuid.UUID) (*Postmortem, error) {
	if !p.Can(rbac.IncidentRead) {
		return nil, auth.ErrForbidden
	}
	var out *Postmortem
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) (err error) {
		out, err = load(ctx, tx, incident)
		return err
	})
	return out, err
}

func cleanText(s string, max int, what string) (string, error) {
	if n := len([]rune(s)); n > max {
		return "", invalid("%s must be at most %d characters", what, max)
	}
	if strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' && r != '\r' }) >= 0 {
		return "", invalid("%s must not contain control characters", what)
	}
	return strings.TrimSpace(s), nil
}

// Update edits the root cause, impact, action items and publication flag.
func (s *Service) Update(ctx context.Context, p *auth.Principal, incident uuid.UUID, u Update) (*Postmortem, error) {
	if !p.Can(rbac.IncidentWrite) {
		return nil, auth.ErrForbidden
	}
	var out *Postmortem
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		cur, err := load(ctx, tx, incident)
		if err != nil {
			return err
		}
		if u.RootCause != nil {
			if cur.RootCause, err = cleanText(*u.RootCause, MaxRootCause, "root_cause"); err != nil {
				return err
			}
		}
		if u.Impact != nil {
			if cur.Impact, err = cleanText(*u.Impact, MaxImpact, "impact"); err != nil {
				return err
			}
		}
		if u.ActionItems != nil {
			items := *u.ActionItems
			if len(items) > MaxActionItems {
				return invalid("at most %d action items", MaxActionItems)
			}
			for i := range items {
				if items[i].Title, err = cleanText(items[i].Title, 200, "action item title"); err != nil {
					return err
				}
				if items[i].Title == "" {
					return invalid("action item %d has no title", i+1)
				}
				if items[i].DueDate != "" {
					if _, err := time.Parse("2006-01-02", items[i].DueDate); err != nil {
						return invalid("action item %d: due_date must be YYYY-MM-DD", i+1)
					}
				}
				if items[i].OwnerUserID != nil {
					var ok bool
					if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM memberships WHERE user_id = $1)`, *items[i].OwnerUserID).Scan(&ok); err != nil {
						return err
					}
					if !ok {
						return invalid("action item %d: the owner is not a member of this team", i+1)
					}
				}
			}
			cur.ActionItems = items
		}
		if u.Published != nil {
			if *u.Published && cur.RootCause == "" {
				return invalid("fill in the root cause before publishing")
			}
			cur.Published = *u.Published
		}
		raw, err := json.Marshal(cur.ActionItems)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE postmortems SET root_cause = $2, impact = $3, action_items = $4, published = $5, updated_at = $6 WHERE incident_id = $1`,
			incident, cur.RootCause, cur.Impact, raw, cur.Published, s.now()); err != nil {
			return err
		}
		if err := audit(ctx, tx, p, "postmortem.update", incident); err != nil {
			return err
		}
		out, err = load(ctx, tx, incident)
		return err
	})
	return out, err
}

// Handler exposes /v1/incidents/{id}/postmortem.
type Handler struct {
	svc  *Service
	auth *auth.Server
}

// NewHandler wires the service to the auth middleware.
func NewHandler(svc *Service, a *auth.Server) *Handler { return &Handler{svc: svc, auth: a} }

// Routes registers the endpoints.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/incidents/{id}/postmortem", h.auth.Authed(rbac.IncidentWrite, h.generate))
	mux.HandleFunc("GET /v1/incidents/{id}/postmortem", h.auth.Authed(rbac.IncidentRead, h.get))
	mux.HandleFunc("PUT /v1/incidents/{id}/postmortem", h.auth.Authed(rbac.IncidentWrite, h.update))
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_request", strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
	case errors.Is(err, ErrNotResolved):
		auth.WriteError(w, http.StatusConflict, "incident_not_resolved", "Resolve the incident before writing its postmortem.")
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

func (h *Handler) generate(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	pm, err := h.svc.Generate(r.Context(), p, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, pm)
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	pm, err := h.svc.Get(r.Context(), p, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, pm)
}

func (h *Handler) update(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var u Update
	if auth.DecodeJSON(w, r, &u) != nil {
		return
	}
	pm, err := h.svc.Update(r.Context(), p, id, u)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, pm)
}
