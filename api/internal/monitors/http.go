package monitors

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
)

// Handler exposes the monitor endpoints.
type Handler struct {
	svc  *Service
	auth *auth.Server
}

// NewHandler wires the service to the auth middleware.
func NewHandler(svc *Service, a *auth.Server) *Handler { return &Handler{svc: svc, auth: a} }

// Routes registers /v1/monitors on mux.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/monitors", h.auth.Authed(rbac.MonitorWrite, h.create))
	mux.HandleFunc("GET /v1/monitors", h.auth.Authed(rbac.MonitorRead, h.list))
	mux.HandleFunc("GET /v1/monitors/{id}", h.auth.Authed(rbac.MonitorRead, h.get))
	mux.HandleFunc("PATCH /v1/monitors/{id}", h.auth.Authed(rbac.MonitorWrite, h.update))
	mux.HandleFunc("DELETE /v1/monitors/{id}", h.auth.Authed(rbac.MonitorWrite, h.delete))
	mux.HandleFunc("POST /v1/monitors/{id}/rotate-token", h.auth.Authed(rbac.MonitorWrite, h.rotate))
	mux.HandleFunc("GET /v1/monitors/{id}/results", h.auth.Authed(rbac.MonitorRead, h.results))
	mux.HandleFunc("GET /v1/monitors/{id}/uptime", h.auth.Authed(rbac.MonitorRead, h.uptime))
}

func (h *Handler) results(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit := 0
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			auth.WriteError(w, http.StatusBadRequest, "invalid_input", "Invalid limit.")
			return
		}
		limit = n
	}
	var before time.Time
	if v := q.Get("before"); v != "" {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			auth.WriteError(w, http.StatusBadRequest, "invalid_input", "before must be an RFC 3339 time.")
			return
		}
		before = t
	}
	rs, err := h.svc.Results(r.Context(), p, id, limit, before)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"results": rs})
}

func (h *Handler) uptime(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	hours := 0
	if v := r.URL.Query().Get("hours"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			auth.WriteError(w, http.StatusBadRequest, "invalid_input", "Invalid hours.")
			return
		}
		hours = n
	}
	u, err := h.svc.Uptime(r.Context(), p, id, hours)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, u)
}

func (h *Handler) rotate(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	m, err := h.svc.RotatePingToken(r.Context(), p, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, m)
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_monitor", strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
	case errors.Is(err, ErrPlanLimit):
		auth.WriteError(w, http.StatusPaymentRequired, "plan_limit", strings.TrimPrefix(err.Error(), ErrPlanLimit.Error()+": "))
	case errors.Is(err, ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "Monitor not found.")
	default:
		h.auth.Fail(w, r, err)
	}
}

func pathID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		auth.WriteError(w, http.StatusNotFound, "not_found", "Monitor not found.")
		return uuid.Nil, false
	}
	return id, true
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in Input
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	m, err := h.svc.Create(r.Context(), p, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", "/v1/monitors/"+m.ID.String())
	auth.WriteJSON(w, http.StatusCreated, m)
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	m, err := h.svc.Get(r.Context(), p, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, m)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	q := r.URL.Query()
	after := uuid.Nil
	if v := q.Get("after"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			auth.WriteError(w, http.StatusBadRequest, "invalid_input", "Invalid cursor.")
			return
		}
		after = id
	}
	limit := 0
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			auth.WriteError(w, http.StatusBadRequest, "invalid_input", "Invalid limit.")
			return
		}
		limit = n
	}
	ms, next, err := h.svc.List(r.Context(), p, after, limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	body := map[string]any{"monitors": ms, "next_cursor": nil}
	if next != uuid.Nil {
		body["next_cursor"] = next
	}
	auth.WriteJSON(w, http.StatusOK, body)
}

func (h *Handler) update(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var patch Patch
	if auth.DecodeJSON(w, r, &patch) != nil {
		return
	}
	m, err := h.svc.Update(r.Context(), p, id, patch)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, m)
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
