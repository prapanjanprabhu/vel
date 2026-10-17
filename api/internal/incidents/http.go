package incidents

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
)

// Handler exposes the incident endpoints.
type Handler struct {
	svc  *Service
	auth *auth.Server
}

// NewHandler wires the service to the auth middleware.
func NewHandler(svc *Service, a *auth.Server) *Handler { return &Handler{svc: svc, auth: a} }

// Routes registers /v1/incidents on mux.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/incidents", h.auth.Authed(rbac.IncidentWrite, h.create))
	mux.HandleFunc("GET /v1/incidents", h.auth.Authed(rbac.IncidentRead, h.list))
	mux.HandleFunc("GET /v1/incidents/{id}", h.auth.Authed(rbac.IncidentRead, h.get))
	mux.HandleFunc("PATCH /v1/incidents/{id}", h.auth.Authed(rbac.IncidentWrite, h.patch))
	mux.HandleFunc("POST /v1/incidents/{id}/notes", h.auth.Authed(rbac.IncidentWrite, h.note))
	for action, to := range map[string]string{"acknowledge": StateAcknowledged, "mitigate": StateMitigated, "resolve": StateResolved} {
		mux.HandleFunc("POST /v1/incidents/{id}/"+action, h.auth.Authed(rbac.IncidentWrite, h.transition(to)))
	}
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_incident", strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
	case errors.Is(err, ErrInvalidTransition):
		auth.WriteError(w, http.StatusConflict, "invalid_transition", strings.TrimPrefix(err.Error(), ErrInvalidTransition.Error()+": "))
	case errors.Is(err, ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "Incident not found.")
	default:
		h.auth.Fail(w, r, err)
	}
}

func pathID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		auth.WriteError(w, http.StatusNotFound, "not_found", "Incident not found.")
		return uuid.Nil, false
	}
	return id, true
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in CreateInput
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	inc, err := h.svc.Create(r.Context(), p, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", "/v1/incidents/"+inc.ID.String())
	auth.WriteJSON(w, http.StatusCreated, inc)
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	d, err := h.svc.Get(r.Context(), p, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, d)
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
	items, next, err := h.svc.List(r.Context(), p, q.Get("state"), after, limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	body := map[string]any{"incidents": items, "next_cursor": nil}
	if next != uuid.Nil {
		body["next_cursor"] = next
	}
	auth.WriteJSON(w, http.StatusOK, body)
}

func (h *Handler) patch(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var patch Patch
	if auth.DecodeJSON(w, r, &patch) != nil {
		return
	}
	inc, err := h.svc.Update(r.Context(), p, id, patch)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, inc)
}

func (h *Handler) note(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct {
		Body string `json:"body"`
	}
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	ev, err := h.svc.AddNote(r.Context(), p, id, in.Body)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusCreated, ev)
}

func (h *Handler) transition(to string) auth.AuthedHandler {
	return func(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
		id, ok := pathID(w, r)
		if !ok {
			return
		}
		var in struct {
			Note string `json:"note"`
		}
		if r.ContentLength != 0 && auth.DecodeJSON(w, r, &in) != nil {
			return
		}
		inc, err := h.svc.Transition(r.Context(), p.TenantID, id, to, ActorOf(p), in.Note)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		auth.WriteJSON(w, http.StatusOK, inc)
	}
}
