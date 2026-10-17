package alerting

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
)

// Handler exposes channels, routes and the delivery log.
type Handler struct {
	svc  *Service
	auth *auth.Server
}

// NewHandler wires the service to the auth middleware.
func NewHandler(svc *Service, a *auth.Server) *Handler { return &Handler{svc: svc, auth: a} }

// Routes registers the endpoints on mux.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/alert-channels", h.auth.Authed(rbac.AlertWrite, h.create))
	mux.HandleFunc("GET /v1/alert-channels", h.auth.Authed(rbac.AlertRead, h.list))
	mux.HandleFunc("GET /v1/alert-channels/{id}", h.auth.Authed(rbac.AlertRead, h.get))
	mux.HandleFunc("PATCH /v1/alert-channels/{id}", h.auth.Authed(rbac.AlertWrite, h.rename))
	mux.HandleFunc("DELETE /v1/alert-channels/{id}", h.auth.Authed(rbac.AlertWrite, h.delete))
	mux.HandleFunc("POST /v1/alert-channels/{id}/verify", h.auth.Authed(rbac.AlertWrite, h.verify))
	mux.HandleFunc("POST /v1/alert-channels/{id}/verify/resend", h.auth.Authed(rbac.AlertWrite, h.resend))
	mux.HandleFunc("POST /v1/alert-channels/{id}/test", h.auth.Authed(rbac.AlertWrite, h.test))

	mux.HandleFunc("POST /v1/alert-routes", h.auth.Authed(rbac.AlertWrite, h.createRoute))
	mux.HandleFunc("GET /v1/alert-routes", h.auth.Authed(rbac.AlertRead, h.listRoutes))
	mux.HandleFunc("DELETE /v1/alert-routes/{id}", h.auth.Authed(rbac.AlertWrite, h.deleteRoute))

	mux.HandleFunc("GET /v1/notification-deliveries", h.auth.Authed(rbac.AlertRead, h.deliveries))
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_request", strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
	case errors.Is(err, ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "Not found.")
	case errors.Is(err, ErrBadCode):
		auth.WriteError(w, http.StatusUnauthorized, "invalid_code", "The verification code is invalid or has expired.")
	case errors.Is(err, ErrUnverified):
		auth.WriteError(w, http.StatusConflict, "channel_unverified", "Verify this channel first.")
	case errors.Is(err, ErrRateLimited):
		w.Header().Set("Retry-After", "60")
		auth.WriteError(w, http.StatusTooManyRequests, "rate_limited", "Too many requests. Please wait a moment.")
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
	var in CreateInput
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	c, err := h.svc.Create(r.Context(), p, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", "/v1/alert-channels/"+c.ID.String())
	auth.WriteJSON(w, http.StatusCreated, c)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	cs, err := h.svc.List(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"channels": cs})
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	c, err := h.svc.Get(r.Context(), p, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, c)
}

func (h *Handler) rename(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	c, err := h.svc.Rename(r.Context(), p, id, in.Name)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, c)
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

func (h *Handler) verify(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	c, err := h.svc.Verify(r.Context(), p, id, in.Code)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, c)
}

func (h *Handler) resend(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.svc.ResendVerification(r.Context(), p, id); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) test(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.svc.SendTest(r.Context(), p, id); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) createRoute(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in RouteInput
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	rt, err := h.svc.CreateRoute(r.Context(), p, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusCreated, rt)
}

func (h *Handler) listRoutes(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	rs, err := h.svc.ListRoutes(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"routes": rs})
}

func (h *Handler) deleteRoute(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteRoute(r.Context(), p, id); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) deliveries(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	q := r.URL.Query()
	f := DeliveryFilter{Status: q.Get("status")}
	for name, dst := range map[string]*uuid.UUID{"incident_id": &f.IncidentID, "channel_id": &f.ChannelID, "after": &f.After} {
		if v := q.Get(name); v != "" {
			id, err := uuid.Parse(v)
			if err != nil {
				auth.WriteError(w, http.StatusBadRequest, "invalid_input", "Invalid "+name+".")
				return
			}
			*dst = id
		}
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			auth.WriteError(w, http.StatusBadRequest, "invalid_input", "Invalid limit.")
			return
		}
		f.Limit = n
	}
	ds, next, err := h.svc.Deliveries(r.Context(), p, f)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	body := map[string]any{"deliveries": ds, "next_cursor": nil}
	if next != uuid.Nil {
		body["next_cursor"] = next
	}
	auth.WriteJSON(w, http.StatusOK, body)
}
