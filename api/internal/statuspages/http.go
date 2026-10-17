package statuspages

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
)

// Handler exposes /v1/status-pages.
type Handler struct {
	svc  *Service
	auth *auth.Server
}

// NewHandler wires the service to the auth middleware.
func NewHandler(svc *Service, a *auth.Server) *Handler { return &Handler{svc: svc, auth: a} }

// Routes registers the endpoints.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/status-pages", h.auth.Authed(rbac.StatusPageWrite, h.create))
	mux.HandleFunc("GET /v1/status-pages", h.auth.Authed(rbac.StatusPageRead, h.list))
	mux.HandleFunc("GET /v1/status-pages/{id}", h.auth.Authed(rbac.StatusPageRead, h.get))
	mux.HandleFunc("PUT /v1/status-pages/{id}", h.auth.Authed(rbac.StatusPageWrite, h.replace))
	mux.HandleFunc("DELETE /v1/status-pages/{id}", h.auth.Authed(rbac.StatusPageWrite, h.delete))

	mux.HandleFunc("POST /v1/status-pages/{id}/domains", h.auth.Authed(rbac.StatusPageWrite, h.addDomain))
	mux.HandleFunc("POST /v1/status-pages/{id}/domains/{did}/verify", h.auth.Authed(rbac.StatusPageWrite, h.verifyDomain))
	mux.HandleFunc("DELETE /v1/status-pages/{id}/domains/{did}", h.auth.Authed(rbac.StatusPageWrite, h.deleteDomain))

	mux.HandleFunc("POST /v1/status-pages/{id}/incidents/{iid}/updates", h.auth.Authed(rbac.StatusPageWrite, h.publish))
	mux.HandleFunc("GET /v1/status-pages/{id}/updates", h.auth.Authed(rbac.StatusPageRead, h.updates))
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_status_page", strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
	case errors.Is(err, ErrDomainInvalid):
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_domain", strings.TrimPrefix(err.Error(), ErrDomainInvalid.Error()+": "))
	case errors.Is(err, ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "Not found.")
	case errors.Is(err, ErrSlugTaken):
		auth.WriteError(w, http.StatusConflict, "slug_taken", ErrSlugTaken.Error()+".")
	case errors.Is(err, ErrDomainTaken):
		auth.WriteError(w, http.StatusConflict, "domain_taken", ErrDomainTaken.Error()+".")
	case errors.Is(err, ErrNotVerified):
		auth.WriteError(w, http.StatusUnprocessableEntity, "domain_not_verified", "We could not find the DNS record yet. DNS changes can take a while; check the record and try again.")
	case errors.Is(err, ErrCheckTooSoon):
		w.Header().Set("Retry-After", strconv.Itoa(int(minCheckGap.Seconds())))
		auth.WriteError(w, http.StatusTooManyRequests, "rate_limited", "Verification was checked a moment ago. Try again shortly.")
	default:
		h.auth.Fail(w, r, err)
	}
}

func pathUUID(w http.ResponseWriter, r *http.Request, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue(name))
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
	pg, err := h.svc.Create(r.Context(), p, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", "/v1/status-pages/"+pg.ID.String())
	auth.WriteJSON(w, http.StatusCreated, pg)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	pages, err := h.svc.List(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"status_pages": pages})
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	pg, err := h.svc.Get(r.Context(), p, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, pg)
}

func (h *Handler) replace(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	var in Input
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	pg, err := h.svc.Replace(r.Context(), p, id, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, pg)
}

func (h *Handler) delete(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	if err := h.svc.Delete(r.Context(), p, id); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) addDomain(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	var in struct {
		Hostname string `json:"hostname"`
	}
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	d, err := h.svc.AddDomain(r.Context(), p, id, in.Hostname)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusCreated, d)
}

func (h *Handler) verifyDomain(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	did, ok := pathUUID(w, r, "did")
	if !ok {
		return
	}
	d, err := h.svc.VerifyDomain(r.Context(), p, id, did)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, d)
}

func (h *Handler) deleteDomain(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	did, ok := pathUUID(w, r, "did")
	if !ok {
		return
	}
	if err := h.svc.DeleteDomain(r.Context(), p, id, did); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) publish(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	iid, ok := pathUUID(w, r, "iid")
	if !ok {
		return
	}
	var in UpdateInput
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	u, err := h.svc.Publish(r.Context(), p, id, iid, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusCreated, u)
}

func (h *Handler) updates(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	var incident *uuid.UUID
	if raw := r.URL.Query().Get("incident_id"); raw != "" {
		v, err := uuid.Parse(raw)
		if err != nil {
			auth.WriteError(w, http.StatusBadRequest, "invalid_request", "incident_id must be a UUID.")
			return
		}
		incident = &v
	}
	us, err := h.svc.Updates(r.Context(), p, id, incident)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"updates": us})
}
