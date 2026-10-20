package security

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

// Handler exposes /v1/security.
type Handler struct {
	svc  *Service
	auth *auth.Server
}

// NewHandler wires the service to the auth middleware.
func NewHandler(svc *Service, a *auth.Server) *Handler { return &Handler{svc: svc, auth: a} }

// Routes registers the endpoints. Permissions are enforced here and again inside the service.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/security/domains", h.auth.Authed(rbac.SecurityRead, h.listDomains))
	mux.HandleFunc("POST /v1/security/domains", h.auth.Authed(rbac.SecurityManage, h.addDomain))
	mux.HandleFunc("GET /v1/security/domains/{id}", h.auth.Authed(rbac.SecurityRead, h.getDomain))
	mux.HandleFunc("PATCH /v1/security/domains/{id}", h.auth.Authed(rbac.SecurityManage, h.updateDomain))
	mux.HandleFunc("DELETE /v1/security/domains/{id}", h.auth.Authed(rbac.SecurityManage, h.deleteDomain))
	mux.HandleFunc("POST /v1/security/domains/{id}/verify", h.auth.Authed(rbac.SecurityManage, h.verifyDomain))
	mux.HandleFunc("POST /v1/security/domains/{id}/scan", h.auth.Authed(rbac.SecurityWrite, h.scanNow))
	mux.HandleFunc("POST /v1/security/domains/{id}/urls", h.auth.Authed(rbac.SecurityWrite, h.addURL))
	mux.HandleFunc("DELETE /v1/security/domains/{id}/urls/{uid}", h.auth.Authed(rbac.SecurityWrite, h.deleteURL))

	mux.HandleFunc("GET /v1/security/findings", h.auth.Authed(rbac.SecurityRead, h.listFindings))
	mux.HandleFunc("POST /v1/security/findings/{id}/status", h.auth.Authed(rbac.SecurityWrite, h.setStatus))

	mux.HandleFunc("GET /v1/security/settings", h.auth.Authed(rbac.SecurityRead, h.getSettings))
	mux.HandleFunc("PUT /v1/security/settings", h.auth.Authed(rbac.SecurityManage, h.putSettings))
	mux.HandleFunc("GET /v1/security/digests", h.auth.Authed(rbac.SecurityRead, h.digests))
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	strip := func(sentinel error) string { return strings.TrimPrefix(err.Error(), sentinel.Error()+": ") }
	switch {
	case errors.Is(err, ErrInvalid):
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_security_request", strip(ErrInvalid))
	case errors.Is(err, ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "Not found.")
	case errors.Is(err, ErrNotVerified):
		auth.WriteError(w, http.StatusUnprocessableEntity, "domain_not_verified", "We could not find the verification record or file yet. DNS and web changes can take a while; check it and try again.")
	case errors.Is(err, ErrNeedsVerified):
		auth.WriteError(w, http.StatusConflict, "domain_not_verified", "Verify ownership of the domain first.")
	case errors.Is(err, ErrLimit):
		auth.WriteError(w, http.StatusPaymentRequired, "plan_limit", strip(ErrLimit))
	case errors.Is(err, ErrCheckTooSoon):
		w.Header().Set("Retry-After", "10")
		auth.WriteError(w, http.StatusTooManyRequests, "rate_limited", "That was requested a moment ago. Try again shortly.")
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

func (h *Handler) listDomains(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ds, err := h.svc.ListDomains(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"domains": ds})
}

func (h *Handler) addDomain(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in struct {
		Hostname string `json:"hostname"`
		Method   string `json:"method"`
	}
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	d, err := h.svc.AddDomain(r.Context(), p, in.Hostname, in.Method)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", "/v1/security/domains/"+d.ID.String())
	auth.WriteJSON(w, http.StatusCreated, d)
}

func (h *Handler) getDomain(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	d, err := h.svc.Detail(r.Context(), p, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, d)
}

func (h *Handler) updateDomain(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	var in SettingsInput
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	d, err := h.svc.UpdateDomain(r.Context(), p, id, in)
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
	if err := h.svc.DeleteDomain(r.Context(), p, id); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) verifyDomain(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	d, err := h.svc.VerifyDomain(r.Context(), p, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, d)
}

func (h *Handler) scanNow(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	if err := h.svc.ScanNow(r.Context(), p, id); err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusAccepted, map[string]string{"status": "scheduled"})
}

func (h *Handler) addURL(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	var in struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
	}
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	u, err := h.svc.AddURL(r.Context(), p, id, in.Path, in.Mode)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusCreated, u)
}

func (h *Handler) deleteURL(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	uid, ok := pathUUID(w, r, "uid")
	if !ok {
		return
	}
	if err := h.svc.DeleteURL(r.Context(), p, id, uid); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listFindings(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	q := r.URL.Query()
	f := FindingFilter{Status: q.Get("status"), Severity: q.Get("severity")}
	if v := q.Get("domain_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_security_request", "domain_id is not valid.")
			return
		}
		f.DomainID = id
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_security_request", "limit is not valid.")
			return
		}
		f.Limit = n
	}
	if v := q.Get("before"); v != "" {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_security_request", "before must be an RFC 3339 time.")
			return
		}
		f.Before = t
	}
	fs, next, err := h.svc.ListFindings(r.Context(), p, f)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var nextStr *string
	if next != nil {
		s := next.UTC().Format(time.RFC3339Nano)
		nextStr = &s
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"findings": fs, "next_before": nextStr})
}

func (h *Handler) setStatus(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	var in struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	f, err := h.svc.SetFindingStatus(r.Context(), p, id, in.Status, in.Note)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, f)
}

func (h *Handler) getSettings(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	s, err := h.svc.GetSettings(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, s)
}

func (h *Handler) putSettings(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in Settings
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	s, err := h.svc.PutSettings(r.Context(), p, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, s)
}

func (h *Handler) digests(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ds, err := h.svc.ListDigests(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"digests": ds})
}
