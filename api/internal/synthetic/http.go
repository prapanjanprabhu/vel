package synthetic

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
)

// Handler exposes /v1/synthetic.
type Handler struct {
	svc  *Service
	auth *auth.Server
}

// NewHandler wires the service to the auth middleware.
func NewHandler(svc *Service, a *auth.Server) *Handler { return &Handler{svc: svc, auth: a} }

// Routes registers the endpoints.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/synthetic/checks", h.auth.Authed(rbac.SecurityWrite, h.create))
	mux.HandleFunc("GET /v1/synthetic/checks", h.auth.Authed(rbac.SecurityRead, h.list))
	mux.HandleFunc("GET /v1/synthetic/checks/{id}", h.auth.Authed(rbac.SecurityRead, h.get))
	mux.HandleFunc("PUT /v1/synthetic/checks/{id}", h.auth.Authed(rbac.SecurityWrite, h.replace))
	mux.HandleFunc("DELETE /v1/synthetic/checks/{id}", h.auth.Authed(rbac.SecurityWrite, h.delete))
	mux.HandleFunc("POST /v1/synthetic/checks/{id}/run", h.auth.Authed(rbac.SecurityWrite, h.run))
	mux.HandleFunc("GET /v1/synthetic/checks/{id}/runs", h.auth.Authed(rbac.SecurityRead, h.runs))
	mux.HandleFunc("PUT /v1/synthetic/checks/{id}/variables/{name}", h.auth.Authed(rbac.SecurityManage, h.setVar))
	mux.HandleFunc("DELETE /v1/synthetic/checks/{id}/variables/{name}", h.auth.Authed(rbac.SecurityManage, h.delVar))
	mux.HandleFunc("GET /v1/synthetic/runs/{id}/screenshot", h.auth.Authed(rbac.SecurityRead, h.screenshot))
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_check", strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
	case errors.Is(err, ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "Not found.")
	case errors.Is(err, ErrLimit):
		auth.WriteError(w, http.StatusPaymentRequired, "plan_limit", strings.TrimPrefix(err.Error(), ErrLimit.Error()+": "))
	case errors.Is(err, ErrTooSoon):
		w.Header().Set("Retry-After", "60")
		auth.WriteError(w, http.StatusTooManyRequests, "rate_limited", "A run was requested a moment ago. Try again shortly.")
	default:
		h.auth.Fail(w, r, err)
	}
}

func id(w http.ResponseWriter, r *http.Request, name string) (uuid.UUID, bool) {
	v, err := uuid.Parse(r.PathValue(name))
	if err != nil {
		auth.WriteError(w, http.StatusNotFound, "not_found", "Not found.")
		return uuid.Nil, false
	}
	return v, true
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in Input
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	c, err := h.svc.Create(r.Context(), p, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", "/v1/synthetic/checks/"+c.ID.String())
	auth.WriteJSON(w, http.StatusCreated, c)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	cs, err := h.svc.List(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"checks": cs})
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	cid, ok := id(w, r, "id")
	if !ok {
		return
	}
	c, err := h.svc.Get(r.Context(), p, cid)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, c)
}

func (h *Handler) replace(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	cid, ok := id(w, r, "id")
	if !ok {
		return
	}
	var in Input
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	c, err := h.svc.Replace(r.Context(), p, cid, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, c)
}

func (h *Handler) delete(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	cid, ok := id(w, r, "id")
	if !ok {
		return
	}
	if err := h.svc.Delete(r.Context(), p, cid); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) run(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	cid, ok := id(w, r, "id")
	if !ok {
		return
	}
	if err := h.svc.RunNow(r.Context(), p, cid); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) runs(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	cid, ok := id(w, r, "id")
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rs, err := h.svc.Runs(r.Context(), p, cid, limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"runs": rs})
}

type varBody struct {
	Value  string `json:"value"`
	Secret *bool  `json:"is_secret"`
}

func (h *Handler) setVar(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	cid, ok := id(w, r, "id")
	if !ok {
		return
	}
	var b varBody
	if auth.DecodeJSON(w, r, &b) != nil {
		return
	}
	secret := b.Secret == nil || *b.Secret
	v, err := h.svc.SetVariable(r.Context(), p, cid, r.PathValue("name"), b.Value, secret)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, v)
}

func (h *Handler) delVar(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	cid, ok := id(w, r, "id")
	if !ok {
		return
	}
	if err := h.svc.DeleteVariable(r.Context(), p, cid, r.PathValue("name")); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) screenshot(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	rid, ok := id(w, r, "id")
	if !ok {
		return
	}
	png, err := h.svc.Screenshot(r.Context(), p, rid)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `inline; filename="failure.png"`)
	_, _ = w.Write(png)
}
