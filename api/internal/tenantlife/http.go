package tenantlife

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
)

// Handler exposes /v1/tenant.
type Handler struct {
	svc  *Service
	auth *auth.Server
}

// NewHandler wires the service to the auth middleware.
func NewHandler(svc *Service, a *auth.Server) *Handler { return &Handler{svc: svc, auth: a} }

// Routes registers the endpoints. All are owner-only.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/tenant", h.auth.Authed(rbac.TenantDelete, h.status))
	mux.HandleFunc("POST /v1/tenant/deletion", h.auth.Authed(rbac.TenantDelete, h.request))
	mux.HandleFunc("DELETE /v1/tenant/deletion", h.auth.Authed(rbac.TenantDelete, h.cancel))
	mux.HandleFunc("GET /v1/tenant/export", h.auth.Authed(rbac.TenantExport, h.export))
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrNotFresh):
		auth.WriteError(w, http.StatusForbidden, "reauth_required", "Sign in again to do this: it needs a recent sign-in.")
	case errors.Is(err, ErrInvalid):
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_request", strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
	case errors.Is(err, ErrConflict):
		auth.WriteError(w, http.StatusConflict, "conflict", strings.TrimPrefix(err.Error(), ErrConflict.Error()+": "))
	case errors.Is(err, ErrTooSoon):
		w.Header().Set("Retry-After", "600")
		auth.WriteError(w, http.StatusTooManyRequests, "rate_limited", "An export was made a moment ago. Try again in a few minutes.")
	default:
		h.auth.Fail(w, r, err)
	}
}

func (h *Handler) status(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	st, err := h.svc.Status(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, st)
}

func (h *Handler) request(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in struct {
		Confirm string `json:"confirm"`
	}
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	st, err := h.svc.RequestDeletion(r.Context(), p, in.Confirm)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusAccepted, st)
}

func (h *Handler) cancel(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	st, err := h.svc.CancelDeletion(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, st)
}

func (h *Handler) export(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	err := h.svc.Export(r.Context(), p, w, func() {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="vel-export-`+time.Now().UTC().Format("20060102")+`.json"`)
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
	})
	if err != nil {
		// Once streaming has started the status line is already sent; end the connection so the client sees a broken
		// file rather than a plausible but truncated one.
		if w.Header().Get("Content-Disposition") != "" {
			panic(http.ErrAbortHandler)
		}
		h.fail(w, r, err)
	}
}
