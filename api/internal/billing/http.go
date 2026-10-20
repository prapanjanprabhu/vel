package billing

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/pkg/httpsec"
	"github.com/vel-app/vel/pkg/ratelimit"
)

// maxWebhookBody bounds a delivery. Subscription events are a few KiB; anything larger is not ours.
const maxWebhookBody = 256 << 10

// Handler exposes the owner API (/v1/billing) and, separately, the provider webhook.
type Handler struct {
	svc  *Service
	auth *auth.Server
}

// NewHandler wires the service to the auth middleware.
func NewHandler(svc *Service, a *auth.Server) *Handler { return &Handler{svc: svc, auth: a} }

// Routes registers the owner endpoints.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/billing", h.auth.Authed(rbac.BillingManage, h.summary))
	mux.HandleFunc("POST /v1/billing/checkout", h.auth.Authed(rbac.BillingManage, h.checkout))
	mux.HandleFunc("POST /v1/billing/portal", h.auth.Authed(rbac.BillingManage, h.portal))
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrNotConfigured):
		auth.WriteError(w, http.StatusNotImplemented, "billing_not_configured", "Billing is not set up on this installation. Plans are managed by the operator.")
	case errors.Is(err, ErrInvalid):
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_billing_request", strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
	case errors.Is(err, ErrNoCustomer):
		auth.WriteError(w, http.StatusConflict, "no_billing_account", "This team has no subscription yet.")
	case errors.Is(err, ErrProvider):
		auth.WriteError(w, http.StatusBadGateway, "provider_unavailable", "The payment provider could not be reached. Try again shortly.")
	default:
		h.auth.Fail(w, r, err)
	}
}

func (h *Handler) summary(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	s, err := h.svc.Summary(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, s)
}

func (h *Handler) checkout(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in struct {
		Plan string `json:"plan"`
	}
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	u, err := h.svc.Checkout(r.Context(), p, in.Plan)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]string{"url": u})
}

func (h *Handler) portal(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	u, err := h.svc.Portal(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]string{"url": u})
}

// WebhookHandler receives provider deliveries. It is unauthenticated by design (the provider cannot log in); the
// signature over the exact body is the authentication.
type WebhookHandler struct {
	proc    *Processor
	limiter *ratelimit.Limiter
	proxies []netip.Prefix
	log     *slog.Logger
}

// NewWebhookHandler creates the handler. trustedProxies tells it which forwarded client addresses to believe.
func NewWebhookHandler(proc *Processor, trustedProxies []netip.Prefix, log *slog.Logger) *WebhookHandler {
	return &WebhookHandler{proc: proc, limiter: ratelimit.New(20, 60, 10_000), proxies: trustedProxies, log: log}
}

// Routes registers POST /v1/billing/webhook/stripe.
func (h *WebhookHandler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/billing/webhook/stripe", h.stripe)
}

func (h *WebhookHandler) stripe(w http.ResponseWriter, r *http.Request) {
	if ok, _ := h.limiter.Allow(httpsec.ClientIP(r, h.proxies)); !ok {
		w.Header().Set("Retry-After", "1")
		auth.WriteError(w, http.StatusTooManyRequests, "rate_limited", "Too many requests.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookBody)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		auth.WriteError(w, http.StatusRequestEntityTooLarge, "too_large", "Request too large.")
		return
	}
	outcome, err := h.proc.Handle(r.Context(), r.Header.Get("Stripe-Signature"), body)
	switch {
	case errors.Is(err, ErrRejected):
		// One answer for every rejection reason: a forger learns nothing about which check failed.
		auth.WriteError(w, http.StatusBadRequest, "rejected", "The request was rejected.")
	case err != nil:
		h.log.Error("billing webhook failed", "err", err)
		auth.WriteError(w, http.StatusInternalServerError, "internal", "Something went wrong.") // the provider retries
	default:
		auth.WriteJSON(w, http.StatusOK, map[string]string{"outcome": string(outcome)})
	}
}
