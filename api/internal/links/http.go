package links

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/netip"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/ratelimit"
)

var page = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>{{.Title}}</title>
<style nonce="{{.Nonce}}">
body{font:16px/1.5 system-ui,sans-serif;margin:0;padding:24px;background:#f6f7f9;color:#14181f}
main{max-width:30rem;margin:10vh auto;background:#fff;border:1px solid #d9dde3;border-radius:12px;padding:24px}
h1{font-size:1.25rem;margin:0 0 12px} p{margin:8px 0} .muted{color:#5b6573}
button{font:inherit;padding:10px 18px;border-radius:8px;border:0;background:#0b57d0;color:#fff;cursor:pointer}
.ok{color:#0a6b32} .bad{color:#a4262c}
@media (prefers-color-scheme:dark){body{background:#0e1116;color:#e6e9ef}main{background:#161b22;border-color:#2d333b}.muted{color:#9aa4b2}}
</style></head><body><main>
<h1>{{.Heading}}</h1>
{{if .Incident}}<p><strong>{{.Incident}}</strong></p>{{end}}
{{if .Message}}<p class="{{.Class}}">{{.Message}}</p>{{end}}
{{if .Form}}<form method="post" action="{{.Action}}"><button type="submit">{{.Button}}</button></form>
<p class="muted">Nothing happens until you press the button.</p>{{end}}
</main></body></html>`))

type view struct {
	Title, Heading, Incident, Message, Class, Action, Button, Nonce string
	Form                                                            bool
}

// Handler serves the public /l/<token> pages.
type Handler struct {
	svc     *Service
	log     *slog.Logger
	trusted []netip.Prefix
	perIP   *ratelimit.Limiter
}

// NewHandler creates the handler; trusted lists the proxies whose X-Forwarded-For is believed.
func NewHandler(svc *Service, trusted []netip.Prefix, log *slog.Logger) *Handler {
	return &Handler{svc: svc, log: log, trusted: trusted, perIP: ratelimit.New(0.5, 15, 100_000)}
}

// Routes registers GET (confirmation) and POST (action).
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /l/{token}", h.show)
	mux.HandleFunc("POST /l/{token}", h.redeem)
}

func (h *Handler) render(w http.ResponseWriter, status int, v view) {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	v.Nonce = base64.RawURLEncoding.EncodeToString(raw)
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Referrer-Policy", "no-referrer") // the token is in the URL: never leak it through Referer
	hd.Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+v.Nonce+"'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("X-Frame-Options", "DENY")
	hd.Set("X-Robots-Tag", "noindex, nofollow")
	hd.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	w.WriteHeader(status)
	_ = page.Execute(w, v)
}

func (h *Handler) limited(w http.ResponseWriter, r *http.Request) bool {
	if ok, _ := h.perIP.Allow(auth.ClientIP(r, h.trusted)); !ok {
		w.Header().Set("Retry-After", "5")
		h.render(w, http.StatusTooManyRequests, view{Title: "Too many requests", Heading: "Too many requests", Message: "Please wait a few seconds and try again.", Class: "bad"})
		return true
	}
	return false
}

func (h *Handler) invalid(w http.ResponseWriter, r *http.Request) {
	// Same page for unknown, forged, expired and malformed tokens: nothing to learn by probing.
	h.render(w, http.StatusNotFound, view{Title: "Link not valid", Heading: "This link is not valid", Message: "It may have expired or been mistyped. Open Vel to manage the incident.", Class: "bad"})
}

func verb(action string) (heading, button string) {
	if action == Resolve {
		return "Resolve this incident?", "Resolve incident"
	}
	return "Acknowledge this incident?", "Acknowledge incident"
}

func (h *Handler) show(w http.ResponseWriter, r *http.Request) {
	if h.limited(w, r) {
		return
	}
	token := r.PathValue("token")
	p, err := h.svc.Preview(r.Context(), token)
	switch {
	case errors.Is(err, ErrInvalid):
		h.invalid(w, r)
	case err != nil:
		h.log.Error("link preview failed", "err", err)
		h.render(w, http.StatusInternalServerError, view{Title: "Error", Heading: "Something went wrong", Class: "bad"})
	case p.Used:
		h.render(w, http.StatusGone, view{Title: "Link already used", Heading: "This link was already used", Incident: p.IncidentTitle,
			Message: "The incident is currently " + p.IncidentState + ".", Class: "muted"})
	default:
		heading, button := verb(p.Action)
		h.render(w, http.StatusOK, view{Title: heading, Heading: heading, Incident: p.IncidentTitle, Form: true, Action: "/l/" + token, Button: button})
	}
}

func (h *Handler) redeem(w http.ResponseWriter, r *http.Request) {
	if h.limited(w, r) {
		return
	}
	res, err := h.svc.Redeem(r.Context(), r.PathValue("token"))
	switch {
	case errors.Is(err, ErrInvalid):
		h.invalid(w, r)
	case errors.Is(err, ErrUsed):
		h.render(w, http.StatusGone, view{Title: "Link already used", Heading: "This link was already used", Message: "Nothing was changed.", Class: "muted"})
	case err != nil:
		h.log.Error("link redeem failed", "err", err)
		h.render(w, http.StatusInternalServerError, view{Title: "Error", Heading: "Something went wrong", Message: "Nothing was changed. Try again or open Vel.", Class: "bad"})
	case res.Applied && res.Action == Resolve:
		h.render(w, http.StatusOK, view{Title: "Resolved", Heading: "Incident resolved", Message: "Thank you. The timeline records that this was done from a signed link.", Class: "ok"})
	case res.Applied:
		h.render(w, http.StatusOK, view{Title: "Acknowledged", Heading: "Incident acknowledged", Message: "Escalation has stopped. The timeline records that this was done from a signed link.", Class: "ok"})
	default:
		h.render(w, http.StatusOK, view{Title: "Already handled", Heading: "Already handled", Message: "The incident is already " + res.State + ", so nothing was changed.", Class: "muted"})
	}
}
