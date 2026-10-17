package audit

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/pkg/auditlog"
	"github.com/vel-app/vel/pkg/ratelimit"
)

// Handler exposes /v1/audit (admins) and /v1/public/audit (anyone).
type Handler struct {
	svc     *Service
	auth    *auth.Server
	pool    *pgxpool.Pool
	trusted []netip.Prefix
	perIP   *ratelimit.Limiter
}

// NewHandler wires the service to the auth middleware. pool serves the public, tenant-free batch listing.
func NewHandler(svc *Service, a *auth.Server, pool *pgxpool.Pool, trusted []netip.Prefix) *Handler {
	return &Handler{svc: svc, auth: a, pool: pool, trusted: trusted, perIP: ratelimit.New(2, 20, 50000)}
}

// Routes registers the endpoints.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/audit", h.auth.Authed(rbac.AuditRead, h.list))
	mux.HandleFunc("GET /v1/audit/verify", h.auth.Authed(rbac.AuditRead, h.verify))
	mux.HandleFunc("GET /v1/audit/export", h.auth.Authed(rbac.AuditRead, h.export))
	mux.HandleFunc("GET /v1/audit/{seq}/proof", h.auth.Authed(rbac.AuditRead, h.proof))
	mux.HandleFunc("GET /v1/public/audit/batches", h.publicBatches)
	mux.HandleFunc("GET /v1/public/audit/batches/{hour}/ots", h.publicOTS)
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidParams):
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", strings.TrimPrefix(err.Error(), ErrInvalidParams.Error()+": "))
	case errors.Is(err, ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "Not found.")
	case errors.Is(err, ErrNotAnchored):
		auth.WriteError(w, http.StatusConflict, "not_anchored_yet", "Entries are placed in a Merkle batch about an hour after they are written. Try again later.")
	case errors.Is(err, ErrInconsistent):
		auth.WriteError(w, http.StatusConflict, "batch_inconsistent", "The stored batch for this hour does not contain the entry. Report this to the operator: it is evidence of tampering or a bug.")
	default:
		h.auth.Fail(w, r, err)
	}
}

func intParam(r *http.Request, name string, def int64) (int64, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, ErrInvalidParams
	}
	return n, nil
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	after, err1 := intParam(r, "after", 0)
	limit, err2 := intParam(r, "limit", 100)
	if err1 != nil || err2 != nil {
		h.fail(w, r, ErrInvalidParams)
		return
	}
	es, err := h.svc.List(r.Context(), p, after, int(limit))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var next any
	if len(es) == int(limit) {
		next = es[len(es)-1].Seq
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"entries": es, "next_after": next})
}

func (h *Handler) verify(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	rep, err := h.svc.Verify(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, rep)
}

func (h *Handler) export(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	// Check access before sending headers so a forbidden caller gets a normal error response.
	if !p.Can(rbac.AuditRead) {
		h.auth.Fail(w, r, auth.ErrForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="vel-audit.ndjson"`)
	enc := json.NewEncoder(w)
	err := h.svc.Export(r.Context(), p, func(e auditlog.EntryJSON) error { return enc.Encode(e) })
	if err != nil {
		// Headers are gone; end the stream abruptly so the client sees a truncated file rather than a clean one.
		panic(http.ErrAbortHandler)
	}
}

func (h *Handler) proof(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	seq, err := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	if err != nil {
		h.fail(w, r, ErrNotFound)
		return
	}
	b, err := h.svc.Proof(r.Context(), p, seq)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, b)
}

func (h *Handler) limited(w http.ResponseWriter, r *http.Request) bool {
	if ok, wait := h.perIP.Allow(auth.ClientIP(r, h.trusted)); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		auth.WriteError(w, http.StatusTooManyRequests, "rate_limited", "Too many requests.")
		return true
	}
	return false
}

func (h *Handler) publicBatches(w http.ResponseWriter, r *http.Request) {
	if h.limited(w, r) {
		return
	}
	limit, err := intParam(r, "limit", 48)
	var before *time.Time
	if v := r.URL.Query().Get("before"); v != "" && err == nil {
		t, perr := time.Parse(time.RFC3339, v)
		if perr != nil {
			err = ErrInvalidParams
		}
		before = &t
	}
	if err != nil {
		h.fail(w, r, ErrInvalidParams)
		return
	}
	bs, err := PublicBatches(r.Context(), h.pool, before, int(limit))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"batches": bs})
}

func (h *Handler) publicOTS(w http.ResponseWriter, r *http.Request) {
	if h.limited(w, r) {
		return
	}
	hour, err := time.Parse(time.RFC3339, r.PathValue("hour"))
	if err != nil || !hour.Equal(hour.UTC().Truncate(time.Hour)) {
		h.fail(w, r, ErrNotFound)
		return
	}
	ots, err := PublicProofFile(r.Context(), h.pool, hour.UTC())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+hour.UTC().Format("20060102T1504Z")+`.ots"`)
	_, _ = w.Write(ots) // #nosec G705 -- binary download, served as an attachment with nosniff
}
