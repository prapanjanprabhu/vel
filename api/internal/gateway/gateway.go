// Package gateway is the API's worker-facing endpoint. Regional workers have no database access: they pull
// jobs and push results here over mutual TLS.
//
// Identity: the TLS layer verifies the client certificate against the private CA; this package then requires
// the certificate's serial to be registered and not revoked in the workers table, and takes the worker's
// region from the certificate's URI SAN. Nothing in a request body can change which region a worker acts as.
package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/jobs"
	"github.com/vel-app/vel/api/internal/pki"
	"github.com/vel-app/vel/api/internal/synthetic"
	"github.com/vel-app/vel/pkg/httpsec"
	"github.com/vel-app/vel/pkg/ratelimit"
	psynthetic "github.com/vel-app/vel/pkg/synthetic"
	"github.com/vel-app/vel/pkg/workerapi"
)

const (
	maxBody       = 64 << 10
	registryTTL   = 30 * time.Second
	touchInterval = 10 * time.Second
)

// Gateway serves /w1/*.
type Gateway struct {
	store   *jobs.Store
	browser *synthetic.Queue // optional: browser-runner endpoints
	pool    *pgxpool.Pool    // role vel_system (workers registry)
	log     *slog.Logger
	now     func() time.Time

	claimLimit *ratelimit.Limiter // per worker serial
	mu         sync.Mutex
	cache      map[string]registryEntry
	cacheTTL   time.Duration
}

type registryEntry struct {
	ok      bool
	region  string
	name    string
	until   time.Time
	touched time.Time
}

// New creates the gateway.
func New(store *jobs.Store, pool *pgxpool.Pool, log *slog.Logger) *Gateway {
	return &Gateway{
		store: store, pool: pool, log: log, now: time.Now,
		claimLimit: ratelimit.New(20, 40, 10_000),
		cache:      map[string]registryEntry{}, cacheTTL: registryTTL,
	}
}

// SetBrowserQueue enables the browser-runner endpoints. A runner authenticates exactly like a worker (a certificate
// registered in the workers table) and is confined to its own region.
func (g *Gateway) SetBrowserQueue(q *synthetic.Queue) { g.browser = q }

// SetCacheTTL changes how long registry lookups (including revocations) are cached; tests use 0.
func (g *Gateway) SetCacheTTL(d time.Duration) { g.cacheTTL = d }

// TLSConfig builds the server TLS configuration: TLS 1.3 only, a client certificate is mandatory and must
// chain to clientCAs with the clientAuth extended key usage.
func TLSConfig(getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error), clientCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		ClientCAs:      clientCAs,
		GetCertificate: getCert,
	}
}

type ctxKey struct{}

type identity struct{ serial, region, name string }

// Handler returns the mTLS-authenticated routes.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+workerapi.PathClaim, g.handleClaim)
	mux.HandleFunc("POST "+workerapi.PathResult, g.handleResult)
	mux.HandleFunc("POST "+workerapi.PathHeartbeat, g.handleHeartbeat)
	mux.HandleFunc("POST "+workerapi.PathSyntheticClaim, g.handleBrowserClaim)
	mux.HandleFunc("POST "+workerapi.PathSyntheticResult, g.handleBrowserResult)
	return httpsec.Chain(g.authenticate(mux),
		httpsec.SecureHeaders(httpsec.APIContentSecurityPolicy),
		httpsec.NoStore(),
		bodyLimit,
	)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return false
	}
	return true
}

func (g *Gateway) lookup(ctx context.Context, serial, region, name string) (bool, error) {
	now := g.now()
	g.mu.Lock()
	e, ok := g.cache[serial]
	g.mu.Unlock()
	if ok && now.Before(e.until) {
		return e.ok && e.region == region && e.name == name, nil
	}
	var rRegion, rName string
	var revoked *time.Time
	err := g.pool.QueryRow(ctx, `SELECT region, name, revoked_at FROM workers WHERE serial = $1`, serial).Scan(&rRegion, &rName, &revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		g.mu.Lock()
		g.cache[serial] = registryEntry{until: now.Add(g.cacheTTL)}
		g.mu.Unlock()
		return false, nil
	}
	if err != nil {
		return false, err
	}
	good := revoked == nil
	e = registryEntry{ok: good, region: rRegion, name: rName, until: now.Add(g.cacheTTL), touched: e.touched}
	if good && now.Sub(e.touched) > touchInterval {
		if _, err := g.pool.Exec(ctx, `UPDATE workers SET last_seen_at = $2 WHERE serial = $1`, serial, now); err == nil {
			e.touched = now
		}
	}
	g.mu.Lock()
	g.cache[serial] = e
	g.mu.Unlock()
	return good && rRegion == region && rName == name, nil
}

func (g *Gateway) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			writeError(w, http.StatusUnauthorized, "client_certificate_required")
			return
		}
		cert := r.TLS.PeerCertificates[0]
		region, name, err := pki.WorkerIdentity(cert)
		if err != nil {
			writeError(w, http.StatusForbidden, "not_a_worker_certificate")
			return
		}
		serial := pki.SerialHex(cert.SerialNumber)
		ok, err := g.lookup(r.Context(), serial, region, name)
		if err != nil {
			g.log.Error("worker registry lookup", "err", err)
			writeError(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		if !ok {
			g.log.Warn("worker rejected: unregistered or revoked certificate", "serial", serial, "region", region, "name", name)
			writeError(w, http.StatusForbidden, "worker_not_authorized")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, identity{serial: serial, region: region, name: name})))
	})
}

func who(r *http.Request) identity { return r.Context().Value(ctxKey{}).(identity) }

func (g *Gateway) handleClaim(w http.ResponseWriter, r *http.Request) {
	id := who(r)
	if ok, _ := g.claimLimit.Allow(id.serial); !ok {
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var req workerapi.ClaimRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Max < 1 || req.Max > workerapi.MaxClaim {
		writeError(w, http.StatusBadRequest, "invalid_max")
		return
	}
	claimed, err := g.store.Claim(r.Context(), id.region, req.Max)
	if err != nil {
		g.log.Error("claim failed", "err", err, "region", id.region)
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	resp := workerapi.ClaimResponse{Jobs: make([]workerapi.Job, 0, len(claimed))}
	for _, c := range claimed {
		resp.Jobs = append(resp.Jobs, workerapi.Job{LeaseID: c.LeaseID, Type: c.Type, Target: c.Target, TimeoutS: c.TimeoutS, Config: c.Config, LeaseExpires: c.LeaseExpires})
	}
	writeJSON(w, http.StatusOK, resp)
}

func (g *Gateway) handleResult(w http.ResponseWriter, r *http.Request) {
	id := who(r)
	var req workerapi.ResultRequest
	if !decode(w, r, &req) {
		return
	}
	if _, err := g.store.Complete(r.Context(), id.region, req.LeaseID, req.Result); err != nil {
		switch {
		case errors.Is(err, jobs.ErrUnknownLease):
			writeError(w, http.StatusConflict, "unknown_lease")
		case strings.Contains(err.Error(), "error_class") || strings.Contains(err.Error(), "successful result"):
			writeError(w, http.StatusUnprocessableEntity, "invalid_result")
		default:
			g.log.Error("complete failed", "err", err, "region", id.region)
			writeError(w, http.StatusInternalServerError, "internal")
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (g *Gateway) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	id := who(r)
	var req workerapi.HeartbeatRequest
	if !decode(w, r, &req) {
		return
	}
	if len(req.Version) > 40 {
		writeError(w, http.StatusBadRequest, "invalid_version")
		return
	}
	if _, err := g.pool.Exec(r.Context(), `UPDATE workers SET last_seen_at = $2, version = $3 WHERE serial = $1`, id.serial, g.now(), req.Version); err != nil {
		g.log.Error("heartbeat failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// bodyLimit allows the larger browser-run report (with a failure screenshot) and keeps every other route small.
func bodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int64(maxBody)
		if r.URL.Path == workerapi.PathSyntheticResult {
			n = maxBrowserBody
		}
		r.Body = http.MaxBytesReader(w, r.Body, n)
		next.ServeHTTP(w, r)
	})
}

const maxBrowserBody = 1 << 20

func (g *Gateway) handleBrowserClaim(w http.ResponseWriter, r *http.Request) {
	if g.browser == nil {
		writeError(w, http.StatusNotFound, "not_enabled")
		return
	}
	id := who(r)
	if ok, _ := g.claimLimit.Allow(id.serial); !ok {
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var req workerapi.ClaimRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Max < 1 || req.Max > synthetic.MaxClaim {
		writeError(w, http.StatusBadRequest, "invalid_max")
		return
	}
	jobs, err := g.browser.Claim(r.Context(), id.region, req.Max)
	if err != nil {
		g.log.Error("browser claim failed", "err", err, "region", id.region)
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	if jobs == nil {
		jobs = []synthetic.Job{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func (g *Gateway) handleBrowserResult(w http.ResponseWriter, r *http.Request) {
	if g.browser == nil {
		writeError(w, http.StatusNotFound, "not_enabled")
		return
	}
	id := who(r)
	var req struct {
		LeaseID uuid.UUID         `json:"lease_id"`
		Result  psynthetic.Result `json:"result"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := g.browser.Complete(r.Context(), id.region, id.name, req.LeaseID, req.Result); err != nil {
		switch {
		case errors.Is(err, synthetic.ErrUnknownLease):
			writeError(w, http.StatusConflict, "unknown_lease")
		case errors.Is(err, synthetic.ErrBadResult):
			writeError(w, http.StatusUnprocessableEntity, "invalid_result")
		default:
			g.log.Error("browser complete failed", "err", err, "region", id.region)
			writeError(w, http.StatusInternalServerError, "internal")
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
