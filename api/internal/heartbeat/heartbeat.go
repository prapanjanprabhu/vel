// Package heartbeat implements passive (cron-style) monitors. The monitored job calls
//
//	GET|POST /hb/<token>        success: the monitor is UP
//	GET|POST /hb/<token>/fail   the job reports its own failure: the monitor is DOWN
//
// and a sweep marks the monitor DOWN when no ping arrives within expected_every_s + grace_s. State changes go
// through monitorstate, so incidents and alerts treat them exactly like check-based changes.
//
// The ping endpoint is unauthenticated by design; the 256-bit token is the credential. It runs as the system
// role (the pinging job has no tenant context), stores only token hashes, and gives unknown tokens a uniform
// 404 with a penalty against the caller's rate limit so tokens cannot be probed.
package heartbeat

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/monitorstate"
	"github.com/vel-app/vel/api/internal/ratelimit"
	"github.com/vel-app/vel/pkg/httpsec"
)

const tokenLen = 43 // 32 random bytes, unpadded base64url

// Store implements pings and the overdue sweep.
type Store struct {
	pool *pgxpool.Pool // role vel_system
	now  func() time.Time
}

// NewStore creates a Store. pool must connect as vel_system.
func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool, now: time.Now} }

// SetClock replaces the time source (tests).
func (s *Store) SetClock(now func() time.Time) { s.now = now }

func validToken(t string) bool {
	if len(t) != tokenLen {
		return false
	}
	for _, r := range t {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

// Ping records a ping (or a self-reported failure). It reports whether the token exists.
func (s *Store) Ping(ctx context.Context, token string, fail bool) (bool, error) {
	if !validToken(token) {
		return false, nil
	}
	hash := sha256.Sum256([]byte(token))
	found := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var monitorID, tenantID uuid.UUID
		var paused bool
		err := tx.QueryRow(ctx, `SELECT h.monitor_id, h.tenant_id, m.paused FROM heartbeats h JOIN monitors m ON m.id = h.monitor_id WHERE h.token_hash = $1 FOR UPDATE OF h`, hash[:]).
			Scan(&monitorID, &tenantID, &paused)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		now := s.now()
		if _, err := tx.Exec(ctx, `UPDATE heartbeats SET last_ping_at = $2 WHERE monitor_id = $1`, monitorID, now); err != nil {
			return err
		}
		if paused {
			return nil
		}
		kind, next := "ping", "up"
		if fail {
			kind, next = "fail", "down"
		}
		prev, err := monitorstate.Lock(ctx, tx, tenantID, monitorID, now)
		if err != nil {
			return err
		}
		snap, _ := json.Marshal(map[string]any{"heartbeat": map[string]any{"kind": kind, "at": now}})
		_, err = monitorstate.Apply(ctx, tx, tenantID, monitorID, prev, next, now, snap)
		return err
	})
	return found, err
}

// Sweep marks heartbeat monitors DOWN when their ping is overdue. It returns how many it changed.
func (s *Store) Sweep(ctx context.Context) (int, error) {
	now := s.now()
	rows, err := s.pool.Query(ctx, `
		SELECT h.monitor_id, h.tenant_id, GREATEST(coalesce(h.last_ping_at, m.created_at), m.updated_at)
		  FROM heartbeats h
		  JOIN monitors m ON m.id = h.monitor_id AND NOT m.paused
		  JOIN tenants t ON t.id = h.tenant_id AND t.status = 'active'
		  LEFT JOIN monitor_state s ON s.monitor_id = h.monitor_id
		 WHERE GREATEST(coalesce(h.last_ping_at, m.created_at), m.updated_at) + make_interval(secs => h.expected_every_s + h.grace_s) < $1
		   AND coalesce(s.status, 'unknown') <> 'down'
		 LIMIT 200`, now)
	if err != nil {
		return 0, err
	}
	type overdue struct {
		monitor, tenant uuid.UUID
		since           time.Time
	}
	var due []overdue
	for rows.Next() {
		var o overdue
		if err := rows.Scan(&o.monitor, &o.tenant, &o.since); err != nil {
			rows.Close()
			return 0, err
		}
		due = append(due, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	changed := 0
	for _, o := range due {
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			prev, err := monitorstate.Lock(ctx, tx, o.tenant, o.monitor, now)
			if err != nil {
				return err
			}
			if prev == "down" {
				return nil // another sweeper got here first
			}
			snap, _ := json.Marshal(map[string]any{"heartbeat": map[string]any{"missed": true, "last_expected_after": o.since}})
			ok, err := monitorstate.Apply(ctx, tx, o.tenant, o.monitor, prev, "down", now, snap)
			if ok {
				changed++
			}
			return err
		})
		if err != nil {
			return changed, err
		}
	}
	return changed, nil
}

// Handler serves the public ping endpoints.
type Handler struct {
	store    *Store
	log      *slog.Logger
	trusted  []netip.Prefix
	perIP    *ratelimit.Limiter // all requests from one address
	perToken *ratelimit.Limiter // one token cannot be hammered
}

// NewHandler creates the handler; trusted lists the proxies whose X-Forwarded-For is believed.
func NewHandler(store *Store, trusted []netip.Prefix, log *slog.Logger) *Handler {
	return &Handler{
		store: store, log: log, trusted: trusted,
		perIP:    ratelimit.New(20, 100, 100_000),
		perToken: ratelimit.New(2, 10, 100_000),
	}
}

// missPenalty is how many extra rate-limit tokens an unknown token costs its caller.
const missPenalty = 9

// Routes registers the ping routes.
func (h *Handler) Routes(mux *http.ServeMux) {
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		mux.Handle(m+" /hb/{token}", h.wrap(false))
		mux.Handle(m+" /hb/{token}/fail", h.wrap(true))
	}
}

func (h *Handler) wrap(fail bool) http.Handler {
	return httpsec.Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := auth.ClientIP(r, h.trusted)
		if ok, _ := h.perIP.Allow(ip); !ok {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		token := r.PathValue("token")
		if ok, _ := h.perToken.Allow(token); !ok {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		found, err := h.store.Ping(r.Context(), token, fail)
		switch {
		case err != nil:
			h.log.Error("heartbeat ping failed", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
		case !found:
			for i := 0; i < missPenalty; i++ {
				h.perIP.Allow(ip)
			}
			http.Error(w, "not found", http.StatusNotFound)
		default:
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("ok\n"))
		}
	}),
		httpsec.SecureHeaders(httpsec.APIContentSecurityPolicy),
		httpsec.NoStore(),
		httpsec.MaxBody(4096),
	)
}
