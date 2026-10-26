// Package httpapi builds the API's outermost HTTP layer: health endpoints and the middleware every response passes
// through (security headers, no-store, request body limit). Production and the test harness both use it, so a test
// that calls the harness sees exactly the headers and limits a real client sees.
package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/vel-app/vel/api/internal/metrics"
	"github.com/vel-app/vel/pkg/buildinfo"
	"github.com/vel-app/vel/pkg/httpsec"
)

// MaxRequestBody is the default request body limit (1 MiB); specific routes may lower it.
const MaxRequestBody = 1 << 20

// Wrap applies the response hardening that every API route gets.
func Wrap(h http.Handler) http.Handler {
	return httpsec.Chain(h,
		httpsec.SecureHeaders(httpsec.APIContentSecurityPolicy),
		httpsec.NoStore(),
		httpsec.MaxBody(MaxRequestBody),
	)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// New assembles the HTTP surface: /healthz (the process is up), /readyz (it can serve: ready, when set, must succeed
// within two seconds) and the modules' routes. A failing readiness check answers 503 with no detail.
// reg, when not nil, records request counts and latencies per route pattern.
func New(ready func(context.Context) error, reg *metrics.Registry, register ...func(*http.ServeMux)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": buildinfo.Version})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if ready != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			if err := ready(ctx); err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})
	for _, r := range register {
		r(mux)
	}
	if reg != nil {
		return Wrap(reg.Middleware(mux)) // innermost, so it sees the pattern the mux matched
	}
	return Wrap(mux)
}
