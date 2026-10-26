// Package httpsec holds HTTP hardening shared by every Vel service:
// secure response headers, request body limits, and a server with sane
// timeouts and graceful shutdown.
package httpsec

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"
)

// Middleware wraps an http.Handler.
type Middleware func(http.Handler) http.Handler

// APIContentSecurityPolicy is the CSP for JSON-only services: nothing may load.
const APIContentSecurityPolicy = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// Chain applies middlewares so that the first one listed is the outermost.
func Chain(h http.Handler, mws ...Middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

// SecureHeaders sets the mandatory security headers on every response.
// csp is the Content-Security-Policy value for this service.
func SecureHeaders(csp string) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Security-Policy", csp)
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
			h.Set("Cross-Origin-Resource-Policy", "same-origin")
			h.Set("Cross-Origin-Opener-Policy", "same-origin")
			h.Set("Cross-Origin-Embedder-Policy", "require-corp")
			h.Set("X-Frame-Options", "DENY")
			next.ServeHTTP(w, r)
		})
	}
}

// NoStore marks responses as uncacheable (authenticated API responses).
func NoStore() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			next.ServeHTTP(w, r)
		})
	}
}

// MaxBody caps the request body at n bytes; reads beyond it fail and the
// server answers 413 when handlers use the body.
func MaxBody(n int64) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, n)
			next.ServeHTTP(w, r)
		})
	}
}

// NewServer returns an http.Server with timeouts that blunt slowloris and
// oversized-header attacks.
func NewServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

// Serve runs srv (plain HTTP) until ctx is cancelled, then shuts down gracefully.
func Serve(ctx context.Context, srv *http.Server, log *slog.Logger) error {
	return serve(ctx, srv, log, srv.ListenAndServe)
}

// ServeTLS runs srv with the certificates and client-auth policy already present in srv.TLSConfig.
func ServeTLS(ctx context.Context, srv *http.Server, log *slog.Logger) error {
	return serve(ctx, srv, log, func() error { return srv.ListenAndServeTLS("", "") })
}

func serve(ctx context.Context, srv *http.Server, log *slog.Logger, listen func() error) error {
	errCh := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", srv.Addr, "tls", srv.TLSConfig != nil)
		errCh <- listen()
	}()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}
