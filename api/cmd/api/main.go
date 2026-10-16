// Command api is the Vel modular-monolith API.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/config"
	"github.com/vel-app/vel/pkg/buildinfo"
	"github.com/vel-app/vel/pkg/httpsec"
)

const maxRequestBody = 1 << 20 // 1 MiB default; specific routes may lower it.

// newHandler assembles the HTTP surface. authServer may be nil (health-only, used by tests).
func newHandler(authServer *auth.Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": buildinfo.Version})
	})
	// /readyz gains a database ping when the pool is wired in main.
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})
	if authServer != nil {
		authServer.Routes(mux)
	}
	return httpsec.Chain(mux,
		httpsec.SecureHeaders(httpsec.APIContentSecurityPolicy),
		httpsec.NoStore(),
		httpsec.MaxBody(maxRequestBody),
	)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(buildinfo.Version)
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.LoadAPI(config.OSEnv())
	if err != nil {
		log.Error("invalid configuration", "err", err)
		os.Exit(2)
	}
	pool, err := pgxpool.New(ctx, cfg.DSN)
	if err != nil {
		log.Error("database pool", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	svc, err := auth.NewService(cfg.Auth, pool, cfg.Keyring, log)
	if err != nil {
		log.Error("auth service", "err", err)
		os.Exit(1)
	}

	handler := newHandler(auth.NewServer(svc, log))
	if err := httpsec.Serve(ctx, httpsec.NewServer(cfg.Addr, handler), log); err != nil {
		log.Error("server failed", "err", err)
		os.Exit(1)
	}
}
