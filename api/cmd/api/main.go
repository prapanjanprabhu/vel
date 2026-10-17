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
	"sync"
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/config"
	"github.com/vel-app/vel/api/internal/gateway"
	"github.com/vel-app/vel/api/internal/jobs"
	"github.com/vel-app/vel/api/internal/monitors"
	"github.com/vel-app/vel/api/internal/scheduler"
	"github.com/vel-app/vel/pkg/buildinfo"
	"github.com/vel-app/vel/pkg/httpsec"
	"github.com/vel-app/vel/pkg/safenet"
)

const maxRequestBody = 1 << 20 // 1 MiB default; specific routes may lower it.

// newHandler assembles the HTTP surface; each register func mounts one module's routes (none in health-only tests).
func newHandler(register ...func(*http.ServeMux)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": buildinfo.Version})
	})
	// /readyz gains a database ping when the pool is wired in main.
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})
	for _, r := range register {
		r(mux)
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

	authServer := auth.NewServer(svc, log)
	monitorHandler := monitors.NewHandler(monitors.NewService(pool, safenet.NewDialer()), authServer)
	handler := newHandler(authServer.Routes, monitorHandler.Routes)

	errs := make(chan error, 2)
	var wg sync.WaitGroup
	serve := func(name string, f func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f(); err != nil {
				errs <- fmt.Errorf("%s: %w", name, err)
				stop()
			}
		}()
	}

	if cfg.SchedulerEnabled() {
		sysPool, err := pgxpool.New(ctx, cfg.SystemDSN)
		if err != nil {
			log.Error("system database pool", "err", err)
			os.Exit(1)
		}
		defer sysPool.Close()
		store := jobs.NewStore(sysPool)
		go scheduler.New(store, log).Run(ctx)

		reloader, err := gateway.NewCertReloader(cfg.GatewayCert, cfg.GatewayKey)
		if err != nil {
			log.Error("gateway certificate", "err", err)
			os.Exit(1)
		}
		clientCAs, err := gateway.LoadClientCAs(cfg.GatewayClientCA)
		if err != nil {
			log.Error("gateway client CA", "err", err)
			os.Exit(1)
		}
		gwSrv := httpsec.NewServer(cfg.GatewayAddr, gateway.New(store, sysPool, log).Handler())
		gwSrv.TLSConfig = gateway.TLSConfig(reloader.GetCertificate, clientCAs)
		serve("gateway", func() error { return httpsec.ServeTLS(ctx, gwSrv, log) })
	} else {
		log.Warn("VEL_SYSTEM_DSN not set: scheduler and worker gateway are disabled")
	}

	serve("api", func() error { return httpsec.Serve(ctx, httpsec.NewServer(cfg.Addr, handler), log) })
	wg.Wait()
	close(errs)
	var failed bool
	for err := range errs {
		log.Error("server failed", "err", err)
		failed = true
	}
	if failed {
		os.Exit(1)
	}
}
