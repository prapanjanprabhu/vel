// Command api is the Vel modular-monolith API. In Step 2 it only serves
// health endpoints; modules are added in later steps.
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

	"github.com/vel-app/vel/pkg/buildinfo"
	"github.com/vel-app/vel/pkg/httpsec"
)

const maxRequestBody = 1 << 20 // 1 MiB default; specific routes may lower it.

func newHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": buildinfo.Version})
	})
	// /readyz gains a database check in Step 3.
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})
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
	addr := os.Getenv("VEL_API_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := httpsec.Serve(ctx, httpsec.NewServer(addr, newHandler()), log); err != nil {
		log.Error("server failed", "err", err)
		os.Exit(1)
	}
}
