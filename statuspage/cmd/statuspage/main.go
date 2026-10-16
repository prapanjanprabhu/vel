// Command statuspage is the separate, read-only public status page service.
// Step 2 serves health only; rendering arrives in Step 11.
package main

import (
	"context"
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

func newHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	// Status pages never read request bodies.
	return httpsec.Chain(mux,
		httpsec.SecureHeaders(httpsec.APIContentSecurityPolicy),
		httpsec.MaxBody(0),
	)
}

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(buildinfo.Version)
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	addr := os.Getenv("VEL_STATUSPAGE_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8081"
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := httpsec.Serve(ctx, httpsec.NewServer(addr, newHandler()), log); err != nil {
		log.Error("server failed", "err", err)
		os.Exit(1)
	}
}
