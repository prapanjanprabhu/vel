// Command worker is the stateless regional check worker. It has no database access and no secrets besides its
// own client certificate: it claims jobs from the API's mTLS gateway, runs them through the SSRF-safe check
// engine and reports results. Run one (or several) per region.
//
// Configuration (environment; every value may also be given as <NAME>_FILE):
//
//	VEL_GATEWAY_URL   https://gateway.internal:8443
//	VEL_WORKER_CERT   path to the worker certificate (PEM)
//	VEL_WORKER_KEY    path to the worker private key (PEM)
//	VEL_GATEWAY_CA    path to the CA that signed the gateway's server certificate
//	VEL_WORKER_CONCURRENCY   simultaneous checks (default 20)
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/vel-app/vel/pkg/buildinfo"
	"github.com/vel-app/vel/pkg/checks"
	"github.com/vel-app/vel/pkg/workerclient"
)

func env(name string) string { return os.Getenv(name) }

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

	var missing []string
	need := func(name string) string {
		v := env(name)
		if v == "" {
			missing = append(missing, name)
		}
		return v
	}
	url, cert, key, ca := need("VEL_GATEWAY_URL"), need("VEL_WORKER_CERT"), need("VEL_WORKER_KEY"), need("VEL_GATEWAY_CA")
	if len(missing) > 0 {
		log.Error("missing configuration", "vars", missing)
		os.Exit(2)
	}
	concurrency := 20
	if v := env("VEL_WORKER_CONCURRENCY"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			log.Error("VEL_WORKER_CONCURRENCY must be 1-500")
			os.Exit(2)
		}
		concurrency = n
	}

	client, err := workerclient.NewFromFiles(url, cert, key, ca)
	if err != nil {
		log.Error("cannot create gateway client", "err", err)
		os.Exit(1)
	}
	log.Info("worker started", "version", buildinfo.Version, "concurrency", concurrency)
	if err := workerclient.Loop(ctx, client, checks.NewRunner(), workerclient.Options{Concurrency: concurrency, Version: buildinfo.Version}, log); err != nil {
		log.Error("worker stopped with error", "err", err)
		os.Exit(1)
	}
	log.Info("worker stopped")
}
