// Command statuspage is the separate, read-only public status page service. It connects to the database as the
// role vel_statuspage (column-level SELECT on public data, no writes anywhere), holds no secrets other than that
// DSN, sets no cookies and runs no scripts.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/pkg/buildinfo"
	"github.com/vel-app/vel/pkg/httpsec"
	"github.com/vel-app/vel/statuspage/internal/site"
)

// settings come from the environment; every value also accepts <NAME>_FILE (Docker/Compose secrets).
type settings struct {
	DSN            string
	SharedHost     string
	Addr           string
	AskAddr        string
	TrustedProxies []netip.Prefix
}

func lookup(env func(string) string, name string) (string, error) {
	if path := env(name + "_FILE"); path != "" {
		b, err := os.ReadFile(path) // #nosec G304 G703 -- operator-supplied secret file path
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return strings.TrimSpace(env(name)), nil
}

func loadSettings(env func(string) string) (settings, error) {
	var s settings
	var err error
	if s.DSN, err = lookup(env, "VEL_STATUSPAGE_DSN"); err != nil {
		return s, err
	}
	if s.DSN == "" {
		return s, errors.New("VEL_STATUSPAGE_DSN is required (connect as role vel_statuspage)")
	}
	s.SharedHost = strings.ToLower(strings.TrimSpace(env("VEL_STATUSPAGE_HOST")))
	if s.SharedHost == "" {
		return s, errors.New("VEL_STATUSPAGE_HOST is required (the shared host, for example status.example.com)")
	}
	s.Addr = env("VEL_STATUSPAGE_ADDR")
	if s.Addr == "" {
		s.Addr = "127.0.0.1:8081"
	}
	s.AskAddr = env("VEL_STATUSPAGE_ASK_ADDR")
	if s.AskAddr == "" {
		s.AskAddr = "127.0.0.1:8082"
	}
	for _, c := range strings.Split(env("VEL_TRUSTED_PROXIES"), ",") {
		if c = strings.TrimSpace(c); c == "" {
			continue
		}
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return s, fmt.Errorf("VEL_TRUSTED_PROXIES: %w", err)
		}
		s.TrustedProxies = append(s.TrustedProxies, p)
	}
	return s, nil
}

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	healthcheck := flag.Bool("healthcheck", false, "probe /healthz on the local listener and exit 0 when healthy (container health check)")
	flag.Parse()
	if *healthcheck {
		os.Exit(httpsec.ProbeExit(os.Getenv("VEL_STATUSPAGE_ADDR"), "127.0.0.1:8081", "/healthz"))
	}
	if *showVersion {
		fmt.Println(buildinfo.Version)
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := loadSettings(os.Getenv)
	if err != nil {
		log.Error("invalid configuration", "err", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, cfg.DSN)
	if err != nil {
		log.Error("database pool", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	srv := site.NewServer(site.NewStore(pool), site.Config{SharedHost: cfg.SharedHost, TrustedProxies: cfg.TrustedProxies, Log: log})
	public := httpsec.NewServer(cfg.Addr, srv.Handler())
	ask := httpsec.NewServer(cfg.AskAddr, srv.AskHandler())

	errs := make(chan error, 2)
	var wg sync.WaitGroup
	run := func(name string, s *http.Server) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := httpsec.Serve(ctx, s, log); err != nil {
				errs <- fmt.Errorf("%s: %w", name, err)
				stop()
			}
		}()
	}
	run("public", public)
	run("tls-ask", ask)
	wg.Wait()
	close(errs)
	failed := false
	for err := range errs {
		log.Error("server failed", "err", err)
		failed = true
	}
	if failed {
		os.Exit(1)
	}
}
