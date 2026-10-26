// Command api is the Vel modular-monolith API.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/alerting"
	"github.com/vel-app/vel/api/internal/alerting/send"
	"github.com/vel-app/vel/api/internal/audit"
	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/billing"
	"github.com/vel-app/vel/api/internal/config"
	"github.com/vel-app/vel/api/internal/escalation"
	"github.com/vel-app/vel/api/internal/gateway"
	"github.com/vel-app/vel/api/internal/heartbeat"
	"github.com/vel-app/vel/api/internal/httpapi"
	"github.com/vel-app/vel/api/internal/incidents"
	"github.com/vel-app/vel/api/internal/insights"
	"github.com/vel-app/vel/api/internal/jobs"
	"github.com/vel-app/vel/api/internal/links"
	"github.com/vel-app/vel/api/internal/maintenance"
	"github.com/vel-app/vel/api/internal/metrics"
	"github.com/vel-app/vel/api/internal/monitors"
	"github.com/vel-app/vel/api/internal/oncall"
	"github.com/vel-app/vel/api/internal/postmortem"
	"github.com/vel-app/vel/api/internal/rollup"
	"github.com/vel-app/vel/api/internal/scheduler"
	"github.com/vel-app/vel/api/internal/security"
	"github.com/vel-app/vel/api/internal/statuspages"
	"github.com/vel-app/vel/api/internal/synthetic"
	"github.com/vel-app/vel/api/internal/tenantlife"
	"github.com/vel-app/vel/pkg/auditlog"
	"github.com/vel-app/vel/pkg/buildinfo"
	"github.com/vel-app/vel/pkg/httpsec"
	"github.com/vel-app/vel/pkg/safenet"
	"github.com/vel-app/vel/pkg/watch"
)

// reservedHosts lists hostnames customers may not claim as custom domains: the app itself and the shared status host.
func reservedHosts(baseOrigin, statusHost string) []string {
	var out []string
	if u, err := url.Parse(baseOrigin); err == nil && u.Hostname() != "" {
		out = append(out, u.Hostname())
	}
	if statusHost != "" {
		out = append(out, statusHost)
	}
	return out
}

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	healthcheck := flag.Bool("healthcheck", false, "probe /healthz on the local listener and exit 0 when healthy (container health check)")
	flag.Parse()
	if *healthcheck {
		os.Exit(httpsec.ProbeExit(os.Getenv("VEL_API_ADDR"), "127.0.0.1:8080", "/healthz"))
	}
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
	incidentHandler := incidents.NewHandler(incidents.NewService(pool), authServer)
	maintenanceHandler := maintenance.NewHandler(maintenance.NewService(pool), authServer)
	var mailer *send.EmailSender
	if cfg.SMTP != nil {
		if mailer, err = send.NewEmailSender(*cfg.SMTP); err != nil {
			log.Error("smtp configuration", "err", err)
			os.Exit(2)
		}
	}
	if mailer != nil {
		svc.SetMailer(mailer) // password-reset links and change notices
	} else {
		log.Warn("SMTP not configured: password-reset e-mails cannot be sent")
	}
	alertHandler := alerting.NewHandler(alerting.NewService(pool, cfg.Keyring, mailer != nil), authServer)
	oncallHandler := oncall.NewHandler(oncall.NewService(pool), authServer)
	escalationHandler := escalation.NewHandler(escalation.NewService(pool), authServer)
	postmortemHandler := postmortem.NewHandler(postmortem.NewService(pool), authServer)
	statusPages := statuspages.NewService(pool)
	statusPages.SetReservedHosts(reservedHosts(cfg.Auth.BaseOrigin, cfg.StatusPageHost)...)
	statusPageHandler := statuspages.NewHandler(statusPages, authServer)
	watchClient := watch.NewClient(safenet.NewDialer(), cfg.SecurityCTAPI, cfg.SecurityRDAPBootstrap)
	securitySvc := security.NewService(pool, watchClient)
	securitySvc.SetReservedHosts(reservedHosts(cfg.Auth.BaseOrigin, cfg.StatusPageHost)...)
	securityHandler := security.NewHandler(securitySvc, authServer)
	syntheticHandler := synthetic.NewHandler(synthetic.NewService(pool, cfg.Keyring), authServer)
	var billingSessions billing.Sessions
	if cfg.BillingSecretKey != "" && len(cfg.BillingPrices) > 0 {
		billingSessions = billing.NewStripeClient(cfg.BillingAPI, cfg.BillingSecretKey)
	}
	tenantHandler := tenantlife.NewHandler(tenantlife.NewService(pool, svc.Fresh), authServer)
	insightsHandler := insights.NewHandler(insights.NewService(pool), authServer)
	billingHandler := billing.NewHandler(billing.NewService(pool, billingSessions, cfg.BillingPrices, cfg.Auth.BaseOrigin), authServer)
	routes := []func(*http.ServeMux){authServer.Routes, monitorHandler.Routes, incidentHandler.Routes, maintenanceHandler.Routes, alertHandler.Routes,
		oncallHandler.Routes, escalationHandler.Routes, postmortemHandler.Routes, statusPageHandler.Routes, securityHandler.Routes, syntheticHandler.Routes, billingHandler.Routes, insightsHandler.Routes, tenantHandler.Routes,
		audit.NewHandler(audit.NewService(pool), authServer, pool, cfg.Auth.TrustedProxies).Routes}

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
		hb := heartbeat.NewStore(sysPool)
		processor := incidents.NewProcessor(sysPool, log)
		dispatcher := alerting.NewDispatcher(sysPool, cfg.Keyring, &send.Dispatch{HTTP: send.NewHTTPSender(safenet.NewDialer()), Email: mailer}, cfg.Auth.BaseOrigin, log)
		engine := escalation.NewEngine(sysPool, log)
		rollups := rollup.NewService(sysPool)
		batcher := audit.NewBatcher(sysPool, log)
		if len(cfg.AuditCalendars) > 0 {
			ots := safenet.NewHTTPClient(safenet.ClientOptions{Dialer: safenet.NewDialer()})
			batcher.Calendar = &auditlog.Calendar{HTTP: ots, URLs: cfg.AuditCalendars}
			if cfg.AuditBitcoinAPI != "off" {
				batcher.Blocks = &auditlog.Blockstream{HTTP: ots, BaseURL: cfg.AuditBitcoinAPI}
			}
		} else {
			log.Warn("VEL_AUDIT_CALENDARS not set: audit batches are built but not anchored in Bitcoin")
		}
		domainCheck := statuspages.NewRechecker(sysPool, nil, log)
		scanner := security.NewScanner(sysPool, watchClient, log)
		browserQueue := synthetic.NewQueue(sysPool, cfg.Keyring)
		purger := tenantlife.NewPurger(sysPool, log)
		billingProc := billing.NewProcessor(sysPool, cfg.BillingWebhookSecrets, cfg.BillingPrices, log)
		if len(cfg.BillingWebhookSecrets) > 0 {
			routes = append(routes, billing.NewWebhookHandler(billingProc, cfg.Auth.TrustedProxies, log).Routes)
		} else {
			log.Info("VEL_STRIPE_WEBHOOK_SECRETS not set: billing webhooks are disabled and plans are managed by the operator")
		}
		digester := security.NewDigester(sysPool, log)
		signer, err := links.NewSigner(cfg.LinkKey, cfg.LinkKeyPrevious...)
		if err != nil {
			log.Error("link signing key", "err", err)
			os.Exit(2)
		}
		linkSvc := links.NewService(sysPool, signer, incidents.NewService(sysPool))
		dispatcher.SetLinks(linkSvc)
		routes = append(routes, heartbeat.NewHandler(hb, cfg.Auth.TrustedProxies, log).Routes, links.NewHandler(linkSvc, cfg.Auth.TrustedProxies, log).Routes)
		go scheduler.New(store, log,
			scheduler.Task{Name: "heartbeat-sweep", Every: 10 * time.Second, Run: func(ctx context.Context) error { _, err := hb.Sweep(ctx); return err }},
			scheduler.Task{Name: "rollup", Every: time.Minute, Run: func(ctx context.Context) error { _, err := rollups.Run(ctx); return err }},
			scheduler.Task{Name: "domain-recheck", Every: time.Hour, Run: func(ctx context.Context) error { _, _, err := domainCheck.Run(ctx, 50); return err }},
			scheduler.Task{Name: "audit-batches", Every: 5 * time.Minute, Run: func(ctx context.Context) error {
				st, err := batcher.Run(ctx)
				if st.Built+st.Stamped+st.Anchored > 0 {
					log.Info("audit batches processed", "built", st.Built, "stamped", st.Stamped, "upgraded", st.Upgraded, "anchored", st.Anchored)
				}
				return err
			}},
			scheduler.Task{Name: "tenant-purge", Every: 10 * time.Minute, Run: func(ctx context.Context) error { _, err := purger.Run(ctx); return err }},
			scheduler.Task{Name: "billing-reconcile", Every: 10 * time.Minute, Run: func(ctx context.Context) error {
				if _, err := billingProc.Reconcile(ctx); err != nil {
					return err
				}
				_, err := billingProc.Prune(ctx)
				return err
			}},
			scheduler.Task{Name: "synthetic-schedule", Every: 30 * time.Second, Run: func(ctx context.Context) error { _, err := browserQueue.Schedule(ctx); return err }},
			scheduler.Task{Name: "synthetic-prune", Every: 10 * time.Minute, Run: func(ctx context.Context) error { _, err := browserQueue.Prune(ctx); return err }},
			scheduler.Task{Name: "security-scan", Every: time.Minute, Run: func(ctx context.Context) error { _, err := scanner.RunDue(ctx, 20); return err }},
			scheduler.Task{Name: "security-digest", Every: time.Hour, Run: func(ctx context.Context) error {
				if _, err := digester.Run(ctx); err != nil {
					return err
				}
				_, err := scanner.Prune(ctx)
				return err
			}},
			scheduler.Task{Name: "security-fanout", Every: 5 * time.Second, Run: func(ctx context.Context) error {
				if _, err := dispatcher.FanoutSecurity(ctx); err != nil {
					return err
				}
				_, err := dispatcher.FanoutDigests(ctx)
				return err
			}},
			scheduler.Task{Name: "escalation", Every: 5 * time.Second, Run: func(ctx context.Context) error { _, err := engine.Run(ctx); return err }},
			scheduler.Task{Name: "alert-fanout", Every: 2 * time.Second, Run: func(ctx context.Context) error { _, err := dispatcher.Fanout(ctx); return err }},
			scheduler.Task{Name: "alert-deliver", Every: 2 * time.Second, Run: func(ctx context.Context) error { _, _, _, err := dispatcher.Deliver(ctx); return err }},
			scheduler.Task{Name: "incidents", Every: 5 * time.Second, Run: func(ctx context.Context) error {
				st, err := processor.Run(ctx)
				if st.Opened+st.Resolved+st.Swept > 0 {
					log.Info("incidents processed", "opened", st.Opened, "resolved", st.Resolved, "swept", st.Swept, "suppressed", st.Suppressed)
				}
				return err
			}},
		).Run(ctx)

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
		gw := gateway.New(store, sysPool, log)
		gw.SetBrowserQueue(browserQueue)
		gwSrv := httpsec.NewServer(cfg.GatewayAddr, gw.Handler())
		gwSrv.TLSConfig = gateway.TLSConfig(reloader.GetCertificate, clientCAs)
		serve("gateway", func() error { return httpsec.ServeTLS(ctx, gwSrv, log) })
	} else {
		log.Warn("VEL_SYSTEM_DSN not set: scheduler and worker gateway are disabled")
	}

	var reg *metrics.Registry
	if cfg.MetricsAddr != "" {
		reg = metrics.New(buildinfo.Version)
		reg.AddGauges(func() map[string]float64 {
			st := pool.Stat()
			return map[string]float64{
				"vel_db_pool_acquired_conns": float64(st.AcquiredConns()),
				"vel_db_pool_idle_conns":     float64(st.IdleConns()),
				"vel_db_pool_max_conns":      float64(st.MaxConns()),
			}
		})
		serve("metrics", func() error { return httpsec.Serve(ctx, httpsec.NewServer(cfg.MetricsAddr, reg.Handler()), log) })
	}
	handler := httpapi.New(func(ctx context.Context) error { return pool.Ping(ctx) }, reg, routes...) // after the scheduler block, which may add the public heartbeat routes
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
