package gateway_test

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/dbtest"
	"github.com/vel-app/vel/api/internal/gateway"
	"github.com/vel-app/vel/api/internal/jobs"
	"github.com/vel-app/vel/api/internal/pki"
	"github.com/vel-app/vel/pkg/checks"
	"github.com/vel-app/vel/pkg/workerclient"
)

var ctx = context.Background()

type fixture struct {
	t      *testing.T
	env    *dbtest.Env
	ca     *pki.CA
	srv    *httptest.Server
	gw     *gateway.Gateway
	store  *jobs.Store
	tenant uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	env := dbtest.New(t)
	ca, err := pki.NewCA("test CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err := ca.IssueServer([]string{"localhost"}, []string{"127.0.0.1"}, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(serverCert.CertPEM, serverCert.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	store := jobs.NewStore(env.System)
	gw := gateway.New(store, env.System, slog.New(slog.DiscardHandler))
	gw.SetCacheTTL(0)

	srv := httptest.NewUnstartedServer(gw.Handler())
	srv.TLS = gateway.TLSConfig(nil, ca.Pool())
	// httptest's clients dial an IP (no SNI), for which crypto/tls prefers Certificates over GetCertificate.
	srv.TLS.Certificates = []tls.Certificate{pair}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	f := &fixture{t: t, env: env, ca: ca, srv: srv, gw: gw, store: store, tenant: uuid.Must(uuid.NewV7())}
	f.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'T', 'tenant-one')`, f.tenant)
	return f
}

func (f *fixture) enqueue() {
	f.t.Helper()
	if _, err := f.store.Enqueue(ctx, 10); err != nil {
		f.t.Fatalf("enqueue: %v", err)
	}
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.env.Admin.Exec(ctx, sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

func (f *fixture) monitor(regions ...string) uuid.UUID {
	f.t.Helper()
	id := uuid.Must(uuid.NewV7())
	f.exec(`INSERT INTO monitors (id, tenant_id, name, type, target, interval_s, timeout_s, config, regions, next_run_at)
		VALUES ($1, $2, 'm', 'tcp', 'example.test:443', 60, 10, '{}', $3, $4)`, id, f.tenant, regions, time.Now().Add(-time.Minute))
	return id
}

// worker issues a certificate and, if register is set, records its serial in the workers table.
func (f *fixture) worker(region, name string, register bool) *pki.Issued {
	f.t.Helper()
	iss, err := f.ca.IssueWorker(region, name, time.Hour, time.Now())
	if err != nil {
		f.t.Fatal(err)
	}
	if register {
		f.exec(`INSERT INTO workers (serial, region, name) VALUES ($1, $2, $3)`, iss.Serial, region, name)
	}
	return iss
}

func (f *fixture) clientFor(iss *pki.Issued, mutate func(*tls.Config)) *workerclient.Client {
	f.t.Helper()
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: f.ca.Pool()}
	if iss != nil {
		pair, err := tls.X509KeyPair(iss.CertPEM, iss.KeyPEM)
		if err != nil {
			f.t.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	if mutate != nil {
		mutate(cfg)
	}
	c, err := workerclient.NewClient(f.srv.URL, cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

func status(err error) int {
	var se *workerclient.StatusError
	if errors.As(err, &se) {
		return se.Status
	}
	return 0
}

func TestClaimAndReportOverMutualTLS(t *testing.T) {
	f := newFixture(t)
	m := f.monitor("eu", "us")
	if _, err := f.store.Enqueue(ctx, 10); err != nil {
		t.Fatal(err)
	}
	c := f.clientFor(f.worker("eu", "eu-1", true), nil)

	got, err := c.Claim(ctx, 5)
	if err != nil || len(got) != 1 {
		t.Fatalf("claim: %v %v", got, err)
	}
	j := got[0]
	if j.Type != checks.TCP || j.Target != "example.test:443" || j.TimeoutS != 10 {
		t.Fatalf("job: %+v", j)
	}
	if err := c.Report(ctx, j.LeaseID, checks.Result{OK: true, LatencyMS: 12}); err != nil {
		t.Fatalf("report: %v", err)
	}
	var n int
	if err := f.env.Admin.QueryRow(ctx, `SELECT count(*) FROM check_results WHERE monitor_id = $1 AND region = 'eu' AND ok`, m).Scan(&n); err != nil || n != 1 {
		t.Fatalf("result not stored: %d %v", n, err)
	}
	if err := c.Heartbeat(ctx, "1.2.3"); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	var version string
	if err := f.env.Admin.QueryRow(ctx, `SELECT version FROM workers WHERE name = 'eu-1'`).Scan(&version); err != nil || version != "1.2.3" {
		t.Fatalf("heartbeat not recorded: %q %v", version, err)
	}
}

func TestHandshakeRefusesBadClientCertificates(t *testing.T) {
	f := newFixture(t)
	f.monitor("eu", "us")
	f.enqueue()

	// No client certificate at all.
	if _, err := f.clientFor(nil, nil).Claim(ctx, 1); err == nil || status(err) != 0 {
		t.Fatalf("anonymous client got through the handshake: %v", err)
	}
	// Certificate from a different CA.
	other, _ := pki.NewCA("rogue", time.Now())
	rogue, _ := other.IssueWorker("eu", "rogue", time.Hour, time.Now())
	if _, err := f.clientFor(rogue, nil).Claim(ctx, 1); err == nil || status(err) != 0 {
		t.Fatalf("foreign-CA client got through: %v", err)
	}
	// Expired certificate (valid CA, not registered needed: the handshake itself must fail).
	expired, _ := f.ca.IssueWorker("eu", "old", time.Hour, time.Now().Add(-48*time.Hour))
	f.exec(`INSERT INTO workers (serial, region, name) VALUES ($1, 'eu', 'old')`, expired.Serial)
	if _, err := f.clientFor(expired, nil).Claim(ctx, 1); err == nil || status(err) != 0 {
		t.Fatalf("expired certificate accepted: %v", err)
	}
	// A server certificate used as a client certificate (wrong extended key usage).
	srvCert, _ := f.ca.IssueServer([]string{"x.example.test"}, nil, time.Hour, time.Now())
	if _, err := f.clientFor(srvCert, nil).Claim(ctx, 1); err == nil || status(err) != 0 {
		t.Fatalf("server certificate accepted as a client certificate: %v", err)
	}
}

func TestTLS12ClientsAndUntrustedServersAreRefused(t *testing.T) {
	f := newFixture(t)
	iss := f.worker("eu", "eu-1", true)
	old := f.clientFor(iss, func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 })
	if _, err := old.Claim(ctx, 1); err == nil {
		t.Fatal("TLS 1.2 connection accepted")
	}
	other, _ := pki.NewCA("someone else", time.Now())
	wrongRoots := f.clientFor(iss, func(c *tls.Config) { c.RootCAs = other.Pool() })
	if _, err := wrongRoots.Claim(ctx, 1); err == nil {
		t.Fatal("worker trusted a gateway certificate from an unknown CA")
	}
}

func TestRegistryGatesAccess(t *testing.T) {
	f := newFixture(t)
	f.monitor("eu", "us")
	f.enqueue()

	// Chains to the CA but was never registered.
	unreg := f.clientFor(f.worker("eu", "ghost", false), nil)
	if _, err := unreg.Claim(ctx, 1); status(err) != 403 {
		t.Fatalf("unregistered worker: %v", err)
	}

	// Registered, then revoked: refused immediately (cache disabled in tests).
	iss := f.worker("eu", "eu-1", true)
	c := f.clientFor(iss, nil)
	if _, err := c.Claim(ctx, 1); err != nil {
		t.Fatalf("registered worker: %v", err)
	}
	f.exec(`UPDATE workers SET revoked_at = now() WHERE serial = $1`, iss.Serial)
	if _, err := c.Claim(ctx, 1); status(err) != 403 {
		t.Fatalf("revoked worker: %v", err)
	}

	// The registry row must agree with the certificate's identity.
	liar := f.worker("eu", "eu-2", false)
	f.exec(`INSERT INTO workers (serial, region, name) VALUES ($1, 'us', 'eu-2')`, liar.Serial)
	if _, err := f.clientFor(liar, nil).Claim(ctx, 1); status(err) != 403 {
		t.Fatalf("region mismatch between certificate and registry: %v", err)
	}
}

func TestRegionComesFromTheCertificateOnly(t *testing.T) {
	f := newFixture(t)
	f.monitor("eu", "us", "in")
	f.enqueue()
	eu := f.clientFor(f.worker("eu", "eu-1", true), nil)
	us := f.clientFor(f.worker("us", "us-1", true), nil)

	euJobs, err := eu.Claim(ctx, 10)
	if err != nil || len(euJobs) != 1 {
		t.Fatalf("eu: %v %v", euJobs, err)
	}
	var region string
	if err := f.env.Admin.QueryRow(ctx, `SELECT region FROM jobs WHERE lease_id = $1`, euJobs[0].LeaseID).Scan(&region); err != nil || region != "eu" {
		t.Fatalf("eu worker leased a %q job (%v)", region, err)
	}
	// The us worker cannot answer the eu worker's lease.
	if err := us.Report(ctx, euJobs[0].LeaseID, checks.Result{OK: true}); status(err) != 409 {
		t.Fatalf("cross-region lease answer: %v", err)
	}
	if err := eu.Report(ctx, euJobs[0].LeaseID, checks.Result{OK: true}); err != nil {
		t.Fatalf("owner answer: %v", err)
	}
	if err := eu.Report(ctx, euJobs[0].LeaseID, checks.Result{OK: true}); status(err) != 409 {
		t.Fatalf("lease replay: %v", err)
	}
	if err := eu.Report(ctx, uuid.New(), checks.Result{OK: true}); status(err) != 409 {
		t.Fatalf("unknown lease: %v", err)
	}
	// Each region only ever sees its own job.
	usJobs, _ := us.Claim(ctx, 10)
	if len(usJobs) != 1 {
		t.Fatalf("us jobs: %v", usJobs)
	}
}

func TestRequestValidation(t *testing.T) {
	f := newFixture(t)
	f.monitor("eu", "us")
	f.enqueue()
	c := f.clientFor(f.worker("eu", "eu-1", true), nil)

	for _, max := range []int{0, -1, 51, 100000} {
		if _, err := c.Claim(ctx, max); status(err) != 400 {
			t.Errorf("claim max=%d: %v", max, err)
		}
	}
	jobsGot, err := c.Claim(ctx, 1)
	if err != nil || len(jobsGot) != 1 {
		t.Fatalf("claim: %v %v", jobsGot, err)
	}
	if err := c.Report(ctx, jobsGot[0].LeaseID, checks.Result{ErrorClass: "'; DROP TABLE jobs;--"}); status(err) != 422 {
		t.Errorf("hostile error class: %v", err)
	}
	if err := c.Report(ctx, jobsGot[0].LeaseID, checks.Result{OK: true, ErrorClass: "status"}); status(err) != 422 {
		t.Errorf("contradictory result: %v", err)
	}
	if err := c.Report(ctx, jobsGot[0].LeaseID, checks.Result{OK: true}); err != nil {
		t.Errorf("valid result after rejected attempts: %v", err)
	}
	if err := c.Heartbeat(ctx, string(make([]byte, 100))); status(err) != 400 {
		t.Errorf("oversized version: %v", err)
	}
}

func TestClaimIsRateLimitedPerWorker(t *testing.T) {
	f := newFixture(t)
	c := f.clientFor(f.worker("eu", "eu-1", true), nil)
	limited := false
	for i := 0; i < 120 && !limited; i++ {
		_, err := c.Claim(ctx, 1)
		limited = status(err) == 429
	}
	if !limited {
		t.Fatal("claim flood was never rate limited")
	}
	// Another worker is unaffected.
	if _, err := f.clientFor(f.worker("us", "us-1", true), nil).Claim(ctx, 1); err != nil {
		t.Fatalf("other worker affected by the limiter: %v", err)
	}
}
