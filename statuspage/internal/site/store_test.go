package site_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/migrations/dbtest"
	"github.com/vel-app/vel/statuspage/internal/site"
)

// These tests run the real Store and Server against a migrated database as the real vel_statuspage role, so they
// also prove the grants and row-level policies are sufficient for rendering and not more than that.

func id() uuid.UUID { return uuid.Must(uuid.NewV7()) }

type world struct {
	env                        *dbtest.Env
	tenant, mon, monDown, priv uuid.UUID
	page, privPage, incident   uuid.UUID
	internalIncident           uuid.UUID
	now                        time.Time
}

func must(t *testing.T, env *dbtest.Env, q string, args ...any) {
	t.Helper()
	if _, err := env.Admin.Exec(context.Background(), q, args...); err != nil {
		t.Fatalf("%v\n%s", err, q)
	}
}

func seed(t *testing.T) *world {
	t.Helper()
	env := dbtest.New(t)
	w := &world{env: env, tenant: id(), mon: id(), monDown: id(), priv: id(), page: id(), privPage: id(), incident: id(), internalIncident: id()}
	// The database clock decides "now" for the rollup rows below, so derive the view time from it too.
	if err := env.Admin.QueryRow(context.Background(), `SELECT now()`).Scan(&w.now); err != nil {
		t.Fatal(err)
	}
	must(t, env, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'Acme', 'acme-t')`, w.tenant)
	for _, m := range []struct {
		id     uuid.UUID
		status string
	}{{w.mon, "up"}, {w.monDown, "down"}, {w.priv, "up"}} {
		must(t, env, `INSERT INTO monitors (id, tenant_id, name, type, target) VALUES ($1, $2, 'secret-name', 'http', 'https://internal-secret.example.test/health')`, m.id, w.tenant)
		must(t, env, `INSERT INTO monitor_state (monitor_id, tenant_id, status) VALUES ($1, $2, $3)`, m.id, w.tenant, m.status)
	}
	// 3 hours of rollups today for mon (99 of 100), none for monDown, and a different monitor's data that must not leak.
	for h := 0; h < 3; h++ {
		must(t, env, `INSERT INTO check_rollups_hourly (tenant_id, monitor_id, region, hour, up_count, total_count)
			VALUES ($1, $2, 'eu', date_trunc('hour', $3::timestamptz) - make_interval(hours => $4), 33, 34)`, w.tenant, w.mon, w.now, h)
	}
	must(t, env, `INSERT INTO check_rollups_hourly (tenant_id, monitor_id, region, hour, up_count, total_count) VALUES ($1, $2, 'eu', date_trunc('hour', $3::timestamptz), 1, 1)`, w.tenant, w.priv, w.now)

	must(t, env, `INSERT INTO status_pages (id, tenant_id, slug, title, is_public) VALUES ($1, $3, 'acme', 'Acme Status', true), ($2, $3, 'hidden', 'Hidden', false)`, w.page, w.privPage, w.tenant)
	must(t, env, `INSERT INTO status_page_components (tenant_id, page_id, monitor_id, display_name, position) VALUES
		($1, $2, $3, 'Website', 0), ($1, $2, $4, 'Checkout', 1), ($1, $5, $6, 'Secret thing', 0)`, w.tenant, w.page, w.mon, w.monDown, w.privPage, w.priv)

	must(t, env, `INSERT INTO incidents (id, tenant_id, monitor_id, title) VALUES ($1, $3, $4, 'INTERNAL: customer X data loss'), ($2, $3, $5, 'INTERNAL: other')`, w.incident, w.internalIncident, w.tenant, w.monDown, w.priv)
	must(t, env, `INSERT INTO incident_public_updates (tenant_id, incident_id, page_id, status, headline, body, published_at) VALUES
		($1, $2, $3, 'investigating', 'Checkout errors', 'We see errors.', now() - interval '2 hours'),
		($1, $2, $3, 'identified', 'Checkout errors', 'Cause found.', now() - interval '1 hour')`, w.tenant, w.incident, w.page)

	must(t, env, `INSERT INTO custom_domains (tenant_id, page_id, hostname, verification_token, verified_at) VALUES
		($1, $2, 'status.acme.example', 't1', now()), ($1, $2, 'pending.acme.example', 't2', NULL), ($1, $3, 'hidden.acme.example', 't3', now())`, w.tenant, w.page, w.privPage)
	return w
}

func TestStoreLoadsTheViewAsTheReadOnlyRole(t *testing.T) {
	w := seed(t)
	st := site.NewStore(w.env.StatusPage)
	ctx := context.Background()

	ref, err := st.PageBySlug(ctx, "acme")
	if err != nil || ref.Title != "Acme Status" {
		t.Fatalf("%+v %v", ref, err)
	}
	v, err := st.Load(ctx, *ref, w.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Components) != 2 || v.Components[0].Name != "Website" || v.Components[1].Name != "Checkout" {
		t.Fatalf("components (ordered, only this page's): %+v", v.Components)
	}
	web, checkout := v.Components[0], v.Components[1]
	if web.Status != site.StatusOperational || checkout.Status != site.StatusOutage {
		t.Fatalf("statuses: %s %s", web.Status, checkout.Status)
	}
	if !web.HasData || web.Uptime < 97 || web.Uptime > 98 || len(web.Days) != site.HistoryDays {
		t.Fatalf("website uptime %v days %d", web.Uptime, len(web.Days))
	}
	if checkout.HasData {
		t.Fatalf("a component without checks has no uptime: %+v", checkout)
	}
	if v.Overall != site.StatusOutage {
		t.Fatalf("overall: %s", v.Overall)
	}
	if len(v.Active) != 1 || v.Active[0].Headline != "Checkout errors" || v.Active[0].Latest != site.Identified || len(v.Active[0].Updates) != 2 {
		t.Fatalf("active: %+v", v.Active)
	}
	// The internal incident (title, other incidents) never reaches the view.
	all := renderAll(t, v)
	for _, secret := range []string{"INTERNAL", "customer X", "secret-name", "internal-secret", "Secret thing", "acme-t"} {
		if strings.Contains(all, secret) {
			t.Errorf("leaked %q", secret)
		}
	}
}

func TestStoreHidesPrivateUnverifiedAndUnknown(t *testing.T) {
	w := seed(t)
	st := site.NewStore(w.env.StatusPage)
	ctx := context.Background()
	for _, slug := range []string{"hidden", "nope", ""} {
		if _, err := st.PageBySlug(ctx, slug); !errors.Is(err, site.ErrNotFound) {
			t.Errorf("slug %q: %v", slug, err)
		}
	}
	if p, err := st.PageByHost(ctx, "status.acme.example"); err != nil || p.Slug != "acme" {
		t.Fatalf("verified domain: %+v %v", p, err)
	}
	for _, host := range []string{"pending.acme.example", "hidden.acme.example", "unknown.example"} {
		if _, err := st.PageByHost(ctx, host); !errors.Is(err, site.ErrNotFound) {
			t.Errorf("host %q must not resolve (unverified or private page): %v", host, err)
		}
	}
	if ok, err := st.HostServed(ctx, "STATUS.ACME.EXAMPLE"); err != nil || !ok {
		t.Errorf("host match is case-insensitive: %v %v", ok, err)
	}
	if ok, _ := st.HostServed(ctx, "pending.acme.example"); ok {
		t.Error("unverified domain must not be approved for a certificate")
	}
}

func TestEndToEndOverRealDatabase(t *testing.T) {
	w := seed(t)
	srv := site.NewServer(site.NewStore(w.env.StatusPage), site.Config{SharedHost: "status.example.com"})
	get := func(host, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Host, r.RemoteAddr = host, "203.0.113.7:1"
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		return rec
	}
	if rec := get("status.example.com", "/acme"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Checkout errors") || !strings.Contains(rec.Body.String(), "Website") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := get("status.acme.example", "/"); rec.Code != 200 {
		t.Fatalf("custom domain: %d", rec.Code)
	}
	for _, c := range [][2]string{{"status.example.com", "/hidden"}, {"hidden.acme.example", "/"}, {"pending.acme.example", "/"}} {
		if rec := get(c[0], c[1]); rec.Code != http.StatusNotFound {
			t.Errorf("%v: %d", c, rec.Code)
		}
	}
	// If the status page role loses access the page fails closed with 503, not with partial data.
	must(t, w.env, `REVOKE SELECT ON monitor_state FROM vel_statuspage`)
	defer must(t, w.env, `GRANT SELECT (monitor_id, status, since) ON monitor_state TO vel_statuspage`)
	srv2 := site.NewServer(site.NewStore(w.env.StatusPage), site.Config{SharedHost: "status.example.com"})
	r := httptest.NewRequest("GET", "/acme", nil)
	r.Host, r.RemoteAddr = "status.example.com", "203.0.113.8:1"
	rec := httptest.NewRecorder()
	srv2.Handler().ServeHTTP(rec, r)
	if rec.Code != 503 || strings.Contains(rec.Body.String(), "permission") {
		t.Fatalf("%d %q", rec.Code, rec.Body)
	}
}

func renderAll(t *testing.T, v *site.View) string {
	t.Helper()
	l := site.Link{Base: "/acme", Origin: "https://status.example.com"}
	var b strings.Builder
	for _, f := range []func() ([]byte, error){
		func() ([]byte, error) { return site.RenderPage(v, l) },
		func() ([]byte, error) { return site.RenderHistory(v, l) },
		func() ([]byte, error) { return site.RenderJSON(v) },
		func() ([]byte, error) { return site.RenderAtom(v, l) },
	} {
		out, err := f()
		if err != nil {
			t.Fatal(err)
		}
		b.Write(out)
	}
	return b.String()
}
