package tenantlife_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/vel-app/vel/api/internal/apitest"
	"github.com/vel-app/vel/api/internal/tenant"
	"github.com/vel-app/vel/api/internal/tenantlife"
	"github.com/vel-app/vel/pkg/watch"
)

var ctx = context.Background()

const slackURL = "https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXXXXXX"

type env struct {
	h      *apitest.Harness
	owner  *apitest.Client
	tenant uuid.UUID
	slug   string
}

func newEnv(t *testing.T) *env {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme Corp")
	_, tn := owner.IDs()
	e := &env{h: h, owner: owner, tenant: tn}
	if err := h.Env.Admin.QueryRow(ctx, `SELECT slug FROM tenants WHERE id = $1`, tn).Scan(&e.slug); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) sql(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := e.h.Env.Admin.Exec(ctx, q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// populate gives the team data in most modules and returns the secrets that must never appear in an export.
func (e *env) populate(t *testing.T) (secrets []string) {
	t.Helper()
	e.sql(t, `UPDATE tenants SET plan_id = 'team' WHERE id = $1`, e.tenant)
	m := e.owner.Do("POST", "/v1/monitors", map[string]any{"name": "Marketing site", "type": "http", "target": "https://example.com"})
	if m.Code != 201 {
		t.Fatalf("monitor: %d %s", m.Code, m.Body)
	}
	monitor := m.Str("id")
	hb := e.owner.Do("POST", "/v1/monitors", map[string]any{"name": "Nightly job", "type": "heartbeat", "config": map[string]any{"expected_every_s": 3600}})
	if hb.Code != 201 {
		t.Fatalf("heartbeat: %d %s", hb.Code, hb.Body)
	}
	secrets = append(secrets, hb.Str("ping_token"))
	if r := e.owner.Do("POST", "/v1/incidents", map[string]any{"title": "Checkout down", "severity": "major", "monitor_id": monitor}); r.Code != 201 {
		t.Fatalf("incident: %d %s", r.Code, r.Body)
	}
	if r := e.owner.Do("POST", "/v1/alert-channels", map[string]any{"name": "ops", "kind": "slack", "config": map[string]any{"webhook_url": slackURL}}); r.Code != 201 {
		t.Fatalf("channel: %d %s", r.Code, r.Body)
	}
	secrets = append(secrets, "XXXXXXXXXXXXXXXXXXXX")
	if r := e.owner.Do("POST", "/v1/status-pages", map[string]any{"slug": "acme-status", "title": "Acme status", "components": []map[string]any{{"monitor_id": monitor, "display_name": "Website"}}}); r.Code != 201 {
		t.Fatalf("status page: %d %s", r.Code, r.Body)
	}
	k := e.owner.Do("POST", "/v1/api-keys", map[string]any{"name": "ci", "role": "viewer"})
	if k.Code != 201 {
		t.Fatalf("api key: %d %s", k.Code, k.Body)
	}
	secrets = append(secrets, k.Str("token"))
	d := e.owner.Do("POST", "/v1/security/domains", map[string]any{"hostname": "shop.example.org"})
	if d.Code != 201 {
		t.Fatalf("domain: %d %s", d.Code, d.Body)
	}
	e.h.Prober.SetProof("shop.example.org", watch.Proven)
	if r := e.owner.Do("POST", "/v1/security/domains/"+d.Str("id")+"/verify", nil); r.Code != 200 {
		t.Fatalf("verify: %d %s", r.Code, r.Body)
	}
	chk := e.owner.Do("POST", "/v1/synthetic/checks", map[string]any{"name": "Login", "domain_id": d.Str("id"), "definition": map[string]any{"steps": []map[string]any{{"action": "goto", "path": "/login"}, {"action": "fill", "selector": "#pw", "value": "{{TEST_PASSWORD}}"}}}})
	if chk.Code != 201 {
		t.Fatalf("check: %d %s", chk.Code, chk.Body)
	}
	pw := "export-canary-" + strings.Repeat("z", 8)
	if r := e.owner.Do("PUT", "/v1/synthetic/checks/"+chk.Str("id")+"/variables/TEST_PASSWORD", map[string]any{"value": pw}); r.Code != 200 {
		t.Fatalf("variable: %d %s", r.Code, r.Body)
	}
	secrets = append(secrets, pw)
	e.sql(t, `INSERT INTO subscriptions (tenant_id, provider, provider_customer_id, provider_subscription_id, status, plan_id, paid_plan_id) VALUES ($1, 'stripe', 'cus_canary_1', 'sub_canary_1', 'canceled', 'free', 'team')`, e.tenant)
	secrets = append(secrets, "cus_canary_1", "sub_canary_1")
	now := e.h.Clock.Now()
	e.sql(t, `INSERT INTO check_rollups_hourly (tenant_id, monitor_id, region, hour, up_count, total_count, p95_ms) VALUES ($1, $2, 'eu', $3, 12, 12, 120)`, e.tenant, monitor, now.Add(-2*time.Hour).Truncate(time.Hour))
	e.sql(t, `INSERT INTO check_results (tenant_id, monitor_id, region, checked_at, ok, latency_ms) VALUES ($1, $2, 'eu', $3, true, 90)`, e.tenant, monitor, now.Add(-time.Hour))
	return secrets
}

// ---- permissions and the request flow ---------------------------------------------------------------

func TestOnlyTheOwnerCanSeeOrChangeTheLifecycle(t *testing.T) {
	e := newEnv(t)
	admin := e.h.Member(e.owner, "admin@example.test", "admin")
	for name, c := range map[string]*apitest.Client{"admin": admin, "anonymous": e.h.NewClient()} {
		for _, r := range []*apitest.Resp{c.Do("GET", "/v1/tenant", nil), c.Do("POST", "/v1/tenant/deletion", map[string]any{"confirm": e.slug}), c.Do("DELETE", "/v1/tenant/deletion", nil), c.Do("GET", "/v1/tenant/export", nil)} {
			if r.Code != 403 && r.Code != 401 {
				t.Errorf("%s: %d %s", name, r.Code, r.Body)
			}
		}
	}
	if s := e.owner.Do("GET", "/v1/tenant", nil); s.Code != 200 || s.Str("status") != "active" || s.Str("slug") != e.slug {
		t.Fatalf("status: %d %s", s.Code, s.Body)
	}
	// An API key, whatever its role, cannot start a deletion or export.
	key := e.h.APIKey(e.owner, "admin")
	for _, r := range []*apitest.Resp{key.Do("POST", "/v1/tenant/deletion", map[string]any{"confirm": e.slug}), key.Do("GET", "/v1/tenant/export", nil)} {
		if r.Code != 403 {
			t.Errorf("api key: %d %s", r.Code, r.Body)
		}
	}
}

func TestDeletionRequestRules(t *testing.T) {
	e := newEnv(t)
	for name, body := range map[string]any{"wrong slug": map[string]any{"confirm": "not-" + e.slug}, "empty": map[string]any{"confirm": ""}, "unknown field": map[string]any{"confirm": e.slug, "now": true}} {
		if r := e.owner.Do("POST", "/v1/tenant/deletion", body); r.Code != 422 && r.Code != 400 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	// A live subscription must be cancelled first.
	e.sql(t, `INSERT INTO subscriptions (tenant_id, provider, status, plan_id, paid_plan_id) VALUES ($1, 'stripe', 'active', 'team', 'team')`, e.tenant)
	if r := e.owner.Do("POST", "/v1/tenant/deletion", map[string]any{"confirm": e.slug}); r.Code != 409 || !strings.Contains(string(r.Body), "subscription") {
		t.Fatalf("with a subscription: %d %s", r.Code, r.Body)
	}
	e.sql(t, `UPDATE subscriptions SET status = 'canceled'`)
	// An old sign-in is not enough.
	e.h.Clock.Advance(20 * time.Minute)
	if r := e.owner.Do("POST", "/v1/tenant/deletion", map[string]any{"confirm": e.slug}); r.Code != 403 || r.ErrCode() != "reauth_required" {
		t.Fatalf("stale session: %d %s", r.Code, r.Body)
	}
	if r := e.owner.Do("GET", "/v1/tenant/export", nil); r.Code != 403 || r.ErrCode() != "reauth_required" {
		t.Fatalf("stale session export: %d %s", r.Code, r.Body)
	}
	fresh := e.h.Login("owner@example.test")
	r := fresh.Do("POST", "/v1/tenant/deletion", map[string]any{"confirm": strings.ToUpper(e.slug)})
	if r.Code != 202 || r.Str("status") != "deleting" || r.JSON()["purge_after"] == nil {
		t.Fatalf("request: %d %s", r.Code, r.Body)
	}
	var days float64
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT extract(epoch FROM purge_after - now()) / 86400 FROM tenants WHERE id = $1`, e.tenant).Scan(&days); err != nil || days < 13.9 || days > 14.1 {
		t.Fatalf("grace period: %v days (%v)", days, err)
	}
	if again := fresh.Do("POST", "/v1/tenant/deletion", map[string]any{"confirm": e.slug}); again.Code != 409 {
		t.Fatalf("second request: %d", again.Code)
	}
	var n int
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action = 'tenant.deletion.request'`, e.tenant).Scan(&n)
	if n != 1 {
		t.Fatalf("audit: %d", n)
	}
}

func TestADeletingTeamIsFrozenExceptForItsOwner(t *testing.T) {
	e := newEnv(t)
	admin := e.h.Member(e.owner, "admin@example.test", "admin")
	key := e.h.APIKey(e.owner, "admin")
	e.owner.Do("POST", "/v1/monitors", map[string]any{"name": "Site", "type": "http", "target": "https://example.com"})
	if r := e.owner.Do("POST", "/v1/tenant/deletion", map[string]any{"confirm": e.slug}); r.Code != 202 {
		t.Fatalf("request: %d %s", r.Code, r.Body)
	}
	// Everything but the lifecycle endpoints is closed for the owner, for admins and for API keys.
	for _, path := range []string{"/v1/monitors", "/v1/incidents", "/v1/status-pages", "/v1/alert-channels", "/v1/members", "/v1/security/domains", "/v1/billing", "/v1/audit"} {
		for name, c := range map[string]*apitest.Client{"owner": e.owner, "admin": admin, "key": key} {
			if r := c.Do("GET", path, nil); r.Code != 403 && r.Code != 401 {
				t.Errorf("%s GET %s while deleting: %d", name, path, r.Code)
			}
		}
	}
	if r := e.owner.Do("POST", "/v1/monitors", map[string]any{"name": "New", "type": "http", "target": "https://example.com"}); r.Code != 403 {
		t.Errorf("creating during deletion: %d", r.Code)
	}
	if r := admin.Do("GET", "/v1/tenant", nil); r.Code != 403 {
		t.Errorf("admin reaching the lifecycle: %d", r.Code)
	}
	if r := e.owner.Do("GET", "/v1/tenant", nil); r.Code != 200 || r.Str("status") != "deleting" {
		t.Fatalf("owner status: %d %s", r.Code, r.Body)
	}
	if r := e.owner.Do("GET", "/v1/tenant/export", nil); r.Code != 200 {
		t.Fatalf("export while deleting: %d", r.Code)
	}
	// Background work stops too.
	if n, _ := e.h.Browser.Schedule(ctx); n != 0 {
		t.Fatalf("browser checks scheduled for a deleting team: %d", n)
	}
	// Changing your mind restores everything; revoked keys stay revoked.
	if r := e.owner.Do("DELETE", "/v1/tenant/deletion", nil); r.Code != 200 || r.Str("status") != "active" {
		t.Fatalf("cancel: %d %s", r.Code, r.Body)
	}
	if r := e.owner.Do("GET", "/v1/monitors", nil); r.Code != 200 {
		t.Fatalf("after cancelling: %d", r.Code)
	}
	if r := key.Do("GET", "/v1/monitors", nil); r.Code != 401 && r.Code != 403 {
		t.Fatalf("a key revoked by the request came back: %d", r.Code)
	}
	if r := e.owner.Do("DELETE", "/v1/tenant/deletion", nil); r.Code != 409 {
		t.Fatalf("cancelling twice: %d", r.Code)
	}
}

func TestTheAPIRoleCannotChangePlansOrShortenTheGracePeriod(t *testing.T) {
	e := newEnv(t)
	scope := tenant.Scope{TenantID: e.tenant}
	run := func(q string, args ...any) error {
		return tenant.WithTx(ctx, e.h.Env.API, scope, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, q, args...); return err })
	}
	for name, q := range map[string]string{
		"plan":        `UPDATE tenants SET plan_id = 'scale'`,
		"name":        `UPDATE tenants SET name = 'x'`,
		"slug":        `UPDATE tenants SET slug = 'stolen'`,
		"suspend":     `UPDATE tenants SET status = 'suspended'`,
		"purge date":  `UPDATE tenants SET purge_after = now() - interval '1 day'`,
		"delete team": `DELETE FROM tenants`,
	} {
		if err := run(q); err == nil {
			t.Errorf("%s: the API role could do it", name)
		}
	}
	// Requesting deletion sets the schedule itself, whatever the caller supplies.
	if err := run(`UPDATE tenants SET status = 'deleting', purge_after = now() - interval '1 day', deletion_requested_at = now() - interval '30 days'`); err != nil {
		t.Fatal(err)
	}
	var days float64
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT extract(epoch FROM purge_after - now()) / 86400 FROM tenants WHERE id = $1`, e.tenant).Scan(&days); err != nil || days < 13.9 {
		t.Fatalf("the caller chose the schedule: %v %v", days, err)
	}
	// A team can only go back to active, never to another state.
	if err := run(`UPDATE tenants SET status = 'deleted'`); err == nil {
		t.Fatal("deleting -> deleted allowed")
	}
	// A team created through the API role starts on the free plan whatever it asks for.
	id := uuid.New()
	if err := tenant.WithTx(ctx, e.h.Env.API, tenant.Scope{TenantID: id}, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO tenants (id, name, slug, plan_id, status) VALUES ($1, 'x', 'forged-plan-team', 'scale', 'active')`, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var plan string
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT plan_id FROM tenants WHERE id = $1`, id).Scan(&plan)
	if plan != "free" {
		t.Fatalf("a team was created on the %s plan", plan)
	}
}

// ---- export ----------------------------------------------------------------------------------------

func TestExportIsCompleteAndContainsNoSecrets(t *testing.T) {
	e := newEnv(t)
	secrets := e.populate(t)
	other := e.h.User("other@example.test", "Other Team")
	other.Do("POST", "/v1/monitors", map[string]any{"name": "Someone else's monitor", "type": "http", "target": "https://other.example.net"})

	r := e.owner.Do("GET", "/v1/tenant/export", nil)
	if r.Code != 200 || r.Header.Get("Content-Type") != "application/json" || !strings.Contains(r.Header.Get("Content-Disposition"), "attachment") || r.Header.Get("Cache-Control") != "private, no-store" {
		t.Fatalf("export: %d %v", r.Code, r.Header)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(r.Body, &doc); err != nil {
		t.Fatalf("export is not valid JSON: %v", err)
	}
	for _, key := range []string{"export", "team", "members", "api_keys", "monitors", "incidents", "alert_channels", "status_pages", "watched_domains", "synthetic_checks", "synthetic_variables", "subscription", "check_rollups_hourly", "check_results", "audit_log", "notes"} {
		if _, ok := doc[key]; !ok {
			t.Errorf("export lacks %q", key)
		}
	}
	body := string(r.Body)
	for _, want := range []string{"Marketing site", "Nightly job", "Checkout down", "acme-status", "shop.example.org", "TEST_PASSWORD", "tenant.export"} {
		if !strings.Contains(body, want) {
			t.Errorf("export lacks %q", want)
		}
	}
	for _, secret := range secrets {
		if secret != "" && strings.Contains(body, secret) {
			t.Errorf("export contains a secret: %q", secret)
		}
	}
	for _, banned := range []string{"config_enc", "key_hash", "value_enc", "verification_token", "dek_wrapped", "payload_enc", "token_hash", "purge_after"} {
		if strings.Contains(body, banned) {
			t.Errorf("export contains the column %q", banned)
		}
	}
	if strings.Contains(body, "Someone else's monitor") || strings.Contains(body, "other.example.net") {
		t.Fatal("another team's data is in the export")
	}
	// One export per ten minutes.
	if r := e.owner.Do("GET", "/v1/tenant/export", nil); r.Code != 429 {
		t.Fatalf("second export: %d", r.Code)
	}
}

func TestEveryTenantTableIsExportedOrDeliberatelyExcluded(t *testing.T) {
	e := newEnv(t)
	rows, err := e.h.Env.Admin.Query(ctx, `SELECT c.table_name FROM information_schema.columns c JOIN information_schema.tables t USING (table_schema, table_name)
		WHERE c.table_schema = 'public' AND c.column_name = 'tenant_id' AND t.table_type = 'BASE TABLE' AND c.table_name !~ '_p[0-9]{8}$' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		n++
		if !tenantlife.ExportCovered(name) {
			t.Errorf("table %q holds tenant data but is neither exported nor in tenantlife.Excluded: decide which, and say why", name)
		}
	}
	if n < 40 {
		t.Fatalf("only %d tenant tables found: the discovery query is broken", n)
	}
}

// ---- the purge -------------------------------------------------------------------------------------

func (e *env) leftovers(t *testing.T, id uuid.UUID) map[string]int {
	t.Helper()
	rows, err := e.h.Env.Admin.Query(ctx, `SELECT c.table_name FROM information_schema.columns c JOIN information_schema.tables t USING (table_schema, table_name)
		WHERE c.table_schema = 'public' AND c.column_name = 'tenant_id' AND t.table_type = 'BASE TABLE' AND c.table_name !~ '_p[0-9]{8}$'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		tables = append(tables, n)
	}
	rows.Close()
	out := map[string]int{}
	for _, tb := range tables {
		var n int
		if err := e.h.Env.Admin.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE tenant_id = $1`, tb), id).Scan(&n); err != nil {
			t.Fatalf("%s: %v", tb, err)
		}
		if n > 0 {
			out[tb] = n
		}
	}
	return out
}

func TestPurgeRemovesEverythingExceptTheAuditChain(t *testing.T) {
	e := newEnv(t)
	e.populate(t)
	other := e.h.User("other@example.test", "Other Team")
	_, otherTenant := other.IDs()
	other.Do("POST", "/v1/monitors", map[string]any{"name": "Keep me", "type": "http", "target": "https://other.example.net"})
	e.sql(t, `INSERT INTO billing_events (provider, provider_event_id, payload, tenant_id) VALUES ('stripe', 'evt_purge_1', '{}', $1)`, e.tenant)
	if before := e.leftovers(t, e.tenant); len(before) < 15 {
		t.Fatalf("the test team has too little data to prove anything: %v", before)
	}

	if r := e.owner.Do("POST", "/v1/tenant/deletion", map[string]any{"confirm": e.slug}); r.Code != 202 {
		t.Fatalf("request: %d %s", r.Code, r.Body)
	}
	// Not yet due: nothing happens, however often the task runs.
	if ids, err := e.h.Purger.Run(ctx); err != nil || len(ids) != 0 {
		t.Fatalf("purged inside the grace period: %v %v", ids, err)
	}
	var tenantRows int
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM tenants WHERE id = $1`, e.tenant).Scan(&tenantRows)
	if tenantRows != 1 {
		t.Fatal("team gone too early")
	}
	// Cancelled teams are never purged, even if their old date has passed.
	e.sql(t, `UPDATE tenants SET purge_after = now() - interval '1 minute' WHERE id = $1`, e.tenant)
	e.sql(t, `UPDATE tenants SET status = 'active', purge_after = NULL, deletion_requested_at = NULL WHERE id = $1`, e.tenant)
	if ids, _ := e.h.Purger.Run(ctx); len(ids) != 0 {
		t.Fatalf("a team that is not deleting was purged: %v", ids)
	}
	// Request again, let the grace period pass, purge.
	if r := e.h.Login("owner@example.test").Do("POST", "/v1/tenant/deletion", map[string]any{"confirm": e.slug}); r.Code != 202 {
		t.Fatalf("second request: %d %s", r.Code, r.Body)
	}
	e.sql(t, `UPDATE tenants SET purge_after = now() - interval '1 minute' WHERE id = $1`, e.tenant)
	e.h.Clock.Advance(0)
	ids, err := e.h.Purger.Run(ctx)
	if err != nil || len(ids) != 1 || ids[0] != e.tenant {
		t.Fatalf("purge: %v %v", ids, err)
	}

	left := e.leftovers(t, e.tenant)
	for table, n := range left {
		if table != "audit_log" && table != "audit_batch_tenants" {
			t.Errorf("%d row(s) of the deleted team remain in %s", n, table)
		}
	}
	if left["audit_log"] == 0 {
		t.Fatal("the audit chain must be retained")
	}
	var wrapped, tenants int
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM tenants WHERE id = $1`, e.tenant).Scan(&tenants)
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM tenants WHERE dek_wrapped IS NOT NULL AND id = $1`, e.tenant).Scan(&wrapped)
	if tenants != 0 || wrapped != 0 {
		t.Fatalf("the team row (and its wrapped data key) must be gone: %d %d", tenants, wrapped)
	}
	// The chain is contiguous and ends with the purge itself.
	var minSeq, maxSeq, count int
	var last string
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT min(seq), max(seq), count(*) FROM audit_log WHERE tenant_id = $1`, e.tenant).Scan(&minSeq, &maxSeq, &count)
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT action FROM audit_log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1`, e.tenant).Scan(&last)
	if minSeq != 1 || maxSeq != count || last != "tenant.purged" {
		t.Fatalf("audit chain: seq %d..%d, %d rows, last %q", minSeq, maxSeq, count, last)
	}
	// Other teams are untouched.
	if r := other.Do("GET", "/v1/monitors", nil); r.Code != 200 || !strings.Contains(string(r.Body), "Keep me") {
		t.Fatalf("another team was affected: %d %s", r.Code, r.Body)
	}
	if n := len(e.leftovers(t, otherTenant)); n < 3 {
		t.Fatalf("the other team lost data: %d tables", n)
	}
	// Sessions of the deleted team can no longer do anything.
	if r := e.owner.Do("GET", "/v1/monitors", nil); r.Code != 403 && r.Code != 401 {
		t.Fatalf("a deleted team's session still works: %d", r.Code)
	}
	// Running again is a no-op.
	if ids, err := e.h.Purger.Run(ctx); err != nil || len(ids) != 0 {
		t.Fatalf("second run: %v %v", ids, err)
	}
}
