// Package isolation proves tenant isolation at the database layer (Step 3, threat A2).
// These tests run against a real PostgreSQL with the real roles and policies.
package isolation_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/tenant"
	"github.com/vel-app/vel/migrations/dbtest"
)

const (
	sqlstateInsufficientPrivilege = "42501" // permission denied OR RLS violation
	sqlstateForeignKey            = "23503"
	sqlstateUnique                = "23505"
	sqlstateInvalidText           = "22P02"
)

// ---- helpers -------------------------------------------------------------------------------

func code(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func must(t *testing.T, p *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := p.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("exec %q: %v", sql, err)
	}
}

func count(t *testing.T, p *pgxpool.Pool, scope tenant.Scope, sql string, args ...any) int {
	t.Helper()
	var n int
	err := tenant.WithTx(context.Background(), p, scope, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), sql, args...).Scan(&n)
	})
	if err != nil {
		t.Fatalf("count %q: %v", sql, err)
	}
	return n
}

func exec(p *pgxpool.Pool, scope tenant.Scope, sql string, args ...any) (int64, error) {
	var affected int64
	err := tenant.WithTx(context.Background(), p, scope, func(tx pgx.Tx) error {
		tag, err := tx.Exec(context.Background(), sql, args...)
		affected = tag.RowsAffected()
		return err
	})
	return affected, err
}

func expectCode(t *testing.T, err error, want, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected SQLSTATE %s, got success", what, want)
	}
	if got := code(err); got != want {
		t.Fatalf("%s: expected SQLSTATE %s, got %q (%v)", what, want, got, err)
	}
}

func asTenant(id uuid.UUID) tenant.Scope { return tenant.Scope{TenantID: id} }
func asUser(id uuid.UUID) tenant.Scope   { return tenant.Scope{UserID: id} }

// world is two tenants with one of every important object each.
type side struct {
	tenant, user, member, monitor, privMonitor, channel, incident, privIncident, page, privPage uuid.UUID
}
type world struct {
	env  *dbtest.Env
	a, b side
}

func newID() uuid.UUID { return uuid.Must(uuid.NewV7()) }

func seedSide(t *testing.T, env *dbtest.Env, name string) side {
	t.Helper()
	s := side{
		tenant: newID(), user: newID(), member: newID(), monitor: newID(), privMonitor: newID(),
		channel: newID(), incident: newID(), privIncident: newID(), page: newID(), privPage: newID(),
	}
	a := env.Admin // superuser: bypasses RLS, used for seeding only
	must(t, a, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`, s.tenant, name, "t-"+name)
	must(t, a, `INSERT INTO users (id, email) VALUES ($1, $2), ($3, $4)`,
		s.user, name+"-owner@example.test", s.member, name+"-member@example.test")
	must(t, a, `INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1, $2, 'owner'), ($1, $3, 'member')`,
		s.tenant, s.user, s.member)
	for _, m := range []struct {
		id   uuid.UUID
		name string
	}{{s.monitor, "public-monitor"}, {s.privMonitor, "private-monitor"}} {
		must(t, a, `INSERT INTO monitors (id, tenant_id, name, type, target) VALUES ($1, $2, $3, 'http', 'https://secret-internal-name.example.test/health')`,
			m.id, s.tenant, m.name)
		must(t, a, `INSERT INTO monitor_state (monitor_id, tenant_id, status) VALUES ($1, $2, 'down')`, m.id, s.tenant)
		must(t, a, `INSERT INTO check_results (tenant_id, monitor_id, region, checked_at, ok) VALUES ($1, $2, 'eu', now(), false)`,
			s.tenant, m.id)
		must(t, a, `INSERT INTO check_rollups_hourly (tenant_id, monitor_id, region, hour, up_count, total_count)
		            VALUES ($1, $2, 'eu', date_trunc('hour', now()), 1, 2)`, s.tenant, m.id)
	}
	must(t, a, `INSERT INTO alert_channels (id, tenant_id, name, kind, config_enc, key_id) VALUES ($1, $2, 'ops', 'webhook', '\xdeadbeef', 'k1')`,
		s.channel, s.tenant)
	must(t, a, `INSERT INTO api_keys (tenant_id, name, prefix, key_hash, role) VALUES ($1, 'ci', $2, decode(repeat('ab', 32), 'hex'), 'admin')`,
		s.tenant, "velk_"+name+"xx")
	for _, i := range []struct {
		id, mon uuid.UUID
	}{{s.incident, s.monitor}, {s.privIncident, s.privMonitor}} {
		must(t, a, `INSERT INTO incidents (id, tenant_id, monitor_id, title) VALUES ($1, $2, $3, 'outage')`, i.id, s.tenant, i.mon)
		must(t, a, `INSERT INTO incident_events (tenant_id, incident_id, actor_kind, kind, body) VALUES ($1, $2, 'system', 'opened', 'internal note')`,
			s.tenant, i.id)
	}
	// Page 1 is public and shows the first monitor; page 2 is private and shows the second.
	must(t, a, `INSERT INTO status_pages (id, tenant_id, slug, title, is_public) VALUES ($1, $2, $3, 'Public', true), ($4, $2, $5, 'Private', false)`,
		s.page, s.tenant, "pub-"+name, s.privPage, "priv-"+name)
	must(t, a, `INSERT INTO status_page_components (tenant_id, page_id, monitor_id, display_name) VALUES ($1, $2, $3, 'API'), ($1, $4, $5, 'Hidden')`,
		s.tenant, s.page, s.monitor, s.privPage, s.privMonitor)
	must(t, a, `INSERT INTO incident_public_updates (tenant_id, incident_id, page_id, status, headline, body) VALUES ($1, $2, $3, 'investigating', 'Elevated errors', 'We are looking into it')`,
		s.tenant, s.incident, s.page)
	must(t, a, `INSERT INTO custom_domains (tenant_id, page_id, hostname, verification_token, verified_at) VALUES
	            ($1, $2, $3, 'tok', now()), ($1, $2, $4, 'tok2', NULL)`,
		s.tenant, s.page, "status."+name+".example.test", "pending."+name+".example.test")
	must(t, a, `INSERT INTO sessions (id_hash, user_id, csrf_hash, expires_at) VALUES (decode(repeat($2, 32), 'hex'), $1, decode(repeat('cd', 32), 'hex'), now() + interval '1 day')`,
		s.user, map[string]string{"A": "01", "B": "02"}[name])
	must(t, a, `INSERT INTO webauthn_credentials (user_id, credential_id, public_key, credential_json) VALUES ($1, $2, '\x01', '{}')`,
		s.user, []byte("cred-"+name))
	return s
}

func newWorld(t *testing.T) *world {
	t.Helper()
	env := dbtest.New(t)
	return &world{env: env, a: seedSide(t, env, "A"), b: seedSide(t, env, "B")}
}

func qident(name string) string { return pgx.Identifier{name}.Sanitize() }

// ---- schema-level guarantees ---------------------------------------------------------------

var globalNoRLS = map[string]bool{
	"plans": true, "regions": true, "audit_batches": true,
	"billing_events": true, "schema_migrations": true, "auth_challenges": true, "workers": true,
}
var userScoped = map[string]bool{
	"users": true, "webauthn_credentials": true, "totp_credentials": true,
	"recovery_codes": true, "sessions": true,
}

func listTables(t *testing.T, env *dbtest.Env) []string {
	t.Helper()
	rows, err := env.Admin.Query(context.Background(), `
		SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT c.relispartition ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func TestEveryTableIsClassifiedAndProtected(t *testing.T) {
	env := dbtest.New(t)
	ctx := context.Background()
	tables := listTables(t, env)
	if len(tables) < 40 {
		t.Fatalf("suspiciously few tables: %d", len(tables))
	}
	for _, tbl := range tables {
		var rls, forced bool
		var hasTenantCol bool
		var policies int
		if err := env.Admin.QueryRow(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = $1::regclass`, qident(tbl)).Scan(&rls, &forced); err != nil {
			t.Fatal(err)
		}
		if err := env.Admin.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = $1::regclass
			AND attname = 'tenant_id' AND NOT attisdropped AND attnotnull AND atttypid = 'uuid'::regtype)`, qident(tbl)).Scan(&hasTenantCol); err != nil {
			t.Fatal(err)
		}
		if err := env.Admin.QueryRow(ctx, `SELECT count(*) FROM pg_policy WHERE polrelid = $1::regclass`, qident(tbl)).Scan(&policies); err != nil {
			t.Fatal(err)
		}

		switch {
		case globalNoRLS[tbl]:
			// Global reference/system tables: must not be reachable by tenant-scoped roles except as documented.
			if tbl == "billing_events" || tbl == "schema_migrations" || tbl == "workers" {
				for _, role := range []string{"vel_api", "vel_statuspage"} {
					var ok bool
					_ = env.Admin.QueryRow(ctx, `SELECT has_table_privilege($1, $2::regclass, 'SELECT')`, role, qident(tbl)).Scan(&ok)
					if ok {
						t.Errorf("%s must not be readable by %s", tbl, role)
					}
				}
			}
		case userScoped[tbl]:
			if !rls || !forced || policies == 0 {
				t.Errorf("identity table %s: rls=%v forced=%v policies=%d", tbl, rls, forced, policies)
			}
		default:
			if !hasTenantCol && tbl != "tenants" {
				t.Errorf("table %s has no NOT NULL uuid tenant_id and is not in a documented exception list", tbl)
			}
			if !rls || !forced || policies == 0 {
				t.Errorf("tenant table %s: rls=%v forced=%v policies=%d", tbl, rls, forced, policies)
			}
		}
	}
}

func TestApiPoliciesAlwaysReferenceTheContext(t *testing.T) {
	env := dbtest.New(t)
	rows, err := env.Admin.Query(context.Background(), `
		SELECT tablename, policyname, coalesce(qual, ''), coalesce(with_check, '')
		  FROM pg_policies WHERE schemaname = 'public' AND 'vel_api' = ANY (roles)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var tbl, pol, qual, wc string
		if err := rows.Scan(&tbl, &pol, &qual, &wc); err != nil {
			t.Fatal(err)
		}
		n++
		if !strings.Contains(qual+wc, "vel_current_") {
			t.Errorf("policy %s on %s does not reference vel_current_tenant()/vel_current_user(): qual=%q", pol, tbl, qual)
		}
		if strings.TrimSpace(qual) == "true" {
			t.Errorf("policy %s on %s is permissive for vel_api", pol, tbl)
		}
	}
	if n < 30 {
		t.Fatalf("only %d api policies found", n)
	}
}

func TestAppRolesCannotBypassRLS(t *testing.T) {
	env := dbtest.New(t)
	for _, role := range []string{"vel_api", "vel_system", "vel_statuspage", "vel_audit_fn", "vel_auth_fn"} {
		var super, bypass, login, createDB, createRole bool
		err := env.Admin.QueryRow(context.Background(),
			`SELECT rolsuper, rolbypassrls, rolcanlogin, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = $1`, role).
			Scan(&super, &bypass, &login, &createDB, &createRole)
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		if super || bypass || createDB || createRole {
			t.Errorf("%s has dangerous attributes: super=%v bypassrls=%v createdb=%v createrole=%v", role, super, bypass, createDB, createRole)
		}
		// Migrations create every role NOLOGIN; operators grant LOGIN out-of-band to the roles a process connects
		// as (vel_api, later vel_system and vel_statuspage). The function-owner roles must never be able to log in.
		if login && (role == "vel_audit_fn" || role == "vel_auth_fn") {
			t.Errorf("%s must never have LOGIN", role)
		}
		var owned int
		if err := env.Admin.QueryRow(context.Background(), `SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner WHERE r.rolname = $1 AND c.relkind IN ('r','p','v')`, role).Scan(&owned); err != nil {
			t.Fatal(err)
		}
		if owned != 0 {
			t.Errorf("%s owns %d tables; owners bypass RLS unless FORCEd", role, owned)
		}
	}
	// The effective role inside the test pools really is the app role.
	var cur string
	if err := env.API.QueryRow(context.Background(), `SELECT current_user`).Scan(&cur); err != nil || cur != "vel_api" {
		t.Fatalf("API pool runs as %q (%v)", cur, err)
	}
}

func TestPartitionChildrenAreNotDirectlyAccessible(t *testing.T) {
	env := dbtest.New(t)
	rows, err := env.Admin.Query(context.Background(), `
		SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = 'public' AND c.relispartition`)
	if err != nil {
		t.Fatal(err)
	}
	var children []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		children = append(children, s)
	}
	rows.Close()
	if len(children) < 15 {
		t.Fatalf("expected >=15 partitions, got %d", len(children))
	}
	for _, c := range children {
		for _, role := range []string{"vel_api", "vel_system", "vel_statuspage"} {
			var ok bool
			if err := env.Admin.QueryRow(context.Background(), `SELECT has_table_privilege($1, $2::regclass, 'SELECT, INSERT, UPDATE, DELETE')`, role, qident(c)).Scan(&ok); err != nil {
				t.Fatal(err)
			}
			if ok {
				t.Errorf("%s can access partition %s directly, bypassing parent policies", role, c)
			}
		}
	}
}

// ---- generic cross-tenant tests over every tenant table ------------------------------------

func tenantTables(t *testing.T, env *dbtest.Env, priv, role string) []string {
	t.Helper()
	var out []string
	for _, tbl := range listTables(t, env) {
		if globalNoRLS[tbl] || userScoped[tbl] || tbl == "tenants" {
			continue
		}
		var ok bool
		if err := env.Admin.QueryRow(context.Background(), `SELECT has_table_privilege($1, $2::regclass, $3)`, role, qident(tbl), priv).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		if ok {
			out = append(out, tbl)
		}
	}
	return out
}

func TestGenericInsertIntoOtherTenantIsDenied(t *testing.T) {
	w := newWorld(t)
	tables := tenantTables(t, w.env, "INSERT", "vel_api")
	if len(tables) < 20 {
		t.Fatalf("only %d insertable tenant tables", len(tables))
	}
	for _, tbl := range tables {
		_, err := exec(w.env.API, asTenant(w.a.tenant), fmt.Sprintf(`INSERT INTO %s (tenant_id) VALUES ($1)`, qident(tbl)), w.b.tenant)
		if code(err) != sqlstateInsufficientPrivilege {
			t.Errorf("%s: inserting a row for tenant B as tenant A returned %v (code %q), want RLS denial 42501", tbl, err, code(err))
		}
	}
}

func TestGenericReadsOfUnknownTenantSeeNothing(t *testing.T) {
	w := newWorld(t)
	stranger := newID()
	tables := tenantTables(t, w.env, "SELECT", "vel_api")
	for _, tbl := range tables {
		if n := count(t, w.env.API, asTenant(stranger), fmt.Sprintf(`SELECT count(*) FROM %s`, qident(tbl))); n != 0 {
			t.Errorf("%s: unknown tenant sees %d rows", tbl, n)
		}
		if n := count(t, w.env.API, asUser(w.a.user), fmt.Sprintf(`SELECT count(*) FROM %s`, qident(tbl))); n != 0 && tbl != "memberships" {
			t.Errorf("%s: user-only scope (no tenant) sees %d rows", tbl, n)
		}
	}
}

func TestGenericTenantACountsExcludeTenantB(t *testing.T) {
	w := newWorld(t)
	for _, tbl := range tenantTables(t, w.env, "SELECT", "vel_api") {
		seenA := count(t, w.env.API, asTenant(w.a.tenant), fmt.Sprintf(`SELECT count(*) FROM %s WHERE tenant_id = $1`, qident(tbl)), w.a.tenant)
		allA := count(t, w.env.API, asTenant(w.a.tenant), fmt.Sprintf(`SELECT count(*) FROM %s`, qident(tbl)))
		if seenA != allA {
			t.Errorf("%s: tenant A sees %d rows total but only %d are its own", tbl, allA, seenA)
		}
		if n := count(t, w.env.API, asTenant(w.a.tenant), fmt.Sprintf(`SELECT count(*) FROM %s WHERE tenant_id = $1`, qident(tbl)), w.b.tenant); n != 0 {
			t.Errorf("%s: tenant A can read %d of tenant B's rows", tbl, n)
		}
	}
}

// ---- targeted attacks ----------------------------------------------------------------------

func TestTenantAMonitorIsInvisibleAndImmutableToTenantB(t *testing.T) {
	w := newWorld(t)
	scope := asTenant(w.b.tenant)

	if n := count(t, w.env.API, scope, `SELECT count(*) FROM monitors WHERE id = $1`, w.a.monitor); n != 0 {
		t.Fatalf("B can read A's monitor by id (%d)", n)
	}
	if n, err := exec(w.env.API, scope, `UPDATE monitors SET name = 'pwned' WHERE id = $1`, w.a.monitor); err != nil || n != 0 {
		t.Fatalf("B updated A's monitor: rows=%d err=%v", n, err)
	}
	if n, err := exec(w.env.API, scope, `DELETE FROM monitors WHERE id = $1`, w.a.monitor); err != nil || n != 0 {
		t.Fatalf("B deleted A's monitor: rows=%d err=%v", n, err)
	}
	// Trying to move own row into tenant A must fail the WITH CHECK.
	_, err := exec(w.env.API, scope, `UPDATE monitors SET tenant_id = $1 WHERE id = $2`, w.a.tenant, w.b.monitor)
	expectCode(t, err, sqlstateInsufficientPrivilege, "moving a monitor to another tenant")

	var name string
	if err := w.env.Admin.QueryRow(context.Background(), `SELECT name FROM monitors WHERE id = $1`, w.a.monitor).Scan(&name); err != nil || name != "public-monitor" {
		t.Fatalf("A's monitor changed: %q %v", name, err)
	}
}

func TestSecretsOfOtherTenantAreInvisible(t *testing.T) {
	w := newWorld(t)
	for _, q := range []string{
		`SELECT count(*) FROM alert_channels WHERE id = $1`,
		`SELECT count(*) FROM api_keys WHERE tenant_id = $1`,
	} {
		for _, arg := range []uuid.UUID{w.a.channel, w.a.tenant} {
			if n := count(t, w.env.API, asTenant(w.b.tenant), q, arg); n != 0 {
				t.Errorf("tenant B sees tenant A secrets via %q", q)
			}
		}
	}
}

func TestCrossTenantReferencesAreRejectedByCompositeForeignKeys(t *testing.T) {
	w := newWorld(t)
	scope := asTenant(w.a.tenant)

	_, err := exec(w.env.API, scope, `INSERT INTO incidents (tenant_id, monitor_id, title) VALUES ($1, $2, 'x')`, w.a.tenant, w.b.monitor)
	expectCode(t, err, sqlstateForeignKey, "incident pointing at another tenant's monitor")

	_, err = exec(w.env.API, scope, `INSERT INTO alert_routes (tenant_id, channel_id) VALUES ($1, $2)`, w.a.tenant, w.b.channel)
	expectCode(t, err, sqlstateForeignKey, "route pointing at another tenant's channel")

	_, err = exec(w.env.API, scope, `UPDATE incidents SET owner_user_id = $1 WHERE id = $2`, w.b.user, w.a.incident)
	expectCode(t, err, sqlstateForeignKey, "incident owned by another tenant's user")

	_, err = exec(w.env.API, scope, `INSERT INTO status_page_components (tenant_id, page_id, monitor_id, display_name) VALUES ($1, $2, $3, 'x')`,
		w.a.tenant, w.a.page, w.b.monitor)
	expectCode(t, err, sqlstateForeignKey, "status component showing another tenant's monitor")
}

func TestNoContextMeansNoAccess(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	var n int
	if err := w.env.API.QueryRow(ctx, `SELECT count(*) FROM monitors`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("monitors visible without context: n=%d err=%v", n, err)
	}
	_, err := w.env.API.Exec(ctx, `INSERT INTO monitors (tenant_id, name, type, target) VALUES ($1, 'x', 'http', 'https://e.test')`, w.a.tenant)
	expectCode(t, err, sqlstateInsufficientPrivilege, "insert without tenant context")

	if _, err := exec(w.env.API, tenant.Scope{}, `SELECT 1`); !errors.Is(err, tenant.ErrNoScope) {
		t.Fatalf("empty scope must be rejected by the helper, got %v", err)
	}
}

func TestMalformedTenantSettingFailsClosed(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	tx, err := w.env.API.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', 'not-a-uuid', true)`); err != nil {
		t.Fatal(err)
	}
	var n int
	err = tx.QueryRow(ctx, `SELECT count(*) FROM monitors`).Scan(&n)
	expectCode(t, err, sqlstateInvalidText, "malformed tenant id")
}

func TestScopeDoesNotLeakAcrossPooledConnections(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	// Force a single connection to be reused.
	conn, err := w.env.API.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := tenant.ForTenant(ctx, w.env.API, w.a.tenant, func(tx pgx.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM monitors`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("scope leaked onto a reused connection: n=%d err=%v", n, err)
	}
	var setting string
	if err := conn.QueryRow(ctx, `SELECT coalesce(current_setting('app.tenant_id', true), '')`).Scan(&setting); err != nil || setting != "" {
		t.Fatalf("setting persisted outside the transaction: %q %v", setting, err)
	}
	conn.Release()
}

func TestOneOpenIncidentPerMonitor(t *testing.T) {
	w := newWorld(t)
	_, err := exec(w.env.API, asTenant(w.a.tenant), `INSERT INTO incidents (tenant_id, monitor_id, title) VALUES ($1, $2, 'dup')`, w.a.tenant, w.a.monitor)
	expectCode(t, err, sqlstateUnique, "second unresolved incident for one monitor")
}

func TestIncidentTimelineIsAppendOnlyForApi(t *testing.T) {
	w := newWorld(t)
	scope := asTenant(w.a.tenant)
	_, err := exec(w.env.API, scope, `UPDATE incident_events SET body = 'edited'`)
	expectCode(t, err, sqlstateInsufficientPrivilege, "editing the timeline")
	_, err = exec(w.env.API, scope, `DELETE FROM incident_events`)
	expectCode(t, err, sqlstateInsufficientPrivilege, "deleting timeline entries")
}

// ---- users, tenants, sessions --------------------------------------------------------------

func TestUserVisibility(t *testing.T) {
	w := newWorld(t)
	// Active tenant A: sees A's two members, never B's.
	if n := count(t, w.env.API, asTenant(w.a.tenant), `SELECT count(*) FROM users`); n != 2 {
		t.Fatalf("tenant A should see its 2 users, saw %d", n)
	}
	if n := count(t, w.env.API, asTenant(w.a.tenant), `SELECT count(*) FROM users WHERE id = $1`, w.b.user); n != 0 {
		t.Fatalf("tenant A can see tenant B's user")
	}
	// User-only scope: sees only self.
	if n := count(t, w.env.API, asUser(w.a.user), `SELECT count(*) FROM users`); n != 1 {
		t.Fatalf("user scope should see exactly self, saw %d", n)
	}
	// Cannot modify others.
	if n, err := exec(w.env.API, asUser(w.a.user), `UPDATE users SET disabled_at = now() WHERE id = $1`, w.b.user); err != nil || n != 0 {
		t.Fatalf("modified another user: n=%d err=%v", n, err)
	}
	if n, err := exec(w.env.API, asTenant(w.a.tenant), `UPDATE users SET disabled_at = now() WHERE id = $1`, w.a.member); err != nil || n != 0 {
		t.Fatalf("tenant scope must not edit users (only the user themself): n=%d err=%v", n, err)
	}
	// Signup path: user scope equal to the new id may insert, another id may not.
	fresh := newID()
	if _, err := exec(w.env.API, asUser(fresh), `INSERT INTO users (id, email) VALUES ($1, 'fresh@example.test')`, fresh); err != nil {
		t.Fatalf("self-signup insert: %v", err)
	}
	_, err := exec(w.env.API, asUser(fresh), `INSERT INTO users (id, email) VALUES ($1, 'forged@example.test')`, newID())
	expectCode(t, err, sqlstateInsufficientPrivilege, "inserting a user for someone else")
}

func TestOwnMembershipsVisibleAcrossTenantsButNotOthers(t *testing.T) {
	w := newWorld(t)
	must(t, w.env.Admin, `INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1, $2, 'viewer')`, w.b.tenant, w.a.user)
	if n := count(t, w.env.API, asUser(w.a.user), `SELECT count(*) FROM memberships`); n != 2 {
		t.Fatalf("user A is in 2 tenants and should list both, saw %d", n)
	}
	if n := count(t, w.env.API, asUser(w.b.user), `SELECT count(*) FROM memberships WHERE user_id = $1`, w.a.user); n != 0 {
		t.Fatalf("user B can see user A's memberships")
	}
}

func TestTenantsTable(t *testing.T) {
	w := newWorld(t)
	if n := count(t, w.env.API, asTenant(w.a.tenant), `SELECT count(*) FROM tenants`); n != 1 {
		t.Fatalf("tenant A sees %d tenants", n)
	}
	// Even for its own tenant the API role may not change the name or plan (column grants); another tenant's row is invisible.
	_, err0 := exec(w.env.API, asTenant(w.a.tenant), `UPDATE tenants SET name = 'pwned' WHERE id = $1`, w.b.tenant)
	expectCode(t, err0, sqlstateInsufficientPrivilege, "renaming a tenant through the API role")
	_, err0 = exec(w.env.API, asTenant(w.a.tenant), `UPDATE tenants SET plan_id = 'scale' WHERE id = $1`, w.a.tenant)
	expectCode(t, err0, sqlstateInsufficientPrivilege, "changing the plan through the API role")
	_, err := exec(w.env.API, asTenant(w.a.tenant), `INSERT INTO tenants (id, name, slug) VALUES ($1, 'x', 'forged-tenant')`, newID())
	expectCode(t, err, sqlstateInsufficientPrivilege, "creating a tenant outside own context")

	fresh := newID()
	if _, err := exec(w.env.API, asTenant(fresh), `INSERT INTO tenants (id, name, slug) VALUES ($1, 'New', 'new-team')`, fresh); err != nil {
		t.Fatalf("signup tenant insert: %v", err)
	}
	_, err = exec(w.env.API, asTenant(w.a.tenant), `DELETE FROM tenants WHERE id = $1`, w.a.tenant)
	expectCode(t, err, sqlstateInsufficientPrivilege, "API role deleting a tenant (only the system role may)")
}

func TestSessionsAndCredentialsAreUserScoped(t *testing.T) {
	w := newWorld(t)
	for _, tbl := range []string{"sessions", "webauthn_credentials"} {
		if n := count(t, w.env.API, asUser(w.a.user), fmt.Sprintf(`SELECT count(*) FROM %s`, tbl)); n != 1 {
			t.Errorf("%s: user A should see 1 row, saw %d", tbl, n)
		}
		if n := count(t, w.env.API, asUser(w.b.user), fmt.Sprintf(`SELECT count(*) FROM %s WHERE user_id = $1`, tbl), w.a.user); n != 0 {
			t.Errorf("%s: user B sees user A's rows", tbl)
		}
		// A tenant admin must not see their members' sessions or credentials.
		if n := count(t, w.env.API, asTenant(w.a.tenant), fmt.Sprintf(`SELECT count(*) FROM %s`, tbl)); n != 0 {
			t.Errorf("%s: tenant scope sees %d user-private rows", tbl, n)
		}
	}
	_, err := exec(w.env.API, asUser(w.b.user), `INSERT INTO sessions (id_hash, user_id, csrf_hash, expires_at)
		VALUES (decode(repeat('ee', 32), 'hex'), $1, decode(repeat('ff', 32), 'hex'), now() + interval '1 hour')`, w.a.user)
	expectCode(t, err, sqlstateInsufficientPrivilege, "forging a session for another user")
}

// ---- status page role ----------------------------------------------------------------------

func TestStatusPageRoleSeesOnlyPublicData(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	sp := w.env.StatusPage

	scalar := func(q string, args ...any) int {
		var n int
		if err := sp.QueryRow(ctx, q, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	if n := scalar(`SELECT count(*) FROM status_pages`); n != 2 { // one public page per tenant
		t.Errorf("public pages = %d, want 2", n)
	}
	if n := scalar(`SELECT count(*) FROM status_pages WHERE id = ANY($1)`, []uuid.UUID{w.a.privPage, w.b.privPage}); n != 0 {
		t.Errorf("private pages visible: %d", n)
	}
	if n := scalar(`SELECT count(*) FROM status_page_components`); n != 2 {
		t.Errorf("components visible = %d, want 2 (only those on public pages)", n)
	}
	if n := scalar(`SELECT count(*) FROM monitor_state`); n != 2 {
		t.Errorf("monitor states visible = %d, want 2 (only monitors shown on public pages)", n)
	}
	if n := scalar(`SELECT count(*) FROM check_rollups_hourly`); n != 2 {
		t.Errorf("rollups visible = %d, want 2", n)
	}
	// Internal incidents (titles, states) are not readable at all: public text comes only from public updates.
	for _, q := range []string{`SELECT count(*) FROM incidents`, `SELECT title FROM incidents`, `SELECT id FROM incidents`, `SELECT state FROM incidents`} {
		if _, err := sp.Exec(ctx, q); code(err) != sqlstateInsufficientPrivilege {
			t.Errorf("status page role: %q returned %v, want permission denied", q, err)
		}
	}
	if n := scalar(`SELECT count(*) FROM incident_public_updates`); n != 2 {
		t.Errorf("public updates = %d, want 2", n)
	}
	if n := scalar(`SELECT count(*) FROM custom_domains`); n != 2 {
		t.Errorf("verified domains = %d, want 2 (unverified hidden)", n)
	}
}

func TestStatusPageRoleCannotReadPrivateColumnsOrTablesOrWrite(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	sp := w.env.StatusPage

	for _, q := range []string{
		`SELECT tenant_id FROM status_pages`,
		`SELECT target FROM monitors`,
		`SELECT * FROM monitors`,
		`SELECT config_enc FROM alert_channels`,
		`SELECT * FROM incident_events`,
		`SELECT * FROM users`,
		`SELECT * FROM api_keys`,
		`SELECT * FROM sessions`,
		`SELECT verification_token FROM custom_domains`,
		`SELECT tenant_id FROM incidents`,
		`SELECT * FROM audit_log`,
		`SELECT * FROM postmortems`,
	} {
		_, err := sp.Exec(ctx, q)
		if code(err) != sqlstateInsufficientPrivilege {
			t.Errorf("status page role: %q returned %v, want permission denied", q, err)
		}
	}
	for _, q := range []string{
		`INSERT INTO status_pages (tenant_id, slug, title) VALUES (gen_random_uuid(), 'defaced', 'Defaced')`,
		`UPDATE status_pages SET title = 'Defaced'`,
		`DELETE FROM status_pages`,
		`UPDATE incident_public_updates SET body = 'defaced'`,
		`INSERT INTO incident_public_updates (tenant_id, incident_id, page_id, status, body) VALUES (gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'resolved', 'x')`,
		`TRUNCATE status_pages CASCADE`,
	} {
		_, err := sp.Exec(ctx, q)
		if code(err) != sqlstateInsufficientPrivilege {
			t.Errorf("status page role write %q returned %v, want permission denied", q, err)
		}
	}
}

// ---- system role ---------------------------------------------------------------------------

func TestSystemRoleIsCrossTenantButNotForIdentityData(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()

	var n int
	if err := w.env.System.QueryRow(ctx, `SELECT count(*) FROM monitors`).Scan(&n); err != nil || n != 4 {
		t.Fatalf("system role should see all 4 monitors, saw %d (%v)", n, err)
	}
	for _, q := range []string{
		`SELECT * FROM users`, `SELECT * FROM sessions`, `SELECT * FROM api_keys`,
		`SELECT * FROM webauthn_credentials`, `SELECT * FROM totp_credentials`, `SELECT * FROM recovery_codes`,
		`SELECT * FROM memberships`, `SELECT * FROM invitations`, `SELECT * FROM schema_migrations`,
	} {
		_, err := w.env.System.Exec(ctx, q)
		if code(err) != sqlstateInsufficientPrivilege {
			t.Errorf("system role read %q returned %v, want permission denied", q, err)
		}
	}
	for _, q := range []string{
		`UPDATE audit_log SET action = 'x'`, `DELETE FROM audit_log`, `TRUNCATE audit_log`,
		`INSERT INTO audit_log (tenant_id, seq, at, actor_kind, action, prev_hash, entry_hash) VALUES (gen_random_uuid(), 1, now(), 'system', 'x', decode(repeat('00',32),'hex'), decode(repeat('00',32),'hex'))`,
	} {
		_, err := w.env.System.Exec(ctx, q)
		if code(err) != sqlstateInsufficientPrivilege {
			t.Errorf("system role write %q returned %v, want permission denied", q, err)
		}
	}
}

func TestTenantApiCannotUseJobsOrSystemFunctions(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	for _, q := range []string{
		`SELECT * FROM jobs`, `SELECT * FROM billing_events`, `SELECT * FROM signed_links`,
		`SELECT vel_ensure_daily_partitions('check_results', current_date, current_date)`,
		`SELECT vel_drop_expired_partitions('check_results', 1)`,
		`SELECT vel_secure_table('monitors', 'SELECT', NULL)`,
		`SELECT * FROM schema_migrations`,
	} {
		_, err := w.env.API.Exec(ctx, q)
		if code(err) != sqlstateInsufficientPrivilege {
			t.Errorf("api role %q returned %v, want permission denied", q, err)
		}
	}
}

// ---- partitions ----------------------------------------------------------------------------

func TestPartitionedResultsRespectRLSAndDirectAccessIsDenied(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()

	// System role writes a result for tenant A through the parent table.
	if _, err := exec(w.env.System, asTenant(w.a.tenant),
		`INSERT INTO check_results (tenant_id, monitor_id, region, checked_at, ok, latency_ms) VALUES ($1, $2, 'us', now(), true, 120)`,
		w.a.tenant, w.a.monitor); err != nil {
		t.Fatalf("system insert: %v", err)
	}
	if n := count(t, w.env.API, asTenant(w.a.tenant), `SELECT count(*) FROM check_results`); n != 3 {
		t.Errorf("tenant A results = %d, want 3", n)
	}
	if n := count(t, w.env.API, asTenant(w.b.tenant), `SELECT count(*) FROM check_results WHERE monitor_id = $1`, w.a.monitor); n != 0 {
		t.Errorf("tenant B sees tenant A results: %d", n)
	}
	child := "check_results_p" + todayUTC(t, w.env)
	_, err := w.env.API.Exec(ctx, fmt.Sprintf(`SELECT count(*) FROM %s`, qident(child)))
	expectCode(t, err, sqlstateInsufficientPrivilege, "reading a partition directly")

	// API role cannot write results at all.
	_, err = exec(w.env.API, asTenant(w.a.tenant), `INSERT INTO check_results (tenant_id, monitor_id, region, checked_at, ok) VALUES ($1, $2, 'eu', now(), true)`, w.a.tenant, w.a.monitor)
	expectCode(t, err, sqlstateInsufficientPrivilege, "api writing check results")
}

func todayUTC(t *testing.T, env *dbtest.Env) string {
	t.Helper()
	var s string
	if err := env.Admin.QueryRow(context.Background(), `SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYYMMDD')`).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPartitionMaintenance(t *testing.T) {
	env := dbtest.New(t)
	ctx := context.Background()
	sys := env.System

	var created int
	if err := sys.QueryRow(ctx, `SELECT vel_ensure_daily_partitions('check_results', (now() AT TIME ZONE 'UTC')::date - 1, (now() AT TIME ZONE 'UTC')::date + 3)`).Scan(&created); err != nil || created != 0 {
		t.Fatalf("re-running ensure must be idempotent: created=%d err=%v", created, err)
	}
	if err := sys.QueryRow(ctx, `SELECT vel_ensure_daily_partitions('check_results', (now() AT TIME ZONE 'UTC')::date - 40, (now() AT TIME ZONE 'UTC')::date - 40)`).Scan(&created); err != nil || created != 1 {
		t.Fatalf("creating an old partition: created=%d err=%v", created, err)
	}
	var dropped int
	if err := sys.QueryRow(ctx, `SELECT vel_drop_expired_partitions('check_results', 30)`).Scan(&dropped); err != nil || dropped != 1 {
		t.Fatalf("drop expired: dropped=%d err=%v", dropped, err)
	}
	var recent bool
	if err := env.Admin.QueryRow(ctx, `SELECT to_regclass('public.check_results_p' || to_char(now() AT TIME ZONE 'UTC', 'YYYYMMDD')) IS NOT NULL`).Scan(&recent); err != nil || !recent {
		t.Fatalf("today's partition must survive: %v %v", recent, err)
	}

	for _, q := range []string{
		`SELECT vel_ensure_daily_partitions('users', current_date, current_date)`,
		`SELECT vel_drop_expired_partitions('users', 30)`,
		`SELECT vel_drop_expired_partitions('check_results', 0)`,
		`SELECT vel_ensure_daily_partitions('check_results', current_date, current_date + 400)`,
	} {
		if _, err := sys.Exec(ctx, q); err == nil {
			t.Errorf("%q must be rejected", q)
		}
	}
}

func TestPreAuthFunctionsAreRestrictedToApiRole(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	calls := []string{
		`SELECT * FROM auth_user_by_email('A-owner@example.test')`,
		`SELECT * FROM auth_session_by_hash(decode(repeat('01', 32), 'hex'))`,
		`SELECT * FROM auth_api_key_by_prefix('velk_Axx')`,
	}
	for _, q := range calls {
		if _, err := w.env.API.Exec(ctx, q); err != nil {
			t.Errorf("api role must be able to run %q: %v", q, err)
		}
		for name, p := range map[string]*pgxpool.Pool{"system": w.env.System, "statuspage": w.env.StatusPage} {
			_, err := p.Exec(ctx, q)
			if code(err) != sqlstateInsufficientPrivilege {
				t.Errorf("%s role ran %q: %v (want permission denied)", name, q, err)
			}
		}
	}
	// The functions return only what login needs: no way to enumerate users or read other tenants' rows.
	var n int
	if err := w.env.API.QueryRow(ctx, `SELECT count(*) FROM auth_user_by_email('nobody@example.test')`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("unknown e-mail: n=%d err=%v", n, err)
	}
	// Challenges are not readable by the status page role.
	if _, err := w.env.StatusPage.Exec(ctx, `SELECT * FROM auth_challenges`); code(err) != sqlstateInsufficientPrivilege {
		t.Fatalf("status page read auth_challenges: %v", err)
	}
}

func TestMaintenanceFunctionIsNotCallableByThePublicStatusRole(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	q := `SELECT vel_in_maintenance($1, now())`
	for name, p := range map[string]*pgxpool.Pool{"api": w.env.API, "system": w.env.System} {
		if _, err := p.Exec(ctx, q, w.a.monitor); err != nil {
			t.Errorf("%s role must be able to evaluate maintenance windows: %v", name, err)
		}
	}
	_, err := w.env.StatusPage.Exec(ctx, q, w.a.monitor)
	expectCode(t, err, sqlstateInsufficientPrivilege, "status page role calling vel_in_maintenance")

	// The function runs as the caller, so a tenant-scoped caller can only ever see its own windows.
	must(t, w.env.Admin, `INSERT INTO maintenance_windows (tenant_id, name, starts_at, ends_at) VALUES ($1, 'b-window', now() - interval '1 hour', now() + interval '1 hour')`, w.b.tenant)
	var covered bool
	if err := tenant.ForTenant(ctx, w.env.API, w.a.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, q, w.a.monitor).Scan(&covered)
	}); err != nil || covered {
		t.Fatalf("tenant B's window must not cover tenant A's monitor: covered=%v err=%v", covered, err)
	}
}
