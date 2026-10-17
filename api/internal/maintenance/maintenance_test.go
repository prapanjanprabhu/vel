package maintenance_test

import (
	"context"
	"math/rand"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
	"github.com/vel-app/vel/api/internal/maintenance"
)

var ctx = context.Background()

func monitor(t *testing.T, c *apitest.Client, name string) string {
	t.Helper()
	r := c.Do("POST", "/v1/monitors", map[string]any{"name": name, "type": "http", "target": "https://example.com"})
	if r.Code != 201 {
		t.Fatalf("monitor: %d %s", r.Code, r.Body)
	}
	return r.Str("id")
}

func TestCRUDAndValidation(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	m1 := monitor(t, c, "one")
	now := h.Clock.Now()

	r := c.Do("POST", "/v1/maintenance-windows", map[string]any{"name": " DB upgrade ", "starts_at": now.Add(time.Hour), "ends_at": now.Add(2 * time.Hour), "monitor_ids": []string{m1}})
	if r.Code != 201 || r.Str("name") != "DB upgrade" || r.Str("recurrence") != "none" || r.JSON()["suppress_alerts"] != true || r.JSON()["active"] != false {
		t.Fatalf("create: %d %s", r.Code, r.Body)
	}
	id := r.Str("id")
	if ids := r.JSON()["monitor_ids"].([]any); len(ids) != 1 || ids[0] != m1 {
		t.Fatalf("monitors: %v", ids)
	}
	if g := c.Do("GET", "/v1/maintenance-windows/"+id, nil); g.Code != 200 || g.Str("id") != id {
		t.Fatalf("get: %d", g.Code)
	}
	if l := c.Do("GET", "/v1/maintenance-windows", nil).JSON()["maintenance_windows"].([]any); len(l) != 1 {
		t.Fatalf("list: %d", len(l))
	}
	if d := c.Do("DELETE", "/v1/maintenance-windows/"+id, nil); d.Code != 204 {
		t.Fatalf("delete: %d", d.Code)
	}
	if d := c.Do("DELETE", "/v1/maintenance-windows/"+id, nil); d.Code != 404 {
		t.Fatalf("second delete: %d", d.Code)
	}

	other := h.User("other@example.test", "Other")
	foreign := monitor(t, other, "theirs")
	bad := []struct {
		name string
		body map[string]any
	}{
		{"end before start", map[string]any{"name": "x", "starts_at": now.Add(2 * time.Hour), "ends_at": now.Add(time.Hour)}},
		{"zero length", map[string]any{"name": "x", "starts_at": now.Add(time.Hour), "ends_at": now.Add(time.Hour)}},
		{"already ended", map[string]any{"name": "x", "starts_at": now.Add(-2 * time.Hour), "ends_at": now.Add(-time.Hour)}},
		{"missing times", map[string]any{"name": "x"}},
		{"empty name", map[string]any{"name": " ", "starts_at": now.Add(time.Hour), "ends_at": now.Add(2 * time.Hour)}},
		{"too long", map[string]any{"name": "x", "starts_at": now, "ends_at": now.Add(31 * 24 * time.Hour)}},
		{"weekly >= 7d", map[string]any{"name": "x", "recurrence": "weekly", "starts_at": now, "ends_at": now.Add(7 * 24 * time.Hour)}},
		{"bad recurrence", map[string]any{"name": "x", "recurrence": "daily", "starts_at": now, "ends_at": now.Add(time.Hour)}},
		{"foreign monitor", map[string]any{"name": "x", "starts_at": now, "ends_at": now.Add(time.Hour), "monitor_ids": []string{foreign}}},
		{"unknown monitor", map[string]any{"name": "x", "starts_at": now, "ends_at": now.Add(time.Hour), "monitor_ids": []string{uuid.NewString()}}},
		{"duplicate monitor", map[string]any{"name": "x", "starts_at": now, "ends_at": now.Add(time.Hour), "monitor_ids": []string{m1, m1}}},
	}
	for _, b := range bad {
		if r := c.Do("POST", "/v1/maintenance-windows", b.body); r.Code != 422 {
			t.Errorf("%s: %d %s", b.name, r.Code, r.Body)
		}
	}
	if r := c.Do("POST", "/v1/maintenance-windows", map[string]any{"name": "x", "starts_at": now, "ends_at": now.Add(time.Hour), "tenant_id": uuid.NewString()}); r.Code != 400 {
		t.Errorf("unknown field: %d", r.Code)
	}
	if n := len(c.Do("GET", "/v1/maintenance-windows", nil).JSON()["maintenance_windows"].([]any)); n != 0 {
		t.Errorf("rejected requests left %d windows", n)
	}
}

func TestListHidesEndedOneOffWindowsButKeepsRecurringOnes(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	now := h.Clock.Now()
	c.Do("POST", "/v1/maintenance-windows", map[string]any{"name": "soon", "starts_at": now.Add(time.Minute), "ends_at": now.Add(time.Hour)})
	c.Do("POST", "/v1/maintenance-windows", map[string]any{"name": "weekly", "recurrence": "weekly", "starts_at": now.Add(time.Minute), "ends_at": now.Add(time.Hour)})
	h.Clock.Advance(5 * 24 * time.Hour)
	c.Do("GET", "/v1/me", nil) // keep the session alive (idle timeout is 7 days)
	h.Clock.Advance(5 * 24 * time.Hour)
	names := map[string]bool{}
	for _, w := range c.Do("GET", "/v1/maintenance-windows", nil).JSON()["maintenance_windows"].([]any) {
		names[w.(map[string]any)["name"].(string)] = true
	}
	if names["soon"] || !names["weekly"] {
		t.Fatalf("after the one-off window ended: %v", names)
	}
}

func TestRBAC(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	viewer, member := h.APIKey(owner, "viewer"), h.APIKey(owner, "member")
	now := h.Clock.Now()
	body := map[string]any{"name": "w", "starts_at": now.Add(time.Hour), "ends_at": now.Add(2 * time.Hour)}
	if r := viewer.Do("POST", "/v1/maintenance-windows", body); r.Code != 403 {
		t.Errorf("viewer create: %d", r.Code)
	}
	r := member.Do("POST", "/v1/maintenance-windows", body)
	if r.Code != 201 {
		t.Fatalf("member create: %d %s", r.Code, r.Body)
	}
	if g := viewer.Do("GET", "/v1/maintenance-windows/"+r.Str("id"), nil); g.Code != 200 {
		t.Errorf("viewer read: %d", g.Code)
	}
	if d := viewer.Do("DELETE", "/v1/maintenance-windows/"+r.Str("id"), nil); d.Code != 403 {
		t.Errorf("viewer delete: %d", d.Code)
	}
	other := h.User("other@example.test", "Other")
	if g := other.Do("GET", "/v1/maintenance-windows/"+r.Str("id"), nil); g.Code != 404 {
		t.Errorf("cross-tenant read: %d", g.Code)
	}
	if d := other.Do("DELETE", "/v1/maintenance-windows/"+r.Str("id"), nil); d.Code != 404 {
		t.Errorf("cross-tenant delete: %d", d.Code)
	}
}

// inMaintenance asks the database function the same question the incident processor asks.
func inMaintenance(t *testing.T, h *apitest.Harness, monitor uuid.UUID, at time.Time) bool {
	t.Helper()
	var q bool
	if err := h.Env.Admin.QueryRow(ctx, `SELECT vel_in_maintenance($1, $2)`, monitor, at).Scan(&q); err != nil {
		t.Fatal(err)
	}
	return q
}

func TestSQLFunctionBoundariesAndScoping(t *testing.T) {
	h := apitest.New(t)
	a := h.User("a@example.test", "A")
	b := h.User("b@example.test", "B")
	ma, mb, mc := uuid.MustParse(monitor(t, a, "a1")), uuid.MustParse(monitor(t, a, "a2")), uuid.MustParse(monitor(t, b, "b1"))
	start := time.Date(2026, 3, 2, 22, 0, 0, 0, time.UTC) // a Monday
	end := start.Add(2 * time.Hour)
	h.Clock.Advance(0)

	mk := func(c *apitest.Client, body map[string]any) {
		t.Helper()
		// The API refuses windows that already ended, so insert directly with a fixed past date.
		_, tenantID := c.IDs()
		id := uuid.Must(uuid.NewV7())
		if _, err := h.Env.Admin.Exec(ctx, `INSERT INTO maintenance_windows (id, tenant_id, name, starts_at, ends_at, recurrence, suppress_alerts) VALUES ($1, $2, 'w', $3, $4, $5, $6)`,
			id, tenantID, body["start"], body["end"], body["rec"], body["suppress"]); err != nil {
			t.Fatal(err)
		}
		for _, m := range body["monitors"].([]uuid.UUID) {
			if _, err := h.Env.Admin.Exec(ctx, `INSERT INTO maintenance_window_monitors (tenant_id, window_id, monitor_id) VALUES ($1, $2, $3)`, tenantID, id, m); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A weekly window for monitor ma only; a one-off window covering all of tenant B's monitors; one that does not suppress.
	mk(a, map[string]any{"start": start, "end": end, "rec": "weekly", "suppress": true, "monitors": []uuid.UUID{ma}})
	mk(b, map[string]any{"start": start, "end": end, "rec": "none", "suppress": true, "monitors": []uuid.UUID{}})

	cases := []struct {
		name string
		m    uuid.UUID
		at   time.Time
		want bool
	}{
		{"start is inclusive", ma, start, true},
		{"inside", ma, start.Add(time.Hour), true},
		{"just before end", ma, end.Add(-time.Second), true},
		{"end is exclusive", ma, end, false},
		{"before the first occurrence", ma, start.Add(-time.Second), false},
		{"second week start", ma, start.Add(7 * 24 * time.Hour), true},
		{"second week inside", ma, start.Add(7*24*time.Hour + 90*time.Minute), true},
		{"second week after", ma, start.Add(7*24*time.Hour + 2*time.Hour), false},
		{"tenth week", ma, start.Add(70*24*time.Hour + time.Minute), true},
		{"a different weekday", ma, start.Add(24 * time.Hour), false},
		{"monitor not listed in the window", mb, start.Add(time.Hour), false},
		{"other tenant's one-off window covers its monitor", mc, start.Add(time.Hour), true},
		{"one-off window does not repeat", mc, start.Add(7*24*time.Hour + time.Hour), false},
		{"a tenant's window never covers another tenant's monitor", mb, start.Add(70 * time.Minute), false},
	}
	for _, c := range cases {
		if got := inMaintenance(t, h, c.m, c.at); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}

	// suppress_alerts = false disables the effect.
	mk(a, map[string]any{"start": start.Add(24 * time.Hour), "end": end.Add(24 * time.Hour), "rec": "none", "suppress": false, "monitors": []uuid.UUID{mb}})
	if inMaintenance(t, h, mb, start.Add(25*time.Hour)) {
		t.Error("a window with suppress_alerts=false suppressed alerts")
	}
	if inMaintenance(t, h, uuid.New(), start) {
		t.Error("unknown monitor reported as in maintenance")
	}
}

// TestGoAndSQLAgree compares maintenance.IsActive (used for the "active" flag in API responses) with the
// database function (used to suppress incidents) over random windows and instants.
func TestGoAndSQLAgree(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	m := uuid.MustParse(monitor(t, c, "m"))
	_, tenantID := c.IDs()
	rng := rand.New(rand.NewSource(11))
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	for i := 0; i < 60; i++ {
		start := base.Add(time.Duration(rng.Intn(60*24*60)) * time.Minute)
		length := time.Duration(1+rng.Intn(6*24*60)) * time.Minute // < 7 days
		rec := []string{"none", "weekly"}[rng.Intn(2)]
		id := uuid.Must(uuid.NewV7())
		if _, err := h.Env.Admin.Exec(ctx, `INSERT INTO maintenance_windows (id, tenant_id, name, starts_at, ends_at, recurrence) VALUES ($1, $2, 'w', $3, $4, $5)`,
			id, tenantID, start, start.Add(length), rec); err != nil {
			t.Fatal(err)
		}
		for j := 0; j < 12; j++ {
			at := base.Add(time.Duration(rng.Intn(120*24*60)) * time.Minute)
			if j == 0 {
				at = start
			}
			if j == 1 {
				at = start.Add(length)
			}
			want := maintenance.IsActive(start, start.Add(length), rec, at)
			if got := inMaintenance(t, h, m, at); got != want {
				t.Fatalf("window start=%v len=%v rec=%s at=%v: SQL=%v Go=%v", start, length, rec, at, got, want)
			}
		}
		if _, err := h.Env.Admin.Exec(ctx, `DELETE FROM maintenance_windows WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
	}
}
