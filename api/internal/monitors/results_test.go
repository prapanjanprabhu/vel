package monitors_test

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
)

var ctx = context.Background()

func seedResults(t *testing.T, h *apitest.Harness, tenantID, monitor uuid.UUID) {
	t.Helper()
	now := h.Clock.Now()
	// Older rows need their daily partitions (the maintenance job creates them in production).
	if _, err := h.Env.Admin.Exec(ctx, `SELECT vel_ensure_daily_partitions('check_results', ($1::timestamptz AT TIME ZONE 'UTC')::date - 5, ($1::timestamptz AT TIME ZONE 'UTC')::date)`, now); err != nil {
		t.Fatal(err)
	}
	type row struct {
		region  string
		ok      bool
		latency int
		ago     time.Duration
		class   any
	}
	rows := []row{
		{"eu", true, 100, 1 * time.Minute, nil}, {"us", true, 200, 2 * time.Minute, nil}, {"in", false, 0, 3 * time.Minute, "timeout"},
		{"eu", true, 300, 30 * time.Hour, nil}, {"us", false, 0, 31 * time.Hour, "status"}, // outside a 24 h window
		{"eu", true, 400, 3 * 24 * time.Hour, nil},
	}
	for _, r := range rows {
		lat := any(r.latency)
		if !r.ok {
			lat = nil
		}
		if _, err := h.Env.Admin.Exec(ctx, `INSERT INTO check_results (tenant_id, monitor_id, region, checked_at, ok, status_code, latency_ms, error_class) VALUES ($1, $2, $3, $4, $5, 200, $6, $7)`,
			tenantID, monitor, r.region, now.Add(-r.ago), r.ok, lat, r.class); err != nil {
			t.Fatal(err)
		}
	}
}

func TestResultsAndUptime(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	_, tenantID := c.IDs()
	id := c.Do("POST", "/v1/monitors", map[string]any{"name": "web", "type": "http", "target": "https://example.com"}).Str("id")
	seedResults(t, h, tenantID, uuid.MustParse(id))

	resp := c.Do("GET", "/v1/monitors/"+id+"/results?limit=3", nil)
	if resp.Code != 200 {
		t.Fatalf("results: %d %s", resp.Code, resp.Body)
	}
	r := resp.JSON()["results"].([]any)
	if len(r) != 3 {
		t.Fatalf("limit: %d", len(r))
	}
	first := r[0].(map[string]any)
	if first["region"] != "eu" || first["ok"] != true || first["latency_ms"] != float64(100) {
		t.Fatalf("newest first: %v", first)
	}
	if r[2].(map[string]any)["error_class"] != "timeout" || r[2].(map[string]any)["latency_ms"] != nil {
		t.Fatalf("failure row: %v", r[2])
	}
	// Paging backwards with `before`.
	cursor := r[2].(map[string]any)["checked_at"].(string)
	older := c.Do("GET", "/v1/monitors/"+id+"/results?limit=10&before="+url.QueryEscape(cursor), nil).JSON()["results"].([]any)
	if len(older) != 3 {
		t.Fatalf("older page: %d", len(older))
	}

	u := c.Do("GET", "/v1/monitors/"+id+"/uptime?hours=24", nil).JSON()
	if u["checks"] != float64(3) || u["ok"] != float64(2) || u["uptime_pct"] != 66.667 || u["avg_latency_ms"] != float64(150) {
		t.Fatalf("24h uptime: %v", u)
	}
	regions := u["by_region"].([]any)
	if len(regions) != 3 || regions[0].(map[string]any)["region"] != "eu" || regions[1].(map[string]any)["region"] != "in" || regions[1].(map[string]any)["ok"] != float64(0) {
		t.Fatalf("by region: %v", regions)
	}
	week := c.Do("GET", "/v1/monitors/"+id+"/uptime?hours=168", nil).JSON()
	if week["checks"] != float64(6) || week["ok"] != float64(4) {
		t.Fatalf("7d uptime: %v", week)
	}
	// A monitor without data has no percentage rather than a misleading 100 or 0.
	empty := c.Do("POST", "/v1/monitors", map[string]any{"name": "new", "type": "tcp", "target": "example.com:443"}).Str("id")
	if e := c.Do("GET", "/v1/monitors/"+empty+"/uptime", nil).JSON(); e["checks"] != float64(0) || e["uptime_pct"] != nil {
		t.Fatalf("empty uptime: %v", e)
	}
}

func TestResultsValidationAndAccessControl(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	other := h.User("other@example.test", "Other")
	id := owner.Do("POST", "/v1/monitors", map[string]any{"name": "web", "type": "http", "target": "https://example.com"}).Str("id")

	for _, bad := range []string{"limit=0", "limit=abc", "before=yesterday"} {
		if r := owner.Do("GET", "/v1/monitors/"+id+"/results?"+bad, nil); r.Code != 400 {
			t.Errorf("%s: %d", bad, r.Code)
		}
	}
	if r := owner.Do("GET", "/v1/monitors/"+id+"/results?limit=100000", nil); r.Code != 200 {
		t.Errorf("huge limit should be capped: %d", r.Code)
	}
	for _, bad := range []string{"hours=0", "hours=169", "hours=x"} {
		if r := owner.Do("GET", "/v1/monitors/"+id+"/uptime?"+bad, nil); r.Code != 400 && r.Code != 422 {
			t.Errorf("%s: %d", bad, r.Code)
		}
	}
	for _, p := range []string{"/results", "/uptime"} {
		if r := other.Do("GET", "/v1/monitors/"+id+p, nil); r.Code != 404 {
			t.Errorf("cross-tenant %s: %d", p, r.Code)
		}
		if r := h.NewClient().Do("GET", "/v1/monitors/"+id+p, nil); r.Code != 401 {
			t.Errorf("anonymous %s: %d", p, r.Code)
		}
		if r := owner.Do("GET", "/v1/monitors/"+uuid.NewString()+p, nil); r.Code != 404 {
			t.Errorf("unknown monitor %s: %d", p, r.Code)
		}
	}
	viewer := h.APIKey(owner, "viewer")
	if r := viewer.Do("GET", "/v1/monitors/"+id+"/results", nil); r.Code != 200 {
		t.Errorf("viewer: %d", r.Code)
	}
	_ = fmt.Sprint
}
