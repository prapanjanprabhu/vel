package monitors_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/dbtest"
	"github.com/vel-app/vel/api/internal/envelope"
	"github.com/vel-app/vel/api/internal/monitors"
	"github.com/vel-app/vel/pkg/safenet"
)

type fakeDNS map[string][]netip.Addr

func (f fakeDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

type harness struct {
	t   *testing.T
	env *dbtest.Env
	h   http.Handler
	n   int
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	env := dbtest.New(t)
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	ring, _ := envelope.NewKeyring("k1", map[string][]byte{"k1": k})
	csrf := make([]byte, 32)
	_, _ = rand.Read(csrf)
	cfg := auth.DefaultConfig()
	cfg.BaseOrigin, cfg.RPID, cfg.CSRFKey = "https://app.example.test", "app.example.test", csrf
	cfg.Argon = auth.Params{MemoryKiB: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}
	cfg.RecoveryArgon = cfg.Argon
	log := slog.New(slog.DiscardHandler)
	svc, err := auth.NewService(cfg, env.API, ring, log)
	if err != nil {
		t.Fatal(err)
	}
	srv := auth.NewServer(svc, log)
	dialer := &safenet.Dialer{Resolver: fakeDNS{
		"ok.example.test":       {netip.MustParseAddr("93.184.216.34")},
		"internal.example.test": {netip.MustParseAddr("10.0.0.7")},
		"mixed.example.test":    {netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("169.254.169.254")},
	}}
	mux := http.NewServeMux()
	srv.Routes(mux)
	monitors.NewHandler(monitors.NewService(env.API, dialer), srv).Routes(mux)
	return &harness{t: t, env: env, h: mux}
}

type client struct {
	h            *harness
	ip           string
	cookie, csrf string
	bearer       string
}

type resp struct {
	code int
	body []byte
}

func (r *resp) json() map[string]any {
	var m map[string]any
	_ = json.Unmarshal(r.body, &m)
	return m
}

func (r *resp) errCode() string {
	e, _ := r.json()["error"].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

func (c *client) do(method, path string, body any) *resp {
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rd)
	req.RemoteAddr = c.ip
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", "https://app.example.test")
	}
	switch {
	case c.bearer != "":
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	case c.cookie != "":
		req.AddCookie(&http.Cookie{Name: "__Host-vel_sid", Value: c.cookie})
		if method != http.MethodGet {
			req.Header.Set("X-CSRF-Token", c.csrf)
		}
	}
	rec := httptest.NewRecorder()
	c.h.h.ServeHTTP(rec, req)
	return &resp{code: rec.Code, body: rec.Body.Bytes()}
}

func (h *harness) user(email, team string) *client {
	h.t.Helper()
	h.n++
	c := &client{h: h, ip: fmt.Sprintf("192.0.2.%d:1000", h.n)}
	raw, _ := json.Marshal(map[string]string{"email": email, "password": "a perfectly fine passphrase 7", "team_name": team})
	req := httptest.NewRequest("POST", "/v1/auth/register", bytes.NewReader(raw))
	req.RemoteAddr = c.ip
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://app.example.test")
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, req)
	if rec.Code != 201 {
		h.t.Fatalf("register: %d %s", rec.Code, rec.Body)
	}
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "__Host-vel_sid" {
			c.cookie = ck.Value
		}
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	c.csrf, _ = body["csrf_token"].(string)
	return c
}

func good() map[string]any {
	return map[string]any{"name": "Website", "type": "http", "target": "https://ok.example.test/health"}
}

func TestCreateGetListUpdateDelete(t *testing.T) {
	h := newHarness(t)
	c := h.user("owner@example.test", "Acme")

	cr := c.do("POST", "/v1/monitors", map[string]any{"name": "  Website  ", "type": "http", "target": "HTTPS://OK.example.test", "config": map[string]any{"method": "head"}})
	if cr.code != 201 {
		t.Fatalf("create: %d %s", cr.code, cr.body)
	}
	m := cr.json()
	id := m["id"].(string)
	if m["name"] != "Website" || m["target"] != "https://ok.example.test/" || m["interval_s"] != float64(300) || m["timeout_s"] != float64(10) || m["paused"] != false {
		t.Fatalf("defaults/normalisation: %v", m)
	}
	if regs := fmt.Sprint(m["regions"]); regs != "[eu in us]" {
		t.Fatalf("default regions: %s", regs)
	}
	cfg := m["config"].(map[string]any)
	if cfg["method"] != "HEAD" || cfg["status_min"] != float64(200) || cfg["status_max"] != float64(399) || cfg["max_redirects"] != float64(5) {
		t.Fatalf("config not normalised: %v", cfg)
	}
	if m["state"] != nil {
		t.Fatalf("a new monitor has no state yet: %v", m["state"])
	}

	if g := c.do("GET", "/v1/monitors/"+id, nil); g.code != 200 || g.json()["id"] != id {
		t.Fatalf("get: %d %s", g.code, g.body)
	}

	up := c.do("PATCH", "/v1/monitors/"+id, map[string]any{"name": "Renamed", "paused": true, "interval_s": 600, "regions": []string{"eu", "us"}})
	if up.code != 200 {
		t.Fatalf("patch: %d %s", up.code, up.body)
	}
	um := up.json()
	if um["name"] != "Renamed" || um["paused"] != true || um["interval_s"] != float64(600) || fmt.Sprint(um["regions"]) != "[eu us]" || um["target"] != "https://ok.example.test/" {
		t.Fatalf("patched monitor: %v", um)
	}

	// Type is immutable (unknown field); invalid combined result is rejected without partial changes.
	if r := c.do("PATCH", "/v1/monitors/"+id, map[string]any{"type": "tcp"}); r.code != 400 {
		t.Fatalf("type change accepted: %d", r.code)
	}
	if r := c.do("PATCH", "/v1/monitors/"+id, map[string]any{"name": "ShouldNotStick", "target": "http://127.0.0.1/"}); r.code != 422 {
		t.Fatalf("bad target in patch: %d", r.code)
	}
	if g := c.do("GET", "/v1/monitors/"+id, nil); g.json()["name"] != "Renamed" {
		t.Fatalf("failed patch must not apply partially: %s", g.body)
	}

	if d := c.do("DELETE", "/v1/monitors/"+id, nil); d.code != 204 {
		t.Fatalf("delete: %d", d.code)
	}
	if g := c.do("GET", "/v1/monitors/"+id, nil); g.code != 404 {
		t.Fatalf("deleted monitor still readable: %d", g.code)
	}
	if d := c.do("DELETE", "/v1/monitors/"+id, nil); d.code != 404 {
		t.Fatalf("second delete: %d", d.code)
	}

	var n int
	if err := h.env.Admin.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE action LIKE 'monitor.%'`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("expected create+update+delete audit entries, got %d (%v)", n, err)
	}
}

func TestValidation(t *testing.T) {
	h := newHarness(t)
	c := h.user("val@example.test", "Val")
	with := func(k string, v any) map[string]any {
		m := good()
		m[k] = v
		return m
	}
	cases := []struct {
		name   string
		body   any
		status int
		code   string
	}{
		{"private literal", with("target", "http://10.0.0.1/"), 422, "invalid_monitor"},
		{"metadata", with("target", "http://169.254.169.254/"), 422, "invalid_monitor"},
		{"loopback name", with("target", "http://localhost/"), 422, "invalid_monitor"},
		{"decimal ip", with("target", "http://2130706433/"), 422, "invalid_monitor"},
		{"resolves to private", with("target", "https://internal.example.test/"), 422, "invalid_monitor"},
		{"mixed public+metadata answer", with("target", "https://mixed.example.test/"), 422, "invalid_monitor"},
		{"userinfo", with("target", "https://u:p@ok.example.test/"), 422, "invalid_monitor"},
		{"file scheme", with("target", "file:///etc/passwd"), 422, "invalid_monitor"},
		{"heartbeat not yet", with("type", "heartbeat"), 422, "invalid_monitor"},
		{"unknown type", with("type", "icmp"), 422, "invalid_monitor"},
		{"empty name", with("name", " "), 422, "invalid_monitor"},
		{"control chars in name", with("name", "bad\x00name"), 422, "invalid_monitor"},
		{"huge name", with("name", strings.Repeat("n", 201)), 422, "invalid_monitor"},
		{"interval below plan", with("interval_s", 60), 402, "plan_limit"},
		{"interval too long", with("interval_s", 90000), 422, "invalid_monitor"},
		{"timeout > interval", with("timeout_s", 400), 422, "invalid_monitor"},
		{"timeout > 60", map[string]any{"name": "x", "type": "http", "target": "https://ok.example.test", "interval_s": 3600, "timeout_s": 61}, 422, "invalid_monitor"},
		{"one region", with("regions", []string{"eu"}), 422, "invalid_monitor"},
		{"unknown region", with("regions", []string{"eu", "mars"}), 422, "invalid_monitor"},
		{"duplicate region", with("regions", []string{"eu", "eu"}), 422, "invalid_monitor"},
		{"keyword missing", with("type", "keyword"), 422, "invalid_monitor"},
		{"config for wrong type", with("config", map[string]any{"keyword": "x"}), 422, "invalid_monitor"},
		{"unknown top-level field", with("tenant_id", uuid.New().String()), 400, "invalid_json"},
		{"id injection", with("id", uuid.New().String()), 400, "invalid_json"},
		{"not json", "{nope", 400, "invalid_json"},
	}
	for _, tc := range cases {
		r := c.do("POST", "/v1/monitors", tc.body)
		if r.code != tc.status || r.errCode() != tc.code {
			t.Errorf("%s: got %d %q (%s), want %d %q", tc.name, r.code, r.errCode(), r.body, tc.status, tc.code)
		}
	}
	var n int
	if err := h.env.Admin.QueryRow(context.Background(), `SELECT count(*) FROM monitors`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rejected requests must not create rows: %d %v", n, err)
	}
}

func TestPlanLimitsAndConcurrentCreation(t *testing.T) {
	h := newHarness(t)
	c := h.user("limit@example.test", "Limit")
	ctx := context.Background()

	// Free plan: 5 monitors. Fire 12 concurrent creations; exactly 5 may succeed.
	type result struct{ code int }
	ch := make(chan result, 12)
	for i := 0; i < 12; i++ {
		go func(i int) {
			body := good()
			body["name"] = fmt.Sprintf("m%d", i)
			cl := &client{h: h, ip: fmt.Sprintf("198.51.100.%d:1", i+1), cookie: c.cookie, csrf: c.csrf}
			ch <- result{cl.do("POST", "/v1/monitors", body).code}
		}(i)
	}
	created, limited := 0, 0
	for i := 0; i < 12; i++ {
		switch r := <-ch; r.code {
		case 201:
			created++
		case 402:
			limited++
		default:
			t.Errorf("unexpected status %d", r.code)
		}
	}
	if created != 5 || limited != 7 {
		t.Fatalf("created=%d limited=%d, want 5/7 (limit must hold under concurrency)", created, limited)
	}

	// Upgrading the plan lifts the limit and allows 1-minute checks.
	if _, err := h.env.Admin.Exec(ctx, `UPDATE tenants SET plan_id = 'team'`); err != nil {
		t.Fatal(err)
	}
	body := good()
	body["interval_s"] = 60
	if r := c.do("POST", "/v1/monitors", body); r.code != 201 {
		t.Fatalf("team plan: %d %s", r.code, r.body)
	}
}

func TestPaginationIsStableAndCapped(t *testing.T) {
	h := newHarness(t)
	c := h.user("page@example.test", "Page")
	if _, err := h.env.Admin.Exec(context.Background(), `UPDATE tenants SET plan_id = 'scale'`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7; i++ {
		b := good()
		b["name"] = fmt.Sprintf("m%02d", i)
		if r := c.do("POST", "/v1/monitors", b); r.code != 201 {
			t.Fatalf("create %d: %d %s", i, r.code, r.body)
		}
	}
	var names []string
	cursor := ""
	for page := 0; page < 10; page++ {
		path := "/v1/monitors?limit=3"
		if cursor != "" {
			path += "&after=" + cursor
		}
		r := c.do("GET", path, nil).json()
		for _, m := range r["monitors"].([]any) {
			names = append(names, m.(map[string]any)["name"].(string))
		}
		next, _ := r["next_cursor"].(string)
		if next == "" {
			break
		}
		cursor = next
	}
	if strings.Join(names, ",") != "m00,m01,m02,m03,m04,m05,m06" {
		t.Fatalf("pagination order/coverage: %v", names)
	}
	for _, bad := range []string{"limit=0", "limit=abc", "limit=-1", "after=not-a-uuid"} {
		if r := c.do("GET", "/v1/monitors?"+bad, nil); r.code != 400 {
			t.Errorf("%s accepted: %d", bad, r.code)
		}
	}
	if r := c.do("GET", "/v1/monitors?limit=100000", nil); r.code != 200 {
		t.Errorf("huge limit should be capped, not rejected: %d", r.code)
	}
}

func TestTenantIsolationAndRBAC(t *testing.T) {
	h := newHarness(t)
	a := h.user("a@example.test", "Team A")
	b := h.user("b@example.test", "Team B")

	cr := a.do("POST", "/v1/monitors", good())
	if cr.code != 201 {
		t.Fatalf("create: %d", cr.code)
	}
	id := cr.json()["id"].(string)

	// B cannot see, change or delete A's monitor.
	if r := b.do("GET", "/v1/monitors/"+id, nil); r.code != 404 {
		t.Errorf("B reads A's monitor: %d", r.code)
	}
	if r := b.do("PATCH", "/v1/monitors/"+id, map[string]any{"name": "pwn"}); r.code != 404 {
		t.Errorf("B patches A's monitor: %d", r.code)
	}
	if r := b.do("DELETE", "/v1/monitors/"+id, nil); r.code != 404 {
		t.Errorf("B deletes A's monitor: %d", r.code)
	}
	if ms := b.do("GET", "/v1/monitors", nil).json()["monitors"].([]any); len(ms) != 0 {
		t.Errorf("B lists %d monitors", len(ms))
	}
	var name string
	if err := h.env.Admin.QueryRow(context.Background(), `SELECT name FROM monitors WHERE id = $1`, id).Scan(&name); err != nil || name != "Website" {
		t.Fatalf("A's monitor was modified: %q %v", name, err)
	}

	// Role checks via API keys of each role.
	mk := func(role string) *client {
		r := a.do("POST", "/v1/api-keys", map[string]any{"name": role, "role": role})
		if r.code != 201 {
			t.Fatalf("key %s: %d %s", role, r.code, r.body)
		}
		return &client{h: h, ip: "203.0.113.50:1", bearer: r.json()["token"].(string)}
	}
	viewer, member := mk("viewer"), mk("member")
	if r := viewer.do("GET", "/v1/monitors/"+id, nil); r.code != 200 {
		t.Errorf("viewer read: %d", r.code)
	}
	for _, c := range []struct {
		name   string
		method string
		path   string
		body   any
	}{{"create", "POST", "/v1/monitors", good()}, {"patch", "PATCH", "/v1/monitors/" + id, map[string]any{"name": "x"}}, {"delete", "DELETE", "/v1/monitors/" + id, nil}} {
		if r := viewer.do(c.method, c.path, c.body); r.code != 403 {
			t.Errorf("viewer %s: %d", c.name, r.code)
		}
	}
	if r := member.do("PATCH", "/v1/monitors/"+id, map[string]any{"name": "by-member"}); r.code != 200 {
		t.Errorf("member write: %d %s", r.code, r.body)
	}

	// Anonymous and malformed ids.
	anon := &client{h: h, ip: "203.0.113.60:1"}
	if r := anon.do("GET", "/v1/monitors", nil); r.code != 401 {
		t.Errorf("anonymous: %d", r.code)
	}
	if r := a.do("GET", "/v1/monitors/not-a-uuid", nil); r.code != 404 {
		t.Errorf("bad id: %d", r.code)
	}
	// CSRF is enforced on writes for cookie sessions.
	bad := &client{h: h, ip: "203.0.113.70:1", cookie: a.cookie, csrf: "wrong"}
	if r := bad.do("POST", "/v1/monitors", good()); r.code != 403 {
		t.Errorf("write without a valid CSRF token: %d", r.code)
	}
}

func TestStoredConfigIsAlwaysNormalised(t *testing.T) {
	h := newHarness(t)
	c := h.user("norm@example.test", "Norm")
	r := c.do("POST", "/v1/monitors", map[string]any{"name": "kw", "type": "keyword", "target": "https://ok.example.test", "config": map[string]any{"keyword": "Welcome"}})
	if r.code != 201 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	var stored json.RawMessage
	if err := h.env.Admin.QueryRow(context.Background(), `SELECT config FROM monitors`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(stored, &m)
	if m["keyword"] != "Welcome" || m["max_body_bytes"] != float64(1<<20) || m["status_max"] != float64(399) {
		t.Fatalf("stored config: %s", stored)
	}
}
