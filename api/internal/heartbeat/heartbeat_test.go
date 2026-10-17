package heartbeat_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
)

var ctx = context.Background()

func create(t *testing.T, c *apitest.Client, name string, expected, grace int) (id, token string) {
	t.Helper()
	r := c.Do("POST", "/v1/monitors", map[string]any{"name": name, "type": "heartbeat", "config": map[string]any{"expected_every_s": expected, "grace_s": grace}})
	if r.Code != 201 {
		t.Fatalf("create heartbeat: %d %s", r.Code, r.Body)
	}
	return r.Str("id"), r.Str("ping_token")
}

func state(t *testing.T, h *apitest.Harness, id string) string {
	t.Helper()
	var s string
	if err := h.Env.Admin.QueryRow(ctx, `SELECT status FROM monitor_state WHERE monitor_id = $1`, id).Scan(&s); err != nil {
		return "(none)"
	}
	return s
}

func events(t *testing.T, h *apitest.Harness, id string) string {
	t.Helper()
	rows, err := h.Env.Admin.Query(ctx, `SELECT from_status || '>' || to_status FROM monitor_events WHERE monitor_id = $1 ORDER BY at, id`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return strings.Join(out, ",")
}

func TestCreateReturnsTokenOnceAndStoresOnlyItsHash(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	id, token := create(t, c, "nightly backup", 3600, 300)

	if len(token) != 43 {
		t.Fatalf("token: %q", token)
	}
	g := c.Do("GET", "/v1/monitors/"+id, nil)
	if g.Str("ping_token") != "" || strings.Contains(string(g.Body), token) {
		t.Fatalf("the token must never be returned again: %s", g.Body)
	}
	cfg := g.JSON()["config"].(map[string]any)
	if cfg["expected_every_s"] != float64(3600) || cfg["grace_s"] != float64(300) || g.Str("target") != "heartbeat" || g.Str("type") != "heartbeat" {
		t.Fatalf("monitor: %s", g.Body)
	}
	var hash []byte
	var expected, grace int
	if err := h.Env.Admin.QueryRow(ctx, `SELECT token_hash, expected_every_s, grace_s FROM heartbeats WHERE monitor_id = $1`, id).Scan(&hash, &expected, &grace); err != nil {
		t.Fatal(err)
	}
	if len(hash) != 32 || strings.Contains(string(hash), token) || expected != 3600 || grace != 300 {
		t.Fatalf("stored heartbeat: %x %d %d", hash, expected, grace)
	}

	for _, bad := range []map[string]any{
		{"name": "x", "type": "heartbeat"},
		{"name": "x", "type": "heartbeat", "config": map[string]any{"expected_every_s": 5}},
		{"name": "x", "type": "heartbeat", "target": "https://example.com", "config": map[string]any{"expected_every_s": 60}},
		{"name": "x", "type": "heartbeat", "config": map[string]any{"expected_every_s": 60, "keyword": "x"}},
	} {
		if r := c.Do("POST", "/v1/monitors", bad); r.Code != 422 {
			t.Errorf("%v accepted: %d", bad, r.Code)
		}
	}

	// Updating the schedule changes the heartbeat row too.
	if r := c.Do("PATCH", "/v1/monitors/"+id, map[string]any{"config": map[string]any{"expected_every_s": 7200, "grace_s": 0}}); r.Code != 200 {
		t.Fatalf("patch: %d %s", r.Code, r.Body)
	}
	if err := h.Env.Admin.QueryRow(ctx, `SELECT expected_every_s, grace_s FROM heartbeats WHERE monitor_id = $1`, id).Scan(&expected, &grace); err != nil || expected != 7200 || grace != 0 {
		t.Fatalf("heartbeat row after patch: %d %d %v", expected, grace, err)
	}
}

func TestPingFlow(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	id, token := create(t, c, "job", 3600, 60)
	anon := h.NewClient()

	r := anon.Do("GET", "/hb/"+token, nil)
	if r.Code != 200 || string(r.Body) != "ok\n" {
		t.Fatalf("ping: %d %q", r.Code, r.Body)
	}
	if r.Header.Get("Set-Cookie") != "" || r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("headers: %v", r.Header)
	}
	if state(t, h, id) != "up" || events(t, h, id) != "unknown>up" {
		t.Fatalf("after first ping: %s / %s", state(t, h, id), events(t, h, id))
	}
	if g := c.Do("GET", "/v1/monitors/"+id, nil); g.Str("last_ping_at") == "" {
		t.Fatalf("last_ping_at missing: %s", g.Body)
	}
	// POST works too and a repeated ping changes nothing.
	if r := anon.Do("POST", "/hb/"+token, nil); r.Code != 200 {
		t.Fatalf("POST ping: %d", r.Code)
	}
	if events(t, h, id) != "unknown>up" {
		t.Fatalf("a repeat ping must not create events: %s", events(t, h, id))
	}

	// The job reports its own failure.
	if r := anon.Do("POST", "/hb/"+token+"/fail", nil); r.Code != 200 || state(t, h, id) != "down" {
		t.Fatalf("fail: %d / %s", r.Code, state(t, h, id))
	}
	// The next success recovers it.
	if r := anon.Do("GET", "/hb/"+token, nil); r.Code != 200 || state(t, h, id) != "up" {
		t.Fatalf("recovery: %d / %s", r.Code, state(t, h, id))
	}
	if events(t, h, id) != "unknown>up,up>down,down>up" {
		t.Fatalf("events: %s", events(t, h, id))
	}

	for _, p := range []string{"/hb/short", "/hb/" + strings.Repeat("a", 43), "/hb/" + strings.Repeat("a", 44), "/hb/" + strings.Repeat("%25", 43), "/hb/" + token + "x"} {
		if r := h.NewClient().Do("GET", p, nil); r.Code != 404 {
			t.Errorf("%s -> %d", p, r.Code)
		}
	}
	if r := anon.Do("PUT", "/hb/"+token, nil); r.Code != 405 {
		t.Errorf("PUT -> %d", r.Code)
	}
	if r := anon.Do("DELETE", "/hb/"+token, nil); r.Code != 405 {
		t.Errorf("DELETE -> %d", r.Code)
	}
}

func TestSweepMarksOverdueMonitorsDownAndPingRecovers(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	id, token := create(t, c, "job", 60, 30)
	anon := h.NewClient()
	anon.Do("GET", "/hb/"+token, nil)
	sweep := func() int {
		n, err := h.Heartbeat.Sweep(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	h.Clock.Advance(80 * time.Second) // inside expected + grace (90 s)
	if sweep() != 0 || state(t, h, id) != "up" {
		t.Fatal("a ping inside its grace period must not alert")
	}
	h.Clock.Advance(20 * time.Second) // 100 s since the ping
	if sweep() != 1 || state(t, h, id) != "down" {
		t.Fatalf("overdue heartbeat must go down: %s", state(t, h, id))
	}
	if sweep() != 0 || events(t, h, id) != "unknown>up,up>down" {
		t.Fatalf("a second sweep must be a no-op: %s", events(t, h, id))
	}
	anon.Do("GET", "/hb/"+token, nil)
	if state(t, h, id) != "up" {
		t.Fatalf("ping must recover: %s", state(t, h, id))
	}
}

func TestNeverPingedMonitorGoesDownAfterTheDeadline(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	id, _ := create(t, c, "never", 60, 0)
	if n, err := h.Heartbeat.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("a brand-new heartbeat is not overdue yet: n=%d err=%v", n, err)
	}
	h.Clock.Advance(2 * time.Minute)
	if n, err := h.Heartbeat.Sweep(ctx); err != nil || n != 1 || state(t, h, id) != "down" {
		t.Fatalf("a heartbeat that never pinged must go down after expected+grace: n=%d err=%v state=%s", n, err, state(t, h, id))
	}
}

func TestPausedMonitorsAreNotSweptAndResumingGivesAFreshWindow(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	id, token := create(t, c, "job", 60, 0)
	h.NewClient().Do("GET", "/hb/"+token, nil)
	if r := c.Do("PATCH", "/v1/monitors/"+id, map[string]any{"paused": true}); r.Code != 200 {
		t.Fatalf("pause: %d", r.Code)
	}
	h.Clock.Advance(10 * time.Minute)
	if n, _ := h.Heartbeat.Sweep(ctx); n != 0 || state(t, h, id) != "up" {
		t.Fatalf("paused monitors must not be swept: n=%d state=%s", n, state(t, h, id))
	}
	// A ping while paused is recorded but does not touch the confirmed state.
	h.NewClient().Do("GET", "/hb/"+token, nil)
	if events(t, h, id) != "unknown>up" {
		t.Fatalf("events while paused: %s", events(t, h, id))
	}
	// Resuming bumps updated_at, which restarts the window instead of alerting on the old ping.
	if r := c.Do("PATCH", "/v1/monitors/"+id, map[string]any{"paused": false}); r.Code != 200 {
		t.Fatalf("resume: %d", r.Code)
	}
	if n, _ := h.Heartbeat.Sweep(ctx); n != 0 {
		t.Fatalf("a freshly resumed monitor must get a fresh window: %d", n)
	}
}

func TestRotatingTheTokenInvalidatesTheOldOne(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	id, old := create(t, c, "job", 3600, 60)
	viewer := h.APIKey(c, "viewer")
	if r := viewer.Do("POST", "/v1/monitors/"+id+"/rotate-token", nil); r.Code != 403 {
		t.Fatalf("viewer rotated a token: %d", r.Code)
	}
	r := c.Do("POST", "/v1/monitors/"+id+"/rotate-token", nil)
	fresh := r.Str("ping_token")
	if r.Code != 200 || len(fresh) != 43 || fresh == old {
		t.Fatalf("rotate: %d %s", r.Code, r.Body)
	}
	anon := h.NewClient()
	if r := anon.Do("GET", "/hb/"+old, nil); r.Code != 404 {
		t.Fatalf("old token still valid: %d", r.Code)
	}
	if r := anon.Do("GET", "/hb/"+fresh, nil); r.Code != 200 {
		t.Fatalf("new token: %d", r.Code)
	}
	// Non-heartbeat monitors have nothing to rotate.
	web := c.Do("POST", "/v1/monitors", map[string]any{"name": "web", "type": "http", "target": "https://example.com"})
	if web.Code == 201 {
		if r := c.Do("POST", "/v1/monitors/"+web.Str("id")+"/rotate-token", nil); r.Code != 404 {
			t.Fatalf("rotating a non-heartbeat monitor: %d", r.Code)
		}
	}
	// Another tenant cannot rotate it.
	other := h.User("other@example.test", "Other")
	if r := other.Do("POST", "/v1/monitors/"+id+"/rotate-token", nil); r.Code != 404 {
		t.Fatalf("cross-tenant rotate: %d", r.Code)
	}
}

func TestProbingUnknownTokensIsRateLimited(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	_, token := create(t, c, "job", 3600, 60)

	prober := h.NewClient()
	limited := false
	for i := 0; i < 40 && !limited; i++ {
		limited = prober.Do("GET", fmt.Sprintf("/hb/%043d", i), nil).Code == 429
	}
	if !limited {
		t.Fatal("token probing was never rate limited")
	}
	// Even a correct token is refused from the abusive address for a while; other addresses are unaffected.
	if r := prober.Do("GET", "/hb/"+token, nil); r.Code != 429 {
		t.Fatalf("abusive address got through: %d", r.Code)
	}
	if r := h.NewClient().Do("GET", "/hb/"+token, nil); r.Code != 200 {
		t.Fatalf("legitimate caller affected: %d", r.Code)
	}

	// One token cannot be hammered either.
	caller := h.NewClient()
	hit := false
	for i := 0; i < 30 && !hit; i++ {
		hit = caller.Do("GET", "/hb/"+token, nil).Code == 429
	}
	if !hit {
		t.Fatal("per-token limit never applied")
	}
}

func TestHeartbeatsAreNeverScheduledAsChecks(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	create(t, c, "job", 60, 0)
	h.Clock.Advance(time.Hour)
	if _, err := h.Env.Admin.Exec(ctx, `UPDATE monitors SET next_run_at = $1`, h.Clock.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n, err := h.Jobs.Enqueue(ctx, 100); err != nil || n != 0 {
		t.Fatalf("heartbeat monitors must never produce worker jobs: n=%d err=%v", n, err)
	}
}

func TestMissedHeartbeatOpensAnIncidentAndPingResolvesIt(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	id, token := create(t, c, "nightly backup", 60, 0)
	anon := h.NewClient()
	anon.Do("GET", "/hb/"+token, nil)
	if _, err := h.Processor.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := countIncidents(t, h, id); n != 0 {
		t.Fatalf("a healthy heartbeat opened %d incidents", n)
	}

	h.Clock.Advance(2 * time.Minute)
	if n, _ := h.Heartbeat.Sweep(ctx); n != 1 {
		t.Fatalf("sweep: %d", n)
	}
	st, err := h.Processor.Run(ctx)
	if err != nil || st.Opened != 1 {
		t.Fatalf("processor: %+v %v", st, err)
	}
	var title, state, source, body string
	if err := h.Env.Admin.QueryRow(ctx, `SELECT i.title, i.state, i.source, e.body FROM incidents i JOIN incident_events e ON e.incident_id = i.id AND e.kind = 'opened' WHERE i.monitor_id = $1`, id).
		Scan(&title, &state, &source, &body); err != nil {
		t.Fatal(err)
	}
	if title != "nightly backup is down" || state != "open" || source != "monitor" || !strings.Contains(body, "No heartbeat") {
		t.Fatalf("incident: %q %q %q %q", title, state, source, body)
	}

	anon.Do("GET", "/hb/"+token, nil)
	st, err = h.Processor.Run(ctx)
	if err != nil || st.Resolved != 1 {
		t.Fatalf("auto-resolve: %+v %v", st, err)
	}
	if err := h.Env.Admin.QueryRow(ctx, `SELECT state FROM incidents WHERE monitor_id = $1`, id).Scan(&state); err != nil || state != "resolved" {
		t.Fatalf("incident state after recovery: %q %v", state, err)
	}
}

func countIncidents(t *testing.T, h *apitest.Harness, monitor string) int {
	t.Helper()
	id, _ := uuid.Parse(monitor)
	var n int
	if err := h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM incidents WHERE monitor_id = $1`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
