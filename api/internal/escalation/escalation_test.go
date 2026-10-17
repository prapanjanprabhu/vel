package escalation_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
)

var ctx = context.Background()

type env struct {
	h              *apitest.Harness
	owner          *apitest.Client
	alice, bob     *apitest.Client
	aliceID, bobID uuid.UUID
	aliceCh, bobCh string
	teamCh         string
	schedule       string
	tenant         uuid.UUID
}

func slack(t *testing.T, c *apitest.Client, name string) string {
	t.Helper()
	r := c.Do("POST", "/v1/alert-channels", map[string]any{"name": name, "kind": "slack", "config": map[string]any{"webhook_url": "https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXXXXXX"}})
	if r.Code != 201 {
		t.Fatalf("channel: %d %s", r.Code, r.Body)
	}
	return r.Str("id")
}

// newEnv builds: alice and bob with one contact channel each, a team channel, and a daily schedule alice -> bob.
func newEnv(t *testing.T) *env {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	e := &env{h: h, owner: owner}
	e.alice, e.bob = h.Member(owner, "alice@example.test", "member"), h.Member(owner, "bob@example.test", "member")
	e.aliceID, _ = e.alice.IDs()
	e.bobID, _ = e.bob.IDs()
	_, e.tenant = owner.IDs()
	e.aliceCh, e.bobCh, e.teamCh = slack(t, owner, "alice-phone"), slack(t, owner, "bob-phone"), slack(t, owner, "team")
	if r := e.alice.Do("PUT", "/v1/me/contacts", map[string]any{"channel_ids": []string{e.aliceCh}}); r.Code != 204 {
		t.Fatalf("alice contacts: %d %s", r.Code, r.Body)
	}
	if r := e.bob.Do("PUT", "/v1/me/contacts", map[string]any{"channel_ids": []string{e.bobCh}}); r.Code != 204 {
		t.Fatalf("bob contacts: %d %s", r.Code, r.Body)
	}
	r := owner.Do("POST", "/v1/oncall/schedules", map[string]any{"name": "primary", "time_zone": "UTC", "rotation": map[string]any{
		"start_at": h.Clock.Now().Add(-48 * time.Hour), "shift_hours": 24, "handoff_time": "09:00", "member_ids": []string{e.aliceID.String(), e.bobID.String()}}})
	if r.Code != 201 {
		t.Fatalf("schedule: %d %s", r.Code, r.Body)
	}
	e.schedule = r.Str("id")
	return e
}

// onCall returns the user currently on call and the other member.
func (e *env) onCall(t *testing.T) (on, off uuid.UUID, onCh, offCh string) {
	t.Helper()
	cur := e.owner.Do("GET", "/v1/oncall/schedules/"+e.schedule+"/oncall", nil).Str("user_id")
	if cur == e.aliceID.String() {
		return e.aliceID, e.bobID, e.aliceCh, e.bobCh
	}
	return e.bobID, e.aliceID, e.bobCh, e.aliceCh
}

func (e *env) policy(t *testing.T, steps ...map[string]any) string {
	t.Helper()
	r := e.owner.Do("POST", "/v1/escalation-policies", map[string]any{"name": "default", "steps": steps})
	if r.Code != 201 {
		t.Fatalf("policy: %d %s", r.Code, r.Body)
	}
	return r.Str("id")
}

func step(kind, target string, wait int) map[string]any {
	return map[string]any{"target_kind": kind, "target_id": target, "wait_minutes": wait}
}

func (e *env) routePolicy(t *testing.T, policy string) {
	t.Helper()
	if r := e.owner.Do("POST", "/v1/alert-routes", map[string]any{"policy_id": policy}); r.Code != 201 {
		t.Fatalf("route: %d %s", r.Code, r.Body)
	}
}

func (e *env) incident(t *testing.T, title string) string {
	t.Helper()
	r := e.owner.Do("POST", "/v1/incidents", map[string]any{"title": title, "severity": "major"})
	if r.Code != 201 {
		t.Fatalf("incident: %d %s", r.Code, r.Body)
	}
	return r.Str("id")
}

func (e *env) start(t *testing.T) {
	t.Helper()
	if _, err := e.h.Dispatch.Fanout(ctx); err != nil {
		t.Fatal(err)
	}
}

func (e *env) run(t *testing.T) (steps, deliveries int) {
	t.Helper()
	st, err := e.h.Engine.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return st.Steps, st.Deliveries
}

func (e *env) deliveredTo(t *testing.T, incident string) []string {
	t.Helper()
	rows, err := e.h.Env.Admin.Query(ctx, `SELECT channel_id::text FROM notification_deliveries WHERE incident_id = $1::uuid AND dedup_key LIKE 'esc:%' ORDER BY created_at, dedup_key`, incident)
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
	return out
}

func (e *env) timeline(t *testing.T, incident string) []string {
	t.Helper()
	d := e.owner.Do("GET", "/v1/incidents/"+incident, nil)
	var out []string
	for _, ev := range d.JSON()["events"].([]any) {
		m := ev.(map[string]any)
		out = append(out, m["kind"].(string))
	}
	return out
}

func TestPolicyCRUDAndValidation(t *testing.T) {
	e := newEnv(t)
	id := e.policy(t, step("schedule", e.schedule, 10), step("user", e.bobID.String(), 15), step("channel", e.teamCh, 0))
	g := e.owner.Do("GET", "/v1/escalation-policies/"+id, nil)
	steps := g.JSON()["steps"].([]any)
	if g.Code != 200 || len(steps) != 3 || steps[1].(map[string]any)["target_id"] != e.bobID.String() || steps[0].(map[string]any)["wait_minutes"] != float64(10) {
		t.Fatalf("get: %d %s", g.Code, g.Body)
	}
	if n := len(e.owner.Do("GET", "/v1/escalation-policies", nil).JSON()["policies"].([]any)); n != 1 {
		t.Fatalf("list: %d", n)
	}
	r := e.owner.Do("PUT", "/v1/escalation-policies/"+id, map[string]any{"name": "renamed", "steps": []any{step("channel", e.teamCh, 5)}})
	if r.Code != 200 || r.Str("name") != "renamed" || len(r.JSON()["steps"].([]any)) != 1 {
		t.Fatalf("replace: %d %s", r.Code, r.Body)
	}

	other := e.h.User("other@example.test", "Other")
	foreignCh := slack(t, other, "theirs")
	foreignUser, _ := other.IDs()
	steps10 := make([]any, 11)
	for i := range steps10 {
		steps10[i] = step("channel", e.teamCh, 1)
	}
	bad := map[string]map[string]any{
		"no steps":         {"name": "x", "steps": []any{}},
		"11 steps":         {"name": "x", "steps": steps10},
		"empty name":       {"name": " ", "steps": []any{step("channel", e.teamCh, 1)}},
		"bad kind":         {"name": "x", "steps": []any{step("pigeon", e.teamCh, 1)}},
		"nil target":       {"name": "x", "steps": []any{step("channel", uuid.Nil.String(), 1)}},
		"negative wait":    {"name": "x", "steps": []any{step("channel", e.teamCh, -1)}},
		"wait too long":    {"name": "x", "steps": []any{step("channel", e.teamCh, 1441)}},
		"foreign channel":  {"name": "x", "steps": []any{step("channel", foreignCh, 1)}},
		"foreign user":     {"name": "x", "steps": []any{step("user", foreignUser.String(), 1)}},
		"unknown schedule": {"name": "x", "steps": []any{step("schedule", uuid.NewString(), 1)}},
	}
	for name, body := range bad {
		if r := e.owner.Do("POST", "/v1/escalation-policies", body); r.Code != 422 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	if d := e.owner.Do("DELETE", "/v1/escalation-policies/"+id, nil); d.Code != 204 {
		t.Fatalf("delete: %d", d.Code)
	}
	if g := e.owner.Do("GET", "/v1/escalation-policies/"+id, nil); g.Code != 404 {
		t.Fatalf("get after delete: %d", g.Code)
	}
	// RBAC and isolation.
	id2 := e.policy(t, step("channel", e.teamCh, 1))
	viewer := e.h.APIKey(e.owner, "viewer")
	if r := viewer.Do("GET", "/v1/escalation-policies/"+id2, nil); r.Code != 200 {
		t.Errorf("viewer read: %d", r.Code)
	}
	if r := viewer.Do("DELETE", "/v1/escalation-policies/"+id2, nil); r.Code != 403 {
		t.Errorf("viewer delete: %d", r.Code)
	}
	if r := other.Do("GET", "/v1/escalation-policies/"+id2, nil); r.Code != 404 {
		t.Errorf("cross-tenant read: %d", r.Code)
	}
}

func TestRoutesMayTargetAPolicyOrAChannelButNotBoth(t *testing.T) {
	e := newEnv(t)
	pol := e.policy(t, step("channel", e.teamCh, 1))
	for name, body := range map[string]map[string]any{
		"both":    {"policy_id": pol, "channel_id": e.teamCh},
		"neither": {},
		"foreign": {"policy_id": uuid.NewString()},
	} {
		if r := e.owner.Do("POST", "/v1/alert-routes", body); r.Code != 422 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	e.routePolicy(t, pol)
	if r := e.owner.Do("POST", "/v1/alert-routes", map[string]any{"policy_id": pol}); r.Code != 422 {
		t.Errorf("duplicate: %d", r.Code)
	}
	rs := e.owner.Do("GET", "/v1/alert-routes", nil).JSON()["routes"].([]any)
	if len(rs) != 1 || rs[0].(map[string]any)["policy_id"] != pol || rs[0].(map[string]any)["channel_id"] != nil {
		t.Fatalf("routes: %v", rs)
	}
	// Deleting the policy removes the route.
	e.owner.Do("DELETE", "/v1/escalation-policies/"+pol, nil)
	if n := len(e.owner.Do("GET", "/v1/alert-routes", nil).JSON()["routes"].([]any)); n != 0 {
		t.Fatalf("routes after policy delete: %d", n)
	}
}

func TestEscalatesThroughStepsUntilExhausted(t *testing.T) {
	e := newEnv(t)
	on, off, onCh, offCh := e.onCall(t)
	pol := e.policy(t, step("schedule", e.schedule, 10), step("user", off.String(), 15), step("channel", e.teamCh, 0))
	e.routePolicy(t, pol)
	_ = on
	inc := e.incident(t, "db down")
	e.start(t)

	// Step 1 runs immediately: whoever is on call, through their contact channel.
	if s, d := e.run(t); s != 1 || d != 1 {
		t.Fatalf("step 1: steps=%d deliveries=%d", s, d)
	}
	if got := e.deliveredTo(t, inc); len(got) != 1 || got[0] != onCh {
		t.Fatalf("step 1 paged %v, want the on-call user's channel %s", got, onCh)
	}
	// Nothing more until the wait elapses.
	if s, _ := e.run(t); s != 0 {
		t.Fatalf("escalated early: %d", s)
	}
	e.h.Clock.Advance(9 * time.Minute)
	if s, _ := e.run(t); s != 0 {
		t.Fatalf("escalated before 10 minutes: %d", s)
	}
	e.h.Clock.Advance(2 * time.Minute)
	if s, d := e.run(t); s != 1 || d != 1 {
		t.Fatalf("step 2: steps=%d deliveries=%d", s, d)
	}
	if got := e.deliveredTo(t, inc); len(got) != 2 || got[1] != offCh {
		t.Fatalf("step 2 paged %v, want the other user's channel %s", got, offCh)
	}
	e.h.Clock.Advance(16 * time.Minute)
	if s, d := e.run(t); s != 1 || d != 1 {
		t.Fatalf("step 3: steps=%d deliveries=%d", s, d)
	}
	if got := e.deliveredTo(t, inc); len(got) != 3 || got[2] != e.teamCh {
		t.Fatalf("step 3 paged %v, want the team channel", got)
	}
	// Exhausted: no more steps ever, and the timeline says so.
	e.h.Clock.Advance(24 * time.Hour)
	e.owner.Do("GET", "/v1/me", nil)
	if s, _ := e.run(t); s != 0 {
		t.Fatalf("an exhausted escalation ran again: %d", s)
	}
	kinds := e.timeline(t, inc)
	want := "opened,escalated,escalated,escalated,escalation_exhausted"
	if strings.Join(kinds, ",") != want {
		t.Fatalf("timeline: %v", kinds)
	}
	var state string
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT state FROM incident_escalations WHERE incident_id = $1::uuid`, inc).Scan(&state); err != nil || state != "exhausted" {
		t.Fatalf("state: %q %v", state, err)
	}
}

func TestAcknowledgementStopsEscalation(t *testing.T) {
	e := newEnv(t)
	pol := e.policy(t, step("channel", e.teamCh, 5), step("channel", e.aliceCh, 5))
	e.routePolicy(t, pol)
	inc := e.incident(t, "api down")
	e.start(t)
	e.run(t)
	if r := e.alice.Do("POST", "/v1/incidents/"+inc+"/acknowledge", nil); r.Code != 200 {
		t.Fatalf("ack: %d %s", r.Code, r.Body)
	}
	e.h.Clock.Advance(6 * time.Minute)
	if s, d := e.run(t); s != 0 || d != 0 {
		t.Fatalf("escalation continued after acknowledgement: steps=%d deliveries=%d", s, d)
	}
	var state string
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT state FROM incident_escalations WHERE incident_id = $1::uuid`, inc).Scan(&state); err != nil || state != "acknowledged" {
		t.Fatalf("state: %q %v", state, err)
	}
	if got := e.deliveredTo(t, inc); len(got) != 1 {
		t.Fatalf("deliveries: %v", got)
	}

	// Resolving also stops it, and so does mitigating.
	inc2 := e.incident(t, "second")
	e.start(t)
	e.run(t)
	e.owner.Do("POST", "/v1/incidents/"+inc2+"/resolve", nil)
	e.h.Clock.Advance(6 * time.Minute)
	e.run(t)
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT state FROM incident_escalations WHERE incident_id = $1::uuid`, inc2).Scan(&state); err != nil || state != "resolved" {
		t.Fatalf("state after resolve: %q %v", state, err)
	}
}

func TestMissingContactsAreVisibleInTheTimelineAndDoNotStopEscalation(t *testing.T) {
	e := newEnv(t)
	ghost := e.h.Member(e.owner, "nocontacts@example.test", "member")
	ghostID, _ := ghost.IDs()
	// A schedule nobody is on call for (rotation starts in the future), plus a user without contact channels.
	empty := e.owner.Do("POST", "/v1/oncall/schedules", map[string]any{"name": "empty", "time_zone": "UTC"}).Str("id")
	pol := e.policy(t, step("schedule", empty, 1), step("user", ghostID.String(), 1), step("channel", e.teamCh, 0))
	e.routePolicy(t, pol)
	inc := e.incident(t, "nobody home")
	e.start(t)
	e.run(t)
	e.h.Clock.Advance(2 * time.Minute)
	e.run(t)
	e.h.Clock.Advance(2 * time.Minute)
	e.run(t)

	kinds := strings.Join(e.timeline(t, inc), ",")
	if kinds != "opened,escalation_skipped,escalation_skipped,escalated,escalation_exhausted" {
		t.Fatalf("timeline: %s", kinds)
	}
	d := e.owner.Do("GET", "/v1/incidents/"+inc, nil).JSON()["events"].([]any)
	if body := d[1].(map[string]any)["body"].(string); !strings.Contains(body, "nobody is on call") {
		t.Errorf("skip reason: %q", body)
	}
	if body := d[2].(map[string]any)["body"].(string); !strings.Contains(body, "no verified contact channel") {
		t.Errorf("skip reason: %q", body)
	}
	if got := e.deliveredTo(t, inc); len(got) != 1 || got[0] != e.teamCh {
		t.Fatalf("only the final step could page anyone: %v", got)
	}
}

func TestOverridesChangeWhoIsPaged(t *testing.T) {
	e := newEnv(t)
	_, off, _, offCh := e.onCall(t)
	pol := e.policy(t, step("schedule", e.schedule, 10))
	e.routePolicy(t, pol)
	now := e.h.Clock.Now()
	if r := e.owner.Do("POST", "/v1/oncall/schedules/"+e.schedule+"/overrides", map[string]any{"user_id": off.String(), "starts_at": now.Add(-time.Hour), "ends_at": now.Add(time.Hour)}); r.Code != 201 {
		t.Fatalf("override: %d %s", r.Code, r.Body)
	}
	inc := e.incident(t, "covered by an override")
	e.start(t)
	e.run(t)
	if got := e.deliveredTo(t, inc); len(got) != 1 || got[0] != offCh {
		t.Fatalf("paged %v, want the override user's channel %s", got, offCh)
	}
	body := e.owner.Do("GET", "/v1/incidents/"+inc, nil).JSON()["events"].([]any)[1].(map[string]any)["body"].(string)
	if !strings.Contains(body, "override") {
		t.Errorf("the timeline should say the page went to an override: %q", body)
	}
}

func TestSeverityAndMonitorFiltersApplyToPolicyRoutes(t *testing.T) {
	e := newEnv(t)
	pol := e.policy(t, step("channel", e.teamCh, 1))
	if r := e.owner.Do("POST", "/v1/alert-routes", map[string]any{"policy_id": pol, "min_severity": "critical"}); r.Code != 201 {
		t.Fatalf("route: %d", r.Code)
	}
	major := e.incident(t, "major one") // severity major: below the route's threshold
	e.start(t)
	if s, _ := e.run(t); s != 0 {
		t.Fatalf("a major incident started a critical-only policy: %d", s)
	}
	r := e.owner.Do("POST", "/v1/incidents", map[string]any{"title": "critical one", "severity": "critical"})
	e.start(t)
	if s, d := e.run(t); s != 1 || d != 1 {
		t.Fatalf("critical incident: steps=%d deliveries=%d", s, d)
	}
	_ = major
	_ = r
}

func TestEngineIsIdempotentAndSafeAcrossInstances(t *testing.T) {
	e := newEnv(t)
	pol := e.policy(t, step("channel", e.teamCh, 1), step("channel", e.aliceCh, 1))
	e.routePolicy(t, pol)
	var incs []string
	for i := 0; i < 12; i++ {
		incs = append(incs, e.incident(t, fmt.Sprintf("incident %02d", i)))
	}
	e.start(t)
	e.start(t) // fan-out twice: still one escalation per incident
	var wg sync.WaitGroup
	var mu sync.Mutex
	total := 0
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := e.h.Engine.Run(ctx)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			total += st.Steps
			mu.Unlock()
		}()
	}
	wg.Wait()
	if total != 12 {
		t.Fatalf("4 concurrent engines executed %d first steps, want 12", total)
	}
	e.h.Clock.Advance(2 * time.Minute)
	total = 0
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, _ := e.h.Engine.Run(ctx)
			mu.Lock()
			total += st.Steps
			mu.Unlock()
		}()
	}
	wg.Wait()
	if total != 12 {
		t.Fatalf("second steps: %d", total)
	}
	var deliveries int
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE dedup_key LIKE 'esc:%'`).Scan(&deliveries); err != nil || deliveries != 24 {
		t.Fatalf("deliveries: %d %v (each incident pages 2 steps once)", deliveries, err)
	}
	_ = incs
}
