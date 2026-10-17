package incidents_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
	"github.com/vel-app/vel/api/internal/incidents"
)

var ctx = context.Background()

func open(t *testing.T, c *apitest.Client, title string) string {
	t.Helper()
	r := c.Do("POST", "/v1/incidents", map[string]any{"title": title, "severity": "major"})
	if r.Code != 201 {
		t.Fatalf("create incident: %d %s", r.Code, r.Body)
	}
	return r.Str("id")
}

func TestManualLifecycleOverHTTP(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	uid, _ := owner.IDs()

	r := owner.Do("POST", "/v1/incidents", map[string]any{"title": "  Checkout is slow  ", "severity": "critical", "note": "customers report timeouts"})
	if r.Code != 201 || r.Str("title") != "Checkout is slow" || r.Str("state") != "open" || r.Str("source") != "manual" || r.Str("severity") != "critical" {
		t.Fatalf("create: %d %s", r.Code, r.Body)
	}
	id := r.Str("id")

	ack := owner.Do("POST", "/v1/incidents/"+id+"/acknowledge", map[string]any{"note": "looking now"})
	if ack.Code != 200 || ack.Str("state") != "acknowledged" || ack.Str("owner_user_id") != uid.String() || ack.Str("acknowledged_at") == "" {
		t.Fatalf("acknowledge: %d %s", ack.Code, ack.Body)
	}
	if r := owner.Do("POST", "/v1/incidents/"+id+"/mitigate", nil); r.Code != 200 || r.Str("state") != "mitigated" || r.Str("mitigated_at") == "" {
		t.Fatalf("mitigate (no body): %d %s", r.Code, r.Body)
	}
	if r := owner.Do("POST", "/v1/incidents/"+id+"/resolve", map[string]any{"note": "rolled back the deploy"}); r.Code != 200 || r.Str("state") != "resolved" || r.Str("resolved_at") == "" {
		t.Fatalf("resolve: %d %s", r.Code, r.Body)
	}

	// Terminal: no transitions, no edits; notes are still allowed (postmortem context).
	for _, a := range []string{"acknowledge", "mitigate", "resolve"} {
		if r := owner.Do("POST", "/v1/incidents/"+id+"/"+a, nil); r.Code != 409 || r.ErrCode() != "invalid_transition" {
			t.Errorf("%s after resolve: %d %s", a, r.Code, r.Body)
		}
	}
	if r := owner.Do("PATCH", "/v1/incidents/"+id, map[string]any{"severity": "minor"}); r.Code != 409 {
		t.Errorf("patch after resolve: %d", r.Code)
	}
	if r := owner.Do("POST", "/v1/incidents/"+id+"/notes", map[string]any{"body": "root cause: bad migration"}); r.Code != 201 {
		t.Errorf("note after resolve: %d %s", r.Code, r.Body)
	}

	d := owner.Do("GET", "/v1/incidents/"+id, nil)
	var kinds []string
	for _, e := range d.JSON()["events"].([]any) {
		kinds = append(kinds, e.(map[string]any)["kind"].(string))
	}
	if strings.Join(kinds, ",") != "opened,acknowledged,mitigated,resolved,note" {
		t.Fatalf("timeline: %v", kinds)
	}
	first := d.JSON()["events"].([]any)[0].(map[string]any)
	if first["body"] != "customers report timeouts" || first["actor_kind"] != "user" || first["actor_id"] != uid.String() {
		t.Fatalf("first event: %v", first)
	}

	// Audit trail: one entry per action, in the tenant's chain.
	var n int
	if err := h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action LIKE 'incident.%'`).Scan(&n); err != nil || n != 5 {
		t.Fatalf("incident audit entries: %d %v", n, err)
	}
}

func TestStateMachineIsEnforced(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	_, tenantID := owner.IDs()
	legal := map[string][]string{
		"open":         {"acknowledged", "mitigated", "resolved"},
		"acknowledged": {"mitigated", "resolved"},
		"mitigated":    {"resolved"},
		"resolved":     {},
	}
	all := []string{"open", "acknowledged", "mitigated", "resolved"}
	for from, tos := range legal {
		for _, to := range all {
			id := uuid.MustParse(open(t, owner, "m-"+from+"-"+to))
			if _, err := h.Env.Admin.Exec(ctx, `UPDATE incidents SET state = $2 WHERE id = $1`, id, from); err != nil {
				t.Fatal(err)
			}
			_, err := h.Incidents.Transition(ctx, tenantID, id, to, incidents.Actor{Kind: "system"}, "")
			want := false
			for _, ok := range tos {
				want = want || ok == to
			}
			if want != (err == nil) || (!want && !errors.Is(err, incidents.ErrInvalidTransition)) {
				t.Errorf("%s -> %s: err=%v, legal=%v", from, to, err, want)
			}
		}
	}
	if _, err := h.Incidents.Transition(ctx, tenantID, uuid.New(), "acknowledged", incidents.Actor{Kind: "system"}, ""); !errors.Is(err, incidents.ErrNotFound) {
		t.Errorf("unknown incident: %v", err)
	}
	if _, err := h.Incidents.Transition(ctx, tenantID, uuid.New(), "closed", incidents.Actor{Kind: "system"}, ""); err == nil {
		t.Error("unknown target state accepted")
	}
}

func TestConcurrentAcknowledgeHasExactlyOneWinner(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	id := open(t, owner, "race")
	var wg sync.WaitGroup
	codes := make(chan int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		c := &apitest.Client{H: h, IP: fmt.Sprintf("198.51.100.%d:1", i+1), Cookie: owner.Cookie, CSRF: owner.CSRF}
		go func() {
			defer wg.Done()
			codes <- c.Do("POST", "/v1/incidents/"+id+"/acknowledge", nil).Code
		}()
	}
	wg.Wait()
	close(codes)
	ok, conflict := 0, 0
	for c := range codes {
		switch c {
		case 200:
			ok++
		case 409:
			conflict++
		default:
			t.Errorf("unexpected status %d", c)
		}
	}
	if ok != 1 || conflict != 7 {
		t.Fatalf("winners=%d conflicts=%d", ok, conflict)
	}
	var events int
	if err := h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM incident_events WHERE incident_id = $1 AND kind = 'acknowledged'`, id).Scan(&events); err != nil || events != 1 {
		t.Fatalf("acknowledged events: %d %v", events, err)
	}
}

func TestValidation(t *testing.T) {
	h := apitest.New(t)
	a := h.User("a@example.test", "A")
	b := h.User("b@example.test", "B")
	mon := b.Do("POST", "/v1/monitors", map[string]any{"name": "theirs", "type": "http", "target": "https://example.com"})
	if mon.Code != 201 {
		t.Fatalf("monitor: %d", mon.Code)
	}
	bUser, _ := b.IDs()

	bad := []struct {
		name string
		body map[string]any
	}{
		{"empty title", map[string]any{"title": "  "}},
		{"huge title", map[string]any{"title": strings.Repeat("t", 301)}},
		{"control chars", map[string]any{"title": "bad\x00title"}},
		{"bad severity", map[string]any{"title": "x", "severity": "apocalyptic"}},
		{"foreign monitor", map[string]any{"title": "x", "monitor_id": mon.Str("id")}},
		{"huge note", map[string]any{"title": "x", "note": strings.Repeat("n", 5001)}},
	}
	for _, c := range bad {
		if r := a.Do("POST", "/v1/incidents", c.body); r.Code != 422 || r.ErrCode() != "invalid_incident" {
			t.Errorf("%s: %d %s", c.name, r.Code, r.Body)
		}
	}
	if r := a.Do("POST", "/v1/incidents", map[string]any{"title": "x", "tenant_id": uuid.NewString()}); r.Code != 400 {
		t.Errorf("unknown field: %d", r.Code)
	}

	id := open(t, a, "valid")
	if r := a.Do("PATCH", "/v1/incidents/"+id, map[string]any{"owner_user_id": bUser.String()}); r.Code != 422 {
		t.Errorf("owner from another team: %d %s", r.Code, r.Body)
	}
	if r := a.Do("PATCH", "/v1/incidents/"+id, map[string]any{"owner_user_id": uuid.NewString(), "clear_owner": true}); r.Code != 422 {
		t.Errorf("conflicting owner fields: %d", r.Code)
	}
	if r := a.Do("PATCH", "/v1/incidents/"+id, map[string]any{"severity": "nope"}); r.Code != 422 {
		t.Errorf("bad severity patch: %d", r.Code)
	}
	if r := a.Do("POST", "/v1/incidents/"+id+"/notes", map[string]any{"body": ""}); r.Code != 422 {
		t.Errorf("empty note: %d", r.Code)
	}
	if r := a.Do("GET", "/v1/incidents?state=bogus", nil); r.Code != 422 {
		t.Errorf("bad state filter: %d", r.Code)
	}
	if r := a.Do("GET", "/v1/incidents/not-a-uuid", nil); r.Code != 404 {
		t.Errorf("bad id: %d", r.Code)
	}

	// One unresolved incident per monitor, also for manual ones.
	own := a.Do("POST", "/v1/monitors", map[string]any{"name": "mine", "type": "http", "target": "https://example.com"})
	first := a.Do("POST", "/v1/incidents", map[string]any{"title": "x", "monitor_id": own.Str("id")})
	second := a.Do("POST", "/v1/incidents", map[string]any{"title": "y", "monitor_id": own.Str("id")})
	if first.Code != 201 || second.Code != 422 {
		t.Errorf("duplicate unresolved incident for one monitor: %d then %d", first.Code, second.Code)
	}
}

func TestPatchTimelineAndOwner(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	mate := h.Member(owner, "mate@example.test", "member")
	mateID, _ := mate.IDs()
	id := open(t, owner, "orig")

	r := owner.Do("PATCH", "/v1/incidents/"+id, map[string]any{"title": "renamed", "severity": "minor", "owner_user_id": mateID.String()})
	if r.Code != 200 || r.Str("title") != "renamed" || r.Str("severity") != "minor" || r.Str("owner_user_id") != mateID.String() {
		t.Fatalf("patch: %d %s", r.Code, r.Body)
	}
	if r := owner.Do("PATCH", "/v1/incidents/"+id, map[string]any{"clear_owner": true}); r.Code != 200 || r.JSON()["owner_user_id"] != nil {
		t.Fatalf("clear owner: %d %s", r.Code, r.Body)
	}
	events := owner.Do("GET", "/v1/incidents/"+id, nil).JSON()["events"].([]any)
	var kinds []string
	for _, e := range events {
		kinds = append(kinds, e.(map[string]any)["kind"].(string))
	}
	if strings.Join(kinds, ",") != "opened,title_changed,severity_changed,owner_changed,owner_changed" {
		t.Fatalf("timeline: %v", kinds)
	}
	// A member who acknowledges an unowned incident becomes its owner.
	if r := mate.Do("POST", "/v1/incidents/"+id+"/acknowledge", nil); r.Code != 200 || r.Str("owner_user_id") != mateID.String() {
		t.Fatalf("member ack: %d %s", r.Code, r.Body)
	}
}

func TestListFilteringAndPagination(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	var ids []string
	for i := 0; i < 5; i++ {
		ids = append(ids, open(t, owner, fmt.Sprintf("i%d", i)))
	}
	owner.Do("POST", "/v1/incidents/"+ids[0]+"/resolve", nil)
	owner.Do("POST", "/v1/incidents/"+ids[1]+"/acknowledge", nil)

	count := func(q string) int {
		return len(owner.Do("GET", "/v1/incidents"+q, nil).JSON()["incidents"].([]any))
	}
	if count("") != 5 || count("?state=active") != 4 || count("?state=resolved") != 1 || count("?state=acknowledged") != 1 || count("?state=open") != 3 {
		t.Fatalf("filters: all=%d active=%d resolved=%d ack=%d open=%d", count(""), count("?state=active"), count("?state=resolved"), count("?state=acknowledged"), count("?state=open"))
	}
	// Newest first, stable cursor pagination.
	var seen []string
	cursor := ""
	for page := 0; page < 10; page++ {
		path := "/v1/incidents?limit=2"
		if cursor != "" {
			path += "&after=" + cursor
		}
		body := owner.Do("GET", path, nil).JSON()
		for _, it := range body["incidents"].([]any) {
			seen = append(seen, it.(map[string]any)["title"].(string))
		}
		next, _ := body["next_cursor"].(string)
		if next == "" {
			break
		}
		cursor = next
	}
	if strings.Join(seen, ",") != "i4,i3,i2,i1,i0" {
		t.Fatalf("pagination order: %v", seen)
	}
}

func TestRBACAndTenantIsolation(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	other := h.User("other@example.test", "Other")
	id := open(t, owner, "secret outage")

	viewer := h.APIKey(owner, "viewer")
	member := h.APIKey(owner, "member")
	if r := viewer.Do("GET", "/v1/incidents/"+id, nil); r.Code != 200 {
		t.Errorf("viewer read: %d", r.Code)
	}
	for name, req := range map[string]func() *apitest.Resp{
		"create":      func() *apitest.Resp { return viewer.Do("POST", "/v1/incidents", map[string]any{"title": "x"}) },
		"acknowledge": func() *apitest.Resp { return viewer.Do("POST", "/v1/incidents/"+id+"/acknowledge", nil) },
		"patch":       func() *apitest.Resp { return viewer.Do("PATCH", "/v1/incidents/"+id, map[string]any{"title": "x"}) },
		"note": func() *apitest.Resp {
			return viewer.Do("POST", "/v1/incidents/"+id+"/notes", map[string]any{"body": "x"})
		},
	} {
		if r := req(); r.Code != 403 {
			t.Errorf("viewer %s: %d", name, r.Code)
		}
	}
	// An API key acts as an "api" actor and is audited as such.
	if r := member.Do("POST", "/v1/incidents/"+id+"/acknowledge", nil); r.Code != 200 || r.JSON()["owner_user_id"] != nil {
		t.Fatalf("member key ack: %d %s", r.Code, r.Body)
	}
	var kind string
	if err := h.Env.Admin.QueryRow(ctx, `SELECT actor_kind FROM incident_events WHERE incident_id = $1 AND kind = 'acknowledged'`, id).Scan(&kind); err != nil || kind != "api" {
		t.Fatalf("event actor: %q %v", kind, err)
	}
	if err := h.Env.Admin.QueryRow(ctx, `SELECT actor_kind FROM audit_log WHERE action = 'incident.acknowledged'`).Scan(&kind); err != nil || kind != "api_key" {
		t.Fatalf("audit actor: %q %v", kind, err)
	}

	// The other team cannot see or touch it.
	for _, req := range []*apitest.Resp{
		other.Do("GET", "/v1/incidents/"+id, nil),
		other.Do("POST", "/v1/incidents/"+id+"/resolve", nil),
		other.Do("PATCH", "/v1/incidents/"+id, map[string]any{"title": "pwn"}),
		other.Do("POST", "/v1/incidents/"+id+"/notes", map[string]any{"body": "x"}),
	} {
		if req.Code != 404 {
			t.Errorf("cross-tenant access: %d %s", req.Code, req.Body)
		}
	}
	if n := len(other.Do("GET", "/v1/incidents", nil).JSON()["incidents"].([]any)); n != 0 {
		t.Errorf("other team lists %d incidents", n)
	}
	if r := h.NewClient().Do("GET", "/v1/incidents", nil); r.Code != 401 {
		t.Errorf("anonymous: %d", r.Code)
	}
}
