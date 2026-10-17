package postmortem_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
)

var ctx = context.Background()

func resolvedIncident(t *testing.T, h *apitest.Harness, c *apitest.Client) string {
	t.Helper()
	id := c.Do("POST", "/v1/incidents", map[string]any{"title": "Checkout is down", "severity": "critical", "note": "customers report errors"}).Str("id")
	h.Clock.Advance(5 * time.Minute)
	c.Do("POST", "/v1/incidents/"+id+"/acknowledge", map[string]any{"note": "on it"})
	h.Clock.Advance(40 * time.Minute)
	if r := c.Do("POST", "/v1/incidents/"+id+"/resolve", map[string]any{"note": "rolled back"}); r.Code != 200 {
		t.Fatalf("resolve: %d %s", r.Code, r.Body)
	}
	return id
}

func TestGenerateRequiresAResolvedIncident(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	open := c.Do("POST", "/v1/incidents", map[string]any{"title": "still open"}).Str("id")
	if r := c.Do("POST", "/v1/incidents/"+open+"/postmortem", nil); r.Code != 409 || r.ErrCode() != "incident_not_resolved" {
		t.Fatalf("open incident: %d %s", r.Code, r.Body)
	}
	if r := c.Do("GET", "/v1/incidents/"+open+"/postmortem", nil); r.Code != 404 {
		t.Fatalf("no postmortem yet: %d", r.Code)
	}
	if r := c.Do("POST", "/v1/incidents/"+uuid.NewString()+"/postmortem", nil); r.Code != 404 {
		t.Fatalf("unknown incident: %d", r.Code)
	}
}

func TestGenerateEditAndRegenerate(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	id := resolvedIncident(t, h, c)

	r := c.Do("POST", "/v1/incidents/"+id+"/postmortem", nil)
	if r.Code != 200 {
		t.Fatalf("generate: %d %s", r.Code, r.Body)
	}
	draft := r.Str("draft")
	for _, want := range []string{"# Postmortem: Checkout is down", "| Duration | 45m |", "| Time to acknowledge | 5m |", "customers report errors", "rolled back", "## Root cause"} {
		if !strings.Contains(draft, want) {
			t.Errorf("draft lacks %q\n%s", want, draft)
		}
	}
	if r.JSON()["published"] != false || r.Str("root_cause") != "" || len(r.JSON()["action_items"].([]any)) != 0 {
		t.Fatalf("a fresh postmortem has empty human fields: %s", r.Body)
	}

	teammate := h.Member(c, "mate@example.test", "member")
	mateID, _ := teammate.IDs()
	up := c.Do("PUT", "/v1/incidents/"+id+"/postmortem", map[string]any{
		"root_cause": "A migration locked the orders table.", "impact": "Checkout failed for 45 minutes.",
		"action_items": []map[string]any{{"title": "Add lock timeout to migrations", "owner_user_id": mateID.String(), "due_date": "2026-11-01"}, {"title": "Alert on lock waits", "done": true}},
	})
	if up.Code != 200 || up.Str("root_cause") != "A migration locked the orders table." || len(up.JSON()["action_items"].([]any)) != 2 {
		t.Fatalf("update: %d %s", up.Code, up.Body)
	}
	// Publishing is a separate, explicit step.
	if r := c.Do("PUT", "/v1/incidents/"+id+"/postmortem", map[string]any{"published": true}); r.Code != 200 || r.JSON()["published"] != true {
		t.Fatalf("publish: %d %s", r.Code, r.Body)
	}
	// Regenerating refreshes the draft but never touches what people wrote.
	if _, err := h.Env.Admin.Exec(ctx, `UPDATE postmortems SET draft = 'stale' WHERE incident_id = $1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	h.Clock.Advance(time.Hour)
	c.Do("GET", "/v1/me", nil)
	re := c.Do("POST", "/v1/incidents/"+id+"/postmortem", nil)
	if re.Code != 200 || re.Str("draft") == "stale" || re.Str("root_cause") != "A migration locked the orders table." || len(re.JSON()["action_items"].([]any)) != 2 || re.JSON()["published"] != true {
		t.Fatalf("regenerate: %d %s", re.Code, re.Body)
	}
	var n int
	if err := h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action LIKE 'postmortem.%'`).Scan(&n); err != nil || n != 4 {
		t.Fatalf("audit entries: %d %v", n, err)
	}
	if g := c.Do("GET", "/v1/incidents/"+id+"/postmortem", nil); g.Code != 200 || g.Str("root_cause") == "" {
		t.Fatalf("get: %d", g.Code)
	}
}

func TestUpdateValidation(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	other := h.User("other@example.test", "Other")
	otherID, _ := other.IDs()
	id := resolvedIncident(t, h, c)
	c.Do("POST", "/v1/incidents/"+id+"/postmortem", nil)

	items := make([]map[string]any, 51)
	for i := range items {
		items[i] = map[string]any{"title": "x"}
	}
	bad := map[string]map[string]any{
		"publish without root cause": {"published": true},
		"root cause too long":        {"root_cause": strings.Repeat("r", 10001)},
		"impact too long":            {"impact": strings.Repeat("i", 5001)},
		"control characters":         {"root_cause": "bad\x00text"},
		"empty action title":         {"action_items": []map[string]any{{"title": "  "}}},
		"long action title":          {"action_items": []map[string]any{{"title": strings.Repeat("t", 201)}}},
		"bad due date":               {"action_items": []map[string]any{{"title": "x", "due_date": "next week"}}},
		"foreign owner":              {"action_items": []map[string]any{{"title": "x", "owner_user_id": otherID.String()}}},
		"too many items":             {"action_items": items},
		"unknown field":              {"title": "hijack"},
	}
	for name, body := range bad {
		if r := c.Do("PUT", "/v1/incidents/"+id+"/postmortem", body); r.Code != 422 && r.Code != 400 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	if g := c.Do("GET", "/v1/incidents/"+id+"/postmortem", nil); g.Str("root_cause") != "" || g.JSON()["published"] != false {
		t.Fatalf("rejected requests changed the postmortem: %s", g.Body)
	}
}

func TestRBACAndIsolation(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	other := h.User("other@example.test", "Other")
	viewer := h.APIKey(owner, "viewer") // minting keys needs a fresh session, so do it before the clock moves
	id := resolvedIncident(t, h, owner)
	owner.Do("POST", "/v1/incidents/"+id+"/postmortem", nil)

	if r := viewer.Do("GET", "/v1/incidents/"+id+"/postmortem", nil); r.Code != 200 {
		t.Errorf("viewer read: %d", r.Code)
	}
	if r := viewer.Do("POST", "/v1/incidents/"+id+"/postmortem", nil); r.Code != 403 {
		t.Errorf("viewer generate: %d", r.Code)
	}
	if r := viewer.Do("PUT", "/v1/incidents/"+id+"/postmortem", map[string]any{"root_cause": "x"}); r.Code != 403 {
		t.Errorf("viewer edit: %d", r.Code)
	}
	for name, r := range map[string]*apitest.Resp{
		"get":      other.Do("GET", "/v1/incidents/"+id+"/postmortem", nil),
		"generate": other.Do("POST", "/v1/incidents/"+id+"/postmortem", nil),
		"edit":     other.Do("PUT", "/v1/incidents/"+id+"/postmortem", map[string]any{"root_cause": "pwn"}),
	} {
		if r.Code != 404 {
			t.Errorf("cross-tenant %s: %d", name, r.Code)
		}
	}
	if r := h.NewClient().Do("GET", "/v1/incidents/"+id+"/postmortem", nil); r.Code != 401 {
		t.Errorf("anonymous: %d", r.Code)
	}
}
