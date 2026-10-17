package oncall_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
)

var ctx = context.Background()

type team struct {
	h        *apitest.Harness
	owner    *apitest.Client
	alice    *apitest.Client
	bob      *apitest.Client
	ownerID  uuid.UUID
	aliceID  uuid.UUID
	bobID    uuid.UUID
	tenantID uuid.UUID
}

func newTeam(t *testing.T) *team {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	alice := h.Member(owner, "alice@example.test", "member")
	bob := h.Member(owner, "bob@example.test", "member")
	tm := &team{h: h, owner: owner, alice: alice, bob: bob}
	tm.ownerID, tm.tenantID = owner.IDs()
	tm.aliceID, _ = alice.IDs()
	tm.bobID, _ = bob.IDs()
	return tm
}

func (tm *team) schedule(t *testing.T, body map[string]any) *apitest.Resp {
	t.Helper()
	return tm.owner.Do("POST", "/v1/oncall/schedules", body)
}

func (tm *team) rotation(shiftHours int, members ...uuid.UUID) map[string]any {
	ids := make([]string, len(members))
	for i, m := range members {
		ids[i] = m.String()
	}
	return map[string]any{"start_at": tm.h.Clock.Now().Add(-48 * time.Hour), "shift_hours": shiftHours, "handoff_time": "09:00", "member_ids": ids}
}

func TestCreateScheduleAndWhoIsOnCall(t *testing.T) {
	tm := newTeam(t)
	r := tm.schedule(t, map[string]any{"name": " Primary ", "time_zone": "Asia/Kolkata", "rotation": tm.rotation(24, tm.aliceID, tm.bobID)})
	if r.Code != 201 || r.Str("name") != "Primary" || r.Str("time_zone") != "Asia/Kolkata" {
		t.Fatalf("create: %d %s", r.Code, r.Body)
	}
	rot := r.JSON()["rotation"].(map[string]any)
	members := rot["members"].([]any)
	if len(members) != 2 || members[0].(map[string]any)["email"] != "alice@example.test" || rot["handoff_time"] != "09:00" {
		t.Fatalf("rotation: %v", rot)
	}
	on := r.JSON()["on_call"].(map[string]any)
	if on["user_id"] == nil || on["source"] != "rotation" || on["until"] == nil {
		t.Fatalf("on_call: %v", on)
	}
	id := r.Str("id")

	cur := tm.owner.Do("GET", "/v1/oncall/schedules/"+id+"/oncall", nil).JSON()
	if cur["user_id"] != on["user_id"] {
		t.Fatalf("GET oncall disagrees: %v vs %v", cur, on)
	}
	// Ask about a time before the rotation started: nobody.
	before := tm.h.Clock.Now().Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	if r := tm.owner.Do("GET", "/v1/oncall/schedules/"+id+"/oncall?at="+before, nil); r.Code != 200 || r.JSON()["user_id"] != nil {
		t.Fatalf("before start: %d %s", r.Code, r.Body)
	}
	if r := tm.owner.Do("GET", "/v1/oncall/schedules/"+id+"/oncall?at=garbage", nil); r.Code != 400 {
		t.Fatalf("bad time: %d", r.Code)
	}
}

func TestShiftsAndOverrides(t *testing.T) {
	tm := newTeam(t)
	id := tm.schedule(t, map[string]any{"name": "Primary", "time_zone": "UTC", "rotation": tm.rotation(24, tm.aliceID, tm.bobID)}).Str("id")

	shifts := tm.owner.Do("GET", "/v1/oncall/schedules/"+id+"/shifts", nil).JSON()["shifts"].([]any)
	if len(shifts) < 30 || len(shifts) > 32 {
		t.Fatalf("30-day window should list ~31 shifts, got %d", len(shifts))
	}
	first, second := shifts[0].(map[string]any), shifts[1].(map[string]any)
	if first["user_id"] == second["user_id"] || first["end"] != second["start"] {
		t.Fatalf("consecutive shifts must alternate and abut: %v %v", first, second)
	}
	if r := tm.owner.Do("GET", "/v1/oncall/schedules/"+id+"/shifts?from=2026-01-01T00:00:00Z&to=2028-01-01T00:00:00Z", nil); r.Code != 422 {
		t.Fatalf("window over a year: %d", r.Code)
	}

	// An override puts bob (or alice) on call regardless of the rotation, then expires.
	now := tm.h.Clock.Now()
	cur := tm.owner.Do("GET", "/v1/oncall/schedules/"+id+"/oncall", nil).JSON()["user_id"].(string)
	other := tm.bobID
	if cur == tm.bobID.String() {
		other = tm.aliceID
	}
	ov := tm.owner.Do("POST", "/v1/oncall/schedules/"+id+"/overrides", map[string]any{"user_id": other.String(), "starts_at": now.Add(-time.Hour), "ends_at": now.Add(2 * time.Hour)})
	if ov.Code != 201 {
		t.Fatalf("override: %d %s", ov.Code, ov.Body)
	}
	got := tm.owner.Do("GET", "/v1/oncall/schedules/"+id+"/oncall", nil).JSON()
	if got["user_id"] != other.String() || got["source"] != "override" {
		t.Fatalf("with override: %v", got)
	}
	if n := len(tm.owner.Do("GET", "/v1/oncall/schedules/"+id, nil).JSON()["overrides"].([]any)); n != 1 {
		t.Fatalf("overrides in schedule view: %d", n)
	}
	tm.h.Clock.Advance(3 * time.Hour)
	tm.owner.Do("GET", "/v1/me", nil)
	if got := tm.owner.Do("GET", "/v1/oncall/schedules/"+id+"/oncall", nil).JSON(); got["source"] != "rotation" {
		t.Fatalf("after the override ended: %v", got)
	}
	if d := tm.owner.Do("DELETE", "/v1/oncall/schedules/"+id+"/overrides/"+ov.Str("id"), nil); d.Code != 204 {
		t.Fatalf("delete override: %d", d.Code)
	}
	if d := tm.owner.Do("DELETE", "/v1/oncall/schedules/"+id+"/overrides/"+ov.Str("id"), nil); d.Code != 404 {
		t.Fatalf("second delete: %d", d.Code)
	}
}

func TestScheduleAPIValidation(t *testing.T) {
	tm := newTeam(t)
	outsider := tm.h.User("outsider@example.test", "Elsewhere")
	outsiderID, _ := outsider.IDs()
	rot := func(mod func(map[string]any)) map[string]any {
		r := tm.rotation(24, tm.aliceID, tm.bobID)
		mod(r)
		return r
	}
	bad := map[string]map[string]any{
		"empty name":     {"name": " ", "time_zone": "UTC"},
		"bad zone":       {"name": "x", "time_zone": "Mars/Base"},
		"local zone":     {"name": "x", "time_zone": "Local"},
		"no zone":        {"name": "x"},
		"no start":       {"name": "x", "time_zone": "UTC", "rotation": rot(func(m map[string]any) { delete(m, "start_at") })},
		"zero shift":     {"name": "x", "time_zone": "UTC", "rotation": rot(func(m map[string]any) { m["shift_hours"] = 0 })},
		"bad handoff":    {"name": "x", "time_zone": "UTC", "rotation": rot(func(m map[string]any) { m["handoff_time"] = "9am" })},
		"no members":     {"name": "x", "time_zone": "UTC", "rotation": rot(func(m map[string]any) { m["member_ids"] = []string{} })},
		"duplicate":      {"name": "x", "time_zone": "UTC", "rotation": rot(func(m map[string]any) { m["member_ids"] = []string{tm.aliceID.String(), tm.aliceID.String()} })},
		"foreign member": {"name": "x", "time_zone": "UTC", "rotation": rot(func(m map[string]any) { m["member_ids"] = []string{tm.aliceID.String(), outsiderID.String()} })},
		"unknown member": {"name": "x", "time_zone": "UTC", "rotation": rot(func(m map[string]any) { m["member_ids"] = []string{uuid.NewString()} })},
	}
	for name, body := range bad {
		if r := tm.schedule(t, body); r.Code != 422 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	if n := len(tm.owner.Do("GET", "/v1/oncall/schedules", nil).JSON()["schedules"].([]any)); n != 0 {
		t.Fatalf("rejected requests left %d schedules", n)
	}

	id := tm.schedule(t, map[string]any{"name": "ok", "time_zone": "UTC"}).Str("id")
	now := tm.h.Clock.Now()
	for name, body := range map[string]map[string]any{
		"override foreign user": {"user_id": outsiderID.String(), "starts_at": now, "ends_at": now.Add(time.Hour)},
		"end before start":      {"user_id": tm.aliceID.String(), "starts_at": now.Add(time.Hour), "ends_at": now},
		"already ended":         {"user_id": tm.aliceID.String(), "starts_at": now.Add(-2 * time.Hour), "ends_at": now.Add(-time.Hour)},
		"too long":              {"user_id": tm.aliceID.String(), "starts_at": now, "ends_at": now.Add(40 * 24 * time.Hour)},
		"missing times":         {"user_id": tm.aliceID.String()},
	} {
		if r := tm.owner.Do("POST", "/v1/oncall/schedules/"+id+"/overrides", body); r.Code != 422 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	if r := tm.owner.Do("POST", "/v1/oncall/schedules", map[string]any{"name": "x", "time_zone": "UTC", "tenant_id": uuid.NewString()}); r.Code != 400 {
		t.Errorf("unknown field: %d", r.Code)
	}
	// An empty schedule has nobody on call.
	if cur := tm.owner.Do("GET", "/v1/oncall/schedules/"+id+"/oncall", nil).JSON(); cur["user_id"] != nil {
		t.Errorf("empty schedule: %v", cur)
	}
}

func TestScheduleLimit(t *testing.T) {
	tm := newTeam(t)
	for i := 0; i < 25; i++ {
		if r := tm.schedule(t, map[string]any{"name": fmt.Sprintf("s%02d", i), "time_zone": "UTC"}); r.Code != 201 {
			t.Fatalf("schedule %d: %d %s", i, r.Code, r.Body)
		}
	}
	if r := tm.schedule(t, map[string]any{"name": "26th", "time_zone": "UTC"}); r.Code != 422 {
		t.Fatalf("limit: %d", r.Code)
	}
}

func TestReplaceAndDelete(t *testing.T) {
	tm := newTeam(t)
	id := tm.schedule(t, map[string]any{"name": "a", "time_zone": "UTC", "rotation": tm.rotation(24, tm.aliceID, tm.bobID)}).Str("id")
	r := tm.owner.Do("PUT", "/v1/oncall/schedules/"+id, map[string]any{"name": "b", "time_zone": "Europe/Berlin", "rotation": tm.rotation(12, tm.bobID)})
	if r.Code != 200 || r.Str("name") != "b" || r.Str("time_zone") != "Europe/Berlin" {
		t.Fatalf("replace: %d %s", r.Code, r.Body)
	}
	rot := r.JSON()["rotation"].(map[string]any)
	if len(rot["members"].([]any)) != 1 || rot["shift_hours"] != float64(12) {
		t.Fatalf("rotation after replace: %v", rot)
	}
	var rotations int
	if err := tm.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM oncall_rotations WHERE schedule_id = $1`, id).Scan(&rotations); err != nil || rotations != 1 {
		t.Fatalf("rotations: %d %v", rotations, err)
	}
	if r := tm.owner.Do("PUT", "/v1/oncall/schedules/"+id, map[string]any{"name": "c", "time_zone": "UTC"}); r.Code != 200 || r.JSON()["rotation"] != nil {
		t.Fatalf("replace without a rotation removes it: %d %s", r.Code, r.Body)
	}
	if r := tm.owner.Do("PUT", "/v1/oncall/schedules/"+uuid.NewString(), map[string]any{"name": "c", "time_zone": "UTC"}); r.Code != 404 {
		t.Fatalf("unknown schedule: %d", r.Code)
	}
	if d := tm.owner.Do("DELETE", "/v1/oncall/schedules/"+id, nil); d.Code != 204 {
		t.Fatalf("delete: %d", d.Code)
	}
	if g := tm.owner.Do("GET", "/v1/oncall/schedules/"+id, nil); g.Code != 404 {
		t.Fatalf("get after delete: %d", g.Code)
	}
}

func TestRBACAndIsolation(t *testing.T) {
	tm := newTeam(t)
	id := tm.schedule(t, map[string]any{"name": "a", "time_zone": "UTC", "rotation": tm.rotation(24, tm.aliceID)}).Str("id")
	viewer := tm.h.APIKey(tm.owner, "viewer")
	if r := viewer.Do("GET", "/v1/oncall/schedules/"+id, nil); r.Code != 200 {
		t.Errorf("viewer read: %d", r.Code)
	}
	for name, r := range map[string]*apitest.Resp{
		"create":   viewer.Do("POST", "/v1/oncall/schedules", map[string]any{"name": "x", "time_zone": "UTC"}),
		"replace":  viewer.Do("PUT", "/v1/oncall/schedules/"+id, map[string]any{"name": "x", "time_zone": "UTC"}),
		"delete":   viewer.Do("DELETE", "/v1/oncall/schedules/"+id, nil),
		"override": viewer.Do("POST", "/v1/oncall/schedules/"+id+"/overrides", map[string]any{"user_id": tm.aliceID.String()}),
	} {
		if r.Code != 403 {
			t.Errorf("viewer %s: %d", name, r.Code)
		}
	}
	other := tm.h.User("other@example.test", "Other")
	for name, r := range map[string]*apitest.Resp{
		"get":     other.Do("GET", "/v1/oncall/schedules/"+id, nil),
		"who":     other.Do("GET", "/v1/oncall/schedules/"+id+"/oncall", nil),
		"shifts":  other.Do("GET", "/v1/oncall/schedules/"+id+"/shifts", nil),
		"delete":  other.Do("DELETE", "/v1/oncall/schedules/"+id, nil),
		"replace": other.Do("PUT", "/v1/oncall/schedules/"+id, map[string]any{"name": "pwn", "time_zone": "UTC"}),
	} {
		if r.Code != 404 {
			t.Errorf("cross-tenant %s: %d %s", name, r.Code, r.Body)
		}
	}
	if n := len(other.Do("GET", "/v1/oncall/schedules", nil).JSON()["schedules"].([]any)); n != 0 {
		t.Errorf("other tenant lists %d schedules", n)
	}
}

func slackChannel(t *testing.T, c *apitest.Client, name string) string {
	t.Helper()
	r := c.Do("POST", "/v1/alert-channels", map[string]any{"name": name, "kind": "slack", "config": map[string]any{"webhook_url": "https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXXXXXX"}})
	if r.Code != 201 {
		t.Fatalf("channel: %d %s", r.Code, r.Body)
	}
	return r.Str("id")
}

func TestContactChannels(t *testing.T) {
	tm := newTeam(t)
	ch1, ch2 := slackChannel(t, tm.owner, "a"), slackChannel(t, tm.owner, "b")
	unverified := tm.owner.Do("POST", "/v1/alert-channels", map[string]any{"name": "mail", "kind": "email", "config": map[string]any{"to": "x@example.com"}}).Str("id")

	if r := tm.alice.Do("PUT", "/v1/me/contacts", map[string]any{"channel_ids": []string{ch1, ch2}}); r.Code != 204 {
		t.Fatalf("set: %d %s", r.Code, r.Body)
	}
	got := tm.alice.Do("GET", "/v1/me/contacts", nil).JSON()["channel_ids"].([]any)
	if len(got) != 2 || got[0] != ch1 || got[1] != ch2 {
		t.Fatalf("contacts (ordered): %v", got)
	}
	// Bob's list is his own.
	if got := tm.bob.Do("GET", "/v1/me/contacts", nil).JSON()["channel_ids"].([]any); len(got) != 0 {
		t.Fatalf("bob sees %v", got)
	}
	for name, ids := range map[string][]string{
		"unverified channel": {unverified}, "unknown channel": {uuid.NewString()}, "duplicate": {ch1, ch1},
		"too many": {ch1, ch2, slackChannel(t, tm.owner, "c"), slackChannel(t, tm.owner, "d"), slackChannel(t, tm.owner, "e"), slackChannel(t, tm.owner, "f")},
	} {
		if r := tm.alice.Do("PUT", "/v1/me/contacts", map[string]any{"channel_ids": ids}); r.Code != 422 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	// A failed replacement leaves the previous list untouched.
	if got := tm.alice.Do("GET", "/v1/me/contacts", nil).JSON()["channel_ids"].([]any); len(got) != 2 {
		t.Fatalf("contacts changed by a failed request: %v", got)
	}
	// Contacts belong to people, not API keys.
	key := tm.h.APIKey(tm.owner, "admin")
	if r := key.Do("PUT", "/v1/me/contacts", map[string]any{"channel_ids": []string{ch1}}); r.Code != 403 {
		t.Errorf("API key set contacts: %d", r.Code)
	}
	// Another team's channel cannot be attached.
	other := tm.h.User("other@example.test", "Other")
	theirs := slackChannel(t, other, "theirs")
	if r := tm.alice.Do("PUT", "/v1/me/contacts", map[string]any{"channel_ids": []string{theirs}}); r.Code != 422 {
		t.Errorf("foreign channel: %d", r.Code)
	}
}
