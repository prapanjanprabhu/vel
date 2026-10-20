package billing_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
	"github.com/vel-app/vel/api/internal/billing"
)

var ctx = context.Background()

// ---- signature and parsing (no database) -------------------------------------------------------------

func TestSignatureVerification(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"id":"evt_1"}`)
	good := billing.Sign("whsec_first_secret_000", now, body)
	other := billing.Sign("whsec_second_secret_00", now, body)
	for name, c := range map[string]struct {
		secrets []string
		header  string
		body    []byte
		now     time.Time
		want    error
	}{
		"valid":                 {[]string{"whsec_first_secret_000"}, good, body, now, nil},
		"rotation, old secret":  {[]string{"whsec_second_secret_00", "whsec_first_secret_000"}, good, body, now, nil},
		"rotation, new secret":  {[]string{"whsec_first_secret_000", "whsec_second_secret_00"}, other, body, now, nil},
		"two signatures":        {[]string{"whsec_first_secret_000"}, good + ",v1=" + strings.Repeat("ab", 32), body, now, nil},
		"just inside tolerance": {[]string{"whsec_first_secret_000"}, good, body, now.Add(299 * time.Second), nil},
		"wrong secret":          {[]string{"whsec_third_secret_000"}, good, body, now, billing.ErrBadSignature},
		"tampered body":         {[]string{"whsec_first_secret_000"}, good, []byte(`{"id":"evt_2"}`), now, billing.ErrBadSignature},
		"replayed later":        {[]string{"whsec_first_secret_000"}, good, body, now.Add(301 * time.Second), billing.ErrSignatureStale},
		"from the future":       {[]string{"whsec_first_secret_000"}, good, body, now.Add(-301 * time.Second), billing.ErrSignatureStale},
		"no header":             {[]string{"whsec_first_secret_000"}, "", body, now, billing.ErrSignatureMissing},
		"no v1":                 {[]string{"whsec_first_secret_000"}, "t=1800000000", body, now, billing.ErrSignatureMissing},
		"no timestamp":          {[]string{"whsec_first_secret_000"}, "v1=" + strings.Repeat("ab", 32), body, now, billing.ErrSignatureMissing},
		"garbage":               {[]string{"whsec_first_secret_000"}, "t=abc,v1=zz", body, now, billing.ErrSignatureMissing},
		"short signature":       {[]string{"whsec_first_secret_000"}, "t=1800000000,v1=abcd", body, now, billing.ErrSignatureMissing},
		"no secrets configured": {nil, good, body, now, billing.ErrNoSecret},
	} {
		if got := billing.VerifySignature(c.secrets, c.header, c.body, c.now); !errors.Is(got, c.want) {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}

func TestParseEvent(t *testing.T) {
	sub := `{"id":"evt_1","type":"customer.subscription.updated","created":1800000000,"data":{"object":{"id":"sub_1","customer":"cus_1","status":"active","cancel_at_period_end":true,
	  "current_period_end":1900000000,"metadata":{"tenant_id":"t-1"},"items":{"data":[{"price":{"id":"price_a"}}]}}}}`
	ev, err := billing.ParseEvent([]byte(sub))
	if err != nil || ev.Object.ID != "sub_1" || ev.Object.PriceID != "price_a" || !ev.Object.CancelAtPeriodEnd || ev.Object.CurrentPeriodEnd.Unix() != 1900000000 || ev.Object.TenantID != "t-1" || ev.Created.Unix() != 1800000000 {
		t.Fatalf("%+v %v", ev, err)
	}
	// Newer API versions keep the period end on the subscription item.
	item := `{"id":"evt_2","type":"customer.subscription.created","created":1,"data":{"object":{"id":"sub_2","customer":"cus_2","status":"active","items":{"data":[{"current_period_end":1950000000,"price":{"id":"price_b"}}]}}}}`
	if ev, err := billing.ParseEvent([]byte(item)); err != nil || ev.Object.CurrentPeriodEnd.Unix() != 1950000000 {
		t.Fatalf("item period: %+v %v", ev, err)
	}
	inv := `{"id":"evt_3","type":"invoice.payment_failed","created":5,"data":{"object":{"id":"in_1","customer":"cus_1","parent":{"subscription_details":{"subscription":"sub_9"}}}}}`
	if ev, err := billing.ParseEvent([]byte(inv)); err != nil || ev.Object.Subscription != "sub_9" {
		t.Fatalf("invoice: %+v %v", ev, err)
	}
	for name, bad := range map[string]string{"not json": `x`, "no id": `{"type":"a","created":1}`, "no type": `{"id":"a","created":1}`, "no time": `{"id":"a","type":"b"}`,
		"long id": `{"id":"` + strings.Repeat("a", 200) + `","type":"b","created":1}`, "bad object": `{"id":"a","type":"b","created":1,"data":{"object":[1]}}`,
		"long field": `{"id":"a","type":"b","created":1,"data":{"object":{"id":"` + strings.Repeat("s", 300) + `"}}}`} {
		if _, err := billing.ParseEvent([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestEntitlement(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) *time.Time { x := now.Add(-d); return &x }
	for name, c := range map[string]struct {
		s    billing.SubState
		want string
	}{
		"active":               {billing.SubState{Status: "active", PaidPlan: "team"}, "team"},
		"trialing":             {billing.SubState{Status: "trialing", PaidPlan: "scale"}, "scale"},
		"past due, in grace":   {billing.SubState{Status: "past_due", PaidPlan: "team", PastDueSince: ago(3 * 24 * time.Hour)}, "team"},
		"past due, grace over": {billing.SubState{Status: "past_due", PaidPlan: "team", PastDueSince: ago(8 * 24 * time.Hour)}, "free"},
		"past due, no start":   {billing.SubState{Status: "past_due", PaidPlan: "team"}, "free"},
		"unpaid":               {billing.SubState{Status: "unpaid", PaidPlan: "team"}, "free"},
		"canceled":             {billing.SubState{Status: "canceled", PaidPlan: "team"}, "free"},
		"incomplete":           {billing.SubState{Status: "incomplete", PaidPlan: "team"}, "free"},
		"active but unmapped":  {billing.SubState{Status: "active"}, "free"},
		"unknown status":       {billing.SubState{Status: "whatever", PaidPlan: "scale"}, "free"},
	} {
		if got := billing.Entitled(c.s, now); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// ---- end to end ----------------------------------------------------------------------------------------

type env struct {
	h      *apitest.Harness
	owner  *apitest.Client
	tenant uuid.UUID
	n      int
}

func newEnv(t *testing.T) *env {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	_, tenant := owner.IDs()
	return &env{h: h, owner: owner, tenant: tenant}
}

type obj map[string]any

func (e *env) sub(id, customer, status, price string, tenant uuid.UUID, extra obj) obj {
	o := obj{"id": id, "customer": customer, "status": status, "cancel_at_period_end": false, "current_period_end": e.h.Clock.Now().Add(30 * 24 * time.Hour).Unix(),
		"metadata": obj{"tenant_id": tenant.String()}, "items": obj{"data": []obj{{"price": obj{"id": price}}}}}
	for k, v := range extra {
		o[k] = v
	}
	return o
}

// deliver posts a signed event; created is the provider's timestamp for it.
func (e *env) deliver(typ string, created time.Time, object obj, eventID ...string) *apitest.Resp {
	e.n++
	id := fmt.Sprintf("evt_%d", e.n)
	if len(eventID) > 0 {
		id = eventID[0]
	}
	body, _ := json.Marshal(obj{"id": id, "type": typ, "created": created.Unix(), "data": obj{"object": object}})
	return e.post(body, billing.Sign(apitest.WebhookSecret, e.h.Clock.Now(), body))
}

func (e *env) post(body []byte, sig string) *apitest.Resp {
	req := httptest.NewRequest("POST", "/v1/billing/webhook/stripe", strings.NewReader(string(body)))
	req.RemoteAddr = "203.0.113.9:4000"
	if sig != "" {
		req.Header.Set("Stripe-Signature", sig)
	}
	rec := httptest.NewRecorder()
	e.h.Handler.ServeHTTP(rec, req)
	return &apitest.Resp{Code: rec.Code, Body: rec.Body.Bytes(), Header: rec.Header()}
}

func (e *env) plan(t *testing.T) string {
	t.Helper()
	var p string
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT plan_id FROM tenants WHERE id = $1`, e.tenant).Scan(&p); err != nil {
		t.Fatal(err)
	}
	return p
}

func (e *env) changes(t *testing.T) int {
	t.Helper()
	var n int
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action = 'billing.plan.change'`, e.tenant).Scan(&n)
	return n
}

func outcome(r *apitest.Resp) string { return r.Str("outcome") }

func TestForgedAndMalformedWebhooksChangeNothing(t *testing.T) {
	e := newEnv(t)
	now := e.h.Clock.Now()
	body, _ := json.Marshal(obj{"id": "evt_f", "type": "customer.subscription.created", "created": now.Unix(),
		"data": obj{"object": e.sub("sub_f", "cus_f", "active", "price_team_test", e.tenant, nil)}})
	bad := map[string]*apitest.Resp{
		"no signature":    e.post(body, ""),
		"wrong secret":    e.post(body, billing.Sign("whsec_not_the_secret_0", now, body)),
		"tampered body":   e.post(append([]byte(" "), body...), billing.Sign(apitest.WebhookSecret, now, body)),
		"stale signature": e.post(body, billing.Sign(apitest.WebhookSecret, now.Add(-10*time.Minute), body)),
		"garbage header":  e.post(body, "t=1,v1=nothex"),
	}
	first := string(bad["no signature"].Body)
	for name, r := range bad {
		if r.Code != 400 || string(r.Body) != first {
			t.Errorf("%s: %d %s (all rejections must look the same)", name, r.Code, r.Body)
		}
	}
	// A signed but unparseable body is also rejected the same way, and nothing was stored.
	junk := []byte(`{"not":"an event"}`)
	if r := e.post(junk, billing.Sign(apitest.WebhookSecret, now, junk)); r.Code != 400 {
		t.Errorf("junk event: %d", r.Code)
	}
	if e.plan(t) != "free" {
		t.Fatal("a forged webhook changed the plan")
	}
	var n int
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM billing_events`).Scan(&n)
	if n != 0 {
		t.Fatalf("rejected deliveries were stored: %d", n)
	}
	big := make([]byte, 300<<10)
	if r := e.post(big, billing.Sign(apitest.WebhookSecret, now, big)); r.Code != 413 {
		t.Errorf("oversized body: %d", r.Code)
	}
	if r := e.h.NewClient().Do("GET", "/v1/billing/webhook/stripe", nil); r.Code != 405 && r.Code != 404 {
		t.Errorf("GET on the webhook: %d", r.Code)
	}
}

func TestSubscriptionLifecycleMovesThePlan(t *testing.T) {
	e := newEnv(t)
	now := e.h.Clock.Now()
	if r := e.deliver("customer.subscription.created", now, e.sub("sub_1", "cus_1", "active", "price_team_test", e.tenant, nil)); r.Code != 200 || outcome(r) != "applied" {
		t.Fatalf("created: %d %s", r.Code, r.Body)
	}
	if e.plan(t) != "team" || e.changes(t) != 1 {
		t.Fatalf("plan %s, changes %d", e.plan(t), e.changes(t))
	}
	// The team plan's limits take effect immediately (free allows 5 monitors, team 50).
	for i := 0; i < 6; i++ {
		if r := e.owner.Do("POST", "/v1/monitors", map[string]any{"name": fmt.Sprint("m", i), "type": "http", "target": "https://example.com"}); r.Code != 201 {
			t.Fatalf("monitor %d on the team plan: %d %s", i, r.Code, r.Body)
		}
	}
	// Upgrade to scale, then back.
	e.deliver("customer.subscription.updated", now.Add(time.Minute), e.sub("sub_1", "cus_1", "active", "price_scale_test", e.tenant, nil))
	if e.plan(t) != "scale" {
		t.Fatalf("upgrade: %s", e.plan(t))
	}
	e.deliver("customer.subscription.updated", now.Add(2*time.Minute), e.sub("sub_1", "cus_1", "active", "price_team_test", e.tenant, obj{"cancel_at_period_end": true}))
	s := e.owner.Do("GET", "/v1/billing", nil).JSON()
	if s["plan"] != "team" || s["status"] != "active" || s["cancel_at_period_end"] != true || s["current_period_end"] == nil {
		t.Fatalf("summary: %v", s)
	}
	// Cancellation: back to free. Nothing is deleted, but nothing new can be added past the free limits.
	if r := e.deliver("customer.subscription.deleted", now.Add(3*time.Minute), e.sub("sub_1", "cus_1", "canceled", "price_team_test", e.tenant, nil)); outcome(r) != "applied" {
		t.Fatalf("deleted: %s", r.Body)
	}
	if e.plan(t) != "free" {
		t.Fatalf("after cancel: %s", e.plan(t))
	}
	if r := e.owner.Do("POST", "/v1/monitors", map[string]any{"name": "late", "type": "http", "target": "https://example.com"}); r.Code != 402 {
		t.Fatalf("a new monitor beyond the free limit: %d %s", r.Code, r.Body)
	}
	list := e.owner.Do("GET", "/v1/monitors", nil)
	if n := len(list.JSON()["monitors"].([]any)); n != 6 {
		t.Fatalf("a downgrade must not delete data: %d monitors", n)
	}
	s = e.owner.Do("GET", "/v1/billing", nil).JSON()
	over := fmt.Sprint(s["over_limit"])
	if s["status"] != "canceled" || !strings.Contains(over, "monitors") {
		t.Fatalf("summary after cancel: %v", s)
	}
	if e.changes(t) != 4 { // free->team, team->scale, scale->team, team->free
		t.Fatalf("plan changes audited: %d", e.changes(t))
	}
}

func TestDuplicateAndOutOfOrderEvents(t *testing.T) {
	e := newEnv(t)
	now := e.h.Clock.Now()
	created := e.sub("sub_1", "cus_1", "active", "price_team_test", e.tenant, nil)
	if outcome(e.deliver("customer.subscription.created", now, created, "evt_same")) != "applied" {
		t.Fatal("first delivery")
	}
	for i := 0; i < 3; i++ {
		if r := e.deliver("customer.subscription.created", now, created, "evt_same"); r.Code != 200 || outcome(r) != "duplicate" {
			t.Fatalf("redelivery %d: %d %s", i, r.Code, r.Body)
		}
	}
	if e.changes(t) != 1 {
		t.Fatalf("a redelivered event changed the plan again: %d", e.changes(t))
	}
	// A newer event is applied; an older one that arrives late must not undo it.
	e.deliver("customer.subscription.updated", now.Add(10*time.Minute), e.sub("sub_1", "cus_1", "active", "price_scale_test", e.tenant, nil))
	if r := e.deliver("customer.subscription.updated", now.Add(5*time.Minute), e.sub("sub_1", "cus_1", "canceled", "price_team_test", e.tenant, nil)); outcome(r) != "stale" {
		t.Fatalf("late event: %s", r.Body)
	}
	if e.plan(t) != "scale" {
		t.Fatalf("an old event overwrote a newer one: %s", e.plan(t))
	}
	// Concurrent deliveries of the same event apply it once.
	done := make(chan string, 6)
	body, _ := json.Marshal(obj{"id": "evt_race", "type": "customer.subscription.updated", "created": now.Add(20 * time.Minute).Unix(),
		"data": obj{"object": e.sub("sub_1", "cus_1", "active", "price_team_test", e.tenant, nil)}})
	sig := billing.Sign(apitest.WebhookSecret, e.h.Clock.Now(), body)
	for i := 0; i < 6; i++ {
		go func() { done <- outcome(e.post(body, sig)) }()
	}
	applied := 0
	for i := 0; i < 6; i++ {
		if <-done == "applied" {
			applied++
		}
	}
	if applied != 1 {
		t.Fatalf("a concurrent event was applied %d times", applied)
	}
}

func TestPaymentFailureGraceAndRecovery(t *testing.T) {
	e := newEnv(t)
	now := e.h.Clock.Now()
	e.deliver("customer.subscription.created", now, e.sub("sub_1", "cus_1", "active", "price_team_test", e.tenant, nil))
	inv := obj{"id": "in_1", "customer": "cus_1", "subscription": "sub_1"}
	if r := e.deliver("invoice.payment_failed", now.Add(time.Hour), inv); outcome(r) != "applied" {
		t.Fatalf("payment failed: %s", r.Body)
	}
	if e.plan(t) != "team" {
		t.Fatal("the plan must survive the grace period")
	}
	s := e.owner.Do("GET", "/v1/billing", nil).JSON()
	if s["status"] != "past_due" || s["grace_ends_at"] == nil {
		t.Fatalf("summary: %v", s)
	}
	e.h.Clock.Advance(3 * 24 * time.Hour)
	if n, err := e.h.Billing.Reconcile(ctx); err != nil || n != 0 || e.plan(t) != "team" {
		t.Fatalf("reconcile inside the grace period: %d %v %s", n, err, e.plan(t))
	}
	e.h.Clock.Advance(6 * 24 * time.Hour) // 9 days after the failure
	if n, err := e.h.Billing.Reconcile(ctx); err != nil || n != 1 || e.plan(t) != "free" {
		t.Fatalf("reconcile after the grace period: %d %v %s", n, err, e.plan(t))
	}
	// Paying restores access.
	if r := e.deliver("customer.subscription.updated", e.h.Clock.Now(), e.sub("sub_1", "cus_1", "active", "price_team_test", e.tenant, nil)); outcome(r) != "applied" {
		t.Fatalf("recovery: %s", r.Body)
	}
	if e.plan(t) != "team" {
		t.Fatalf("plan after paying: %s", e.plan(t))
	}
	// Reconcile also repairs drift.
	if _, err := e.h.Env.Admin.Exec(ctx, `UPDATE tenants SET plan_id = 'scale' WHERE id = $1`, e.tenant); err != nil {
		t.Fatal(err)
	}
	if n, _ := e.h.Billing.Reconcile(ctx); n != 1 || e.plan(t) != "team" {
		t.Fatalf("drift: %d %s", n, e.plan(t))
	}
	// A payment failure for a subscription we do not know is ignored.
	if r := e.deliver("invoice.payment_failed", e.h.Clock.Now(), obj{"id": "in_2", "customer": "cus_1", "subscription": "sub_other"}); outcome(r) != "ignored" {
		t.Fatalf("foreign invoice: %s", r.Body)
	}
}

func TestUnmappedPricesUnknownTeamsAndOtherEventsGrantNothing(t *testing.T) {
	e := newEnv(t)
	now := e.h.Clock.Now()
	if r := e.deliver("customer.subscription.created", now, e.sub("sub_1", "cus_1", "active", "price_mystery", e.tenant, nil)); outcome(r) != "applied" || e.plan(t) != "free" {
		t.Fatalf("unmapped price: %s plan %s", r.Body, e.plan(t))
	}
	if r := e.deliver("customer.subscription.created", now, e.sub("sub_2", "cus_2", "active", "price_team_test", uuid.New(), nil)); outcome(r) != "ignored" {
		t.Fatalf("unknown team: %s", r.Body)
	}
	if r := e.deliver("customer.subscription.created", now, obj{"id": "sub_3", "customer": "cus_3", "status": "active", "metadata": obj{"tenant_id": "not-a-uuid"}}); outcome(r) != "ignored" {
		t.Fatalf("bad metadata: %s", r.Body)
	}
	if r := e.deliver("customer.subscription.created", now, obj{"id": "sub_4", "customer": "cus_4", "status": "active"}); outcome(r) != "ignored" {
		t.Fatalf("no team information: %s", r.Body)
	}
	for _, typ := range []string{"charge.succeeded", "customer.created", "checkout.session.completed", "payment_intent.created"} {
		if r := e.deliver(typ, now, obj{"id": "x_1", "customer": "cus_1", "metadata": obj{"tenant_id": e.tenant.String()}}); r.Code != 200 || outcome(r) != "ignored" {
			t.Errorf("%s: %d %s", typ, r.Code, r.Body)
		}
	}
	if r := e.deliver("customer.subscription.created", now, e.sub("sub_5", "cus_5", "weird_status", "price_team_test", e.tenant, nil)); outcome(r) != "ignored" {
		t.Fatalf("unknown status: %s", r.Body)
	}
	if e.plan(t) != "free" {
		t.Fatalf("plan %s", e.plan(t))
	}
}

func TestOneTeamCannotTakeAnothersSubscription(t *testing.T) {
	e := newEnv(t)
	other := e.h.User("other@example.test", "Other")
	_, otherTenant := other.IDs()
	now := e.h.Clock.Now()
	e.deliver("customer.subscription.created", now, e.sub("sub_1", "cus_1", "active", "price_team_test", e.tenant, nil))

	// An event for our subscription that names the other team is refused.
	if r := e.deliver("customer.subscription.updated", now.Add(time.Minute), e.sub("sub_1", "cus_1", "active", "price_scale_test", otherTenant, nil)); outcome(r) != "ignored" {
		t.Fatalf("hijack by metadata: %s", r.Body)
	}
	// The other team cannot attach our customer or subscription to itself.
	if r := e.deliver("customer.subscription.created", now.Add(2*time.Minute), e.sub("sub_2", "cus_1", "active", "price_scale_test", otherTenant, nil)); outcome(r) != "ignored" {
		t.Fatalf("customer reuse: %s", r.Body)
	}
	var otherPlan string
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT plan_id FROM tenants WHERE id = $1`, otherTenant).Scan(&otherPlan)
	if otherPlan != "free" || e.plan(t) != "team" {
		t.Fatalf("plans: other %s, ours %s", otherPlan, e.plan(t))
	}
	// A second, different subscription for the same team does not replace a live one.
	if r := e.deliver("customer.subscription.created", now.Add(3*time.Minute), e.sub("sub_9", "cus_9", "active", "price_scale_test", e.tenant, nil)); outcome(r) != "ignored" || e.plan(t) != "team" {
		t.Fatalf("second live subscription: %s plan %s", r.Body, e.plan(t))
	}
}

func TestOwnerAPIAndCheckout(t *testing.T) {
	e := newEnv(t)
	admin := e.h.Member(e.owner, "admin@example.test", "admin")
	member := e.h.Member(e.owner, "member@example.test", "member")
	for name, c := range map[string]*apitest.Client{"admin": admin, "member": member, "anonymous": e.h.NewClient()} {
		for _, r := range []*apitest.Resp{c.Do("GET", "/v1/billing", nil), c.Do("POST", "/v1/billing/checkout", map[string]any{"plan": "team"}), c.Do("POST", "/v1/billing/portal", nil)} {
			if r.Code != 403 && r.Code != 401 {
				t.Errorf("%s: %d", name, r.Code)
			}
		}
	}
	s := e.owner.Do("GET", "/v1/billing", nil)
	if s.Code != 200 || s.JSON()["plan"] != "free" || s.JSON()["status"] != "none" || s.JSON()["billing_configured"] != true {
		t.Fatalf("summary: %d %s", s.Code, s.Body)
	}
	plans := s.JSON()["plans"].([]any)
	if len(plans) != 3 {
		t.Fatalf("plans: %v", plans)
	}
	for _, p := range plans {
		m := p.(map[string]any)
		if (m["id"] == "free" && m["available"] != false) || (m["id"] == "team" && m["available"] != true) || (m["id"] == "free" && m["current"] != true) {
			t.Errorf("plan flags: %v", m)
		}
	}
	usage := s.JSON()["usage"].(map[string]any)
	if usage["members"].(float64) != 3 {
		t.Errorf("usage: %v", usage)
	}

	r := e.owner.Do("POST", "/v1/billing/checkout", map[string]any{"plan": "team"})
	if r.Code != 200 || r.Str("url") != "https://checkout.example.test/session/abc" {
		t.Fatalf("checkout: %d %s", r.Code, r.Body)
	}
	if got := e.h.Sessions.Checkouts; len(got) != 1 || got[0].TenantID != e.tenant || got[0].PriceID != "price_team_test" || got[0].SuccessURL != apitest.Origin+"/billing?checkout=success" {
		t.Fatalf("what was sent to the provider: %+v", got)
	}
	for _, plan := range []string{"free", "enterprise", "", "TEAM"} {
		if r := e.owner.Do("POST", "/v1/billing/checkout", map[string]any{"plan": plan}); r.Code != 422 {
			t.Errorf("plan %q: %d", plan, r.Code)
		}
	}
	if r := e.owner.Do("POST", "/v1/billing/portal", nil); r.Code != 409 {
		t.Fatalf("portal without a customer: %d", r.Code)
	}
	e.deliver("customer.subscription.created", e.h.Clock.Now(), e.sub("sub_1", "cus_1", "active", "price_team_test", e.tenant, nil))
	if r := e.owner.Do("POST", "/v1/billing/checkout", map[string]any{"plan": "scale"}); r.Code != 422 || !strings.Contains(string(r.Body), "portal") {
		t.Fatalf("a second checkout while subscribed: %d %s", r.Code, r.Body)
	}
	if r := e.owner.Do("POST", "/v1/billing/portal", nil); r.Code != 200 || len(e.h.Sessions.Portals) != 1 || e.h.Sessions.Portals[0] != "cus_1" {
		t.Fatalf("portal: %d %s %v", r.Code, r.Body, e.h.Sessions.Portals)
	}
	e.h.Sessions.Err = fmt.Errorf("down")
	if r := e.owner.Do("POST", "/v1/billing/portal", nil); r.Code != 500 && r.Code != 502 {
		t.Fatalf("provider failure: %d", r.Code)
	}
	var started int
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action IN ('billing.checkout.start', 'billing.portal.open')`, e.tenant).Scan(&started)
	if started < 2 {
		t.Fatalf("checkout and portal must be audited: %d", started)
	}
}

func TestBillingIsolationAndPrivacy(t *testing.T) {
	e := newEnv(t)
	other := e.h.User("other@example.test", "Other")
	e.deliver("customer.subscription.created", e.h.Clock.Now(), e.sub("sub_1", "cus_1", "active", "price_team_test", e.tenant, nil))
	if s := other.Do("GET", "/v1/billing", nil).JSON(); s["plan"] != "free" || s["status"] != "none" || s["has_customer"] != false {
		t.Fatalf("another team sees our subscription: %v", s)
	}
	var payload string
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT payload::text FROM billing_events LIMIT 1`).Scan(&payload)
	for _, banned := range []string{"cus_1", "metadata", "email", "card"} {
		if strings.Contains(payload, banned) {
			t.Errorf("stored event summary contains %q: %s", banned, payload)
		}
	}
	// The tenant-scoped role cannot write subscriptions or events.
	if _, err := e.h.Env.API.Exec(ctx, `UPDATE tenants SET plan_id = 'scale' WHERE id = $1`, e.tenant); err == nil {
		// RLS hides the row from this role unless a tenant scope is set; without one nothing may change.
		var p string
		_ = e.h.Env.Admin.QueryRow(ctx, `SELECT plan_id FROM tenants WHERE id = $1`, e.tenant).Scan(&p)
		if p != "team" {
			t.Fatal("the API role changed a plan outside a tenant scope")
		}
	}
	if _, err := e.h.Env.API.Exec(ctx, `INSERT INTO subscriptions (tenant_id, provider, status, plan_id) VALUES ($1, 'stripe', 'active', 'scale')`, uuid.New()); err == nil {
		t.Fatal("the API role can create subscriptions")
	}
	if _, err := e.h.Env.API.Exec(ctx, `SELECT 1 FROM billing_events`); err == nil {
		t.Fatal("the API role can read webhook events")
	}
}

func TestPruneRemovesOnlyOldProcessedEvents(t *testing.T) {
	e := newEnv(t)
	e.deliver("customer.subscription.created", e.h.Clock.Now(), e.sub("sub_1", "cus_1", "active", "price_team_test", e.tenant, nil))
	if n, err := e.h.Billing.Prune(ctx); err != nil || n != 0 {
		t.Fatalf("prune now: %d %v", n, err)
	}
	e.h.Clock.Advance(401 * 24 * time.Hour)
	if n, err := e.h.Billing.Prune(ctx); err != nil || n != 1 {
		t.Fatalf("prune later: %d %v", n, err)
	}
}

var _ = http.StatusOK
