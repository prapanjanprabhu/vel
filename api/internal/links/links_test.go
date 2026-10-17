package links_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/alerting/send"
	"github.com/vel-app/vel/api/internal/apitest"
	"github.com/vel-app/vel/api/internal/links"
)

var ctx = context.Background()

// ---- token signing (no database) -------------------------------------------------------------

func key() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}

func TestTokenBindsEveryField(t *testing.T) {
	s, err := links.NewSigner(key())
	if err != nil {
		t.Fatal(err)
	}
	id, tenant, incident := uuid.New(), uuid.New(), uuid.New()
	exp := time.Unix(1_900_000_000, 0)
	tok := s.Token(id, tenant, incident, links.Acknowledge, exp)
	if !regexp.MustCompile(`^[0-9a-f-]{36}\.\d+\.[A-Za-z0-9_-]{43}$`).MatchString(tok) {
		t.Fatalf("token format: %q", tok)
	}
	if tok != s.Token(id, tenant, incident, links.Acknowledge, exp) {
		t.Fatal("tokens must be deterministic (retries reuse the same link)")
	}
	for name, other := range map[string]string{
		"id":       s.Token(uuid.New(), tenant, incident, links.Acknowledge, exp),
		"tenant":   s.Token(id, uuid.New(), incident, links.Acknowledge, exp),
		"incident": s.Token(id, tenant, uuid.New(), links.Acknowledge, exp),
		"action":   s.Token(id, tenant, incident, links.Resolve, exp),
		"expiry":   s.Token(id, tenant, incident, links.Acknowledge, exp.Add(time.Hour)),
	} {
		if strings.Split(other, ".")[2] == strings.Split(tok, ".")[2] {
			t.Errorf("the signature does not depend on the %s", name)
		}
	}
	if _, err := links.NewSigner(make([]byte, 16)); err == nil {
		t.Error("short key accepted")
	}
	if _, err := links.NewSigner(key(), make([]byte, 8)); err == nil {
		t.Error("short previous key accepted")
	}
}

// ---- end to end ------------------------------------------------------------------------------

type env struct {
	h     *apitest.Harness
	owner *apitest.Client
	inc   string
	ch    string
}

func slack(t *testing.T, c *apitest.Client) string {
	t.Helper()
	r := c.Do("POST", "/v1/alert-channels", map[string]any{"name": "ops", "kind": "slack", "config": map[string]any{"webhook_url": "https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXXXXXX"}})
	if r.Code != 201 {
		t.Fatalf("channel: %d %s", r.Code, r.Body)
	}
	return r.Str("id")
}

// newEnv opens an incident with a title that tries to inject markup and delivers its notification.
func newEnv(t *testing.T) (*env, send.Message) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	e := &env{h: h, owner: owner, ch: slack(t, owner)}
	if r := owner.Do("POST", "/v1/alert-routes", map[string]any{"channel_id": e.ch}); r.Code != 201 {
		t.Fatalf("route: %d", r.Code)
	}
	r := owner.Do("POST", "/v1/incidents", map[string]any{"title": "DB down <script>alert(1)</script> & more", "severity": "critical"})
	if r.Code != 201 {
		t.Fatalf("incident: %d %s", r.Code, r.Body)
	}
	e.inc = r.Str("id")
	return e, e.deliver(t, "opened")
}

func (e *env) deliver(t *testing.T, kind string) send.Message {
	t.Helper()
	if _, err := e.h.Dispatch.Fanout(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := e.h.Dispatch.Deliver(ctx); err != nil {
		t.Fatal(err)
	}
	sent := e.h.Sender.Sent()
	for i := len(sent) - 1; i >= 0; i-- {
		if sent[i].Msg.Kind == kind && sent[i].Msg.IncidentID.String() == e.inc {
			return sent[i].Msg
		}
	}
	t.Fatalf("no %s message delivered", kind)
	return send.Message{}
}

func path(link string) string { return strings.TrimPrefix(link, apitest.Origin) }

func (e *env) get(path string, c *apitest.Client) *apitest.Resp {
	if c == nil {
		c = e.h.NewClient()
	}
	return c.Do("GET", path, nil)
}

func (e *env) post(path string, c *apitest.Client) *apitest.Resp {
	if c == nil {
		c = e.h.NewClient()
	}
	return c.Do("POST", path, nil)
}

func (e *env) state(t *testing.T) string {
	t.Helper()
	var s string
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT state FROM incidents WHERE id = $1::uuid`, e.inc).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMessagesCarryDistinctLinksOnlyWhileTheyAreUseful(t *testing.T) {
	e, opened := newEnv(t)
	if !strings.HasPrefix(opened.AckLink, apitest.Origin+"/l/") || !strings.HasPrefix(opened.ResolveLink, apitest.Origin+"/l/") || opened.AckLink == opened.ResolveLink {
		t.Fatalf("links: %q %q", opened.AckLink, opened.ResolveLink)
	}
	// After an acknowledgement only "resolve" is offered; after resolution nothing.
	e.owner.Do("POST", "/v1/incidents/"+e.inc+"/acknowledge", nil)
	ack := e.deliver(t, "acknowledged")
	if ack.AckLink != "" || ack.ResolveLink == "" {
		t.Fatalf("acknowledged message links: %q %q", ack.AckLink, ack.ResolveLink)
	}
	e.owner.Do("POST", "/v1/incidents/"+e.inc+"/resolve", nil)
	if res := e.deliver(t, "resolved"); res.AckLink != "" || res.ResolveLink != "" {
		t.Fatalf("resolved message must carry no links: %q %q", res.AckLink, res.ResolveLink)
	}
	// Test and verification messages never carry links.
	for _, m := range e.h.Sender.Sent() {
		if (m.Msg.Kind == "test" || m.Msg.Kind == "verification") && (m.Msg.AckLink != "" || m.Msg.ResolveLink != "") {
			t.Fatalf("%s message carries links", m.Msg.Kind)
		}
	}
}

func TestGetOnlyShowsAConfirmationAndNeverChangesState(t *testing.T) {
	e, m := newEnv(t)
	for i := 0; i < 5; i++ { // mail scanners and link previewers hit GET/HEAD repeatedly
		r := e.get(path(m.AckLink), e.h.NewClient())
		if r.Code != 200 || !strings.Contains(string(r.Body), "Acknowledge this incident?") || !strings.Contains(string(r.Body), `method="post"`) {
			t.Fatalf("GET %d: %d %s", i, r.Code, r.Body)
		}
	}
	head := e.h.NewClient().Do("HEAD", path(m.AckLink), nil)
	if head.Code != 200 {
		t.Fatalf("HEAD: %d", head.Code)
	}
	if e.state(t) != "open" {
		t.Fatalf("a GET changed the incident: %s", e.state(t))
	}
	var used int
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM signed_links WHERE used_at IS NOT NULL`).Scan(&used); err != nil || used != 0 {
		t.Fatalf("a GET consumed a link: %d %v", used, err)
	}
}

func TestPageIsHardenedAndEscapesUntrustedText(t *testing.T) {
	e, m := newEnv(t)
	r := e.get(path(m.AckLink), nil)
	body := string(r.Body)
	if strings.Contains(body, "<script>") || !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt; &amp; more") {
		t.Fatalf("incident title not escaped:\n%s", body)
	}
	csp := r.Header.Get("Content-Security-Policy")
	nonce := regexp.MustCompile(`style-src 'nonce-([A-Za-z0-9_-]{22})'`).FindStringSubmatch(csp)
	if nonce == nil || !strings.Contains(body, `nonce="`+nonce[1]+`"`) {
		t.Fatalf("CSP nonce missing or not applied: %q", csp)
	}
	for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'", "form-action 'self'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP lacks %q: %s", want, csp)
		}
	}
	if strings.Contains(csp, "script-src") || strings.Contains(csp, "unsafe") || strings.Contains(body, "<script") {
		t.Errorf("page must not allow scripts: %s", csp)
	}
	for k, v := range map[string]string{"Referrer-Policy": "no-referrer", "Cache-Control": "no-store", "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"} {
		if r.Header.Get(k) != v {
			t.Errorf("%s = %q", k, r.Header.Get(k))
		}
	}
	// Two responses never share a nonce.
	if r2 := e.get(path(m.AckLink), nil); r2.Header.Get("Content-Security-Policy") == csp {
		t.Error("CSP nonce was reused")
	}
	// The token appears only in the form action, not in any other attribute that could leak it.
	if strings.Count(body, m.AckLink[strings.LastIndex(m.AckLink, "/l/")+3:]) != 1 {
		t.Error("token should appear exactly once (the form action)")
	}
}

func TestPostAcknowledgesOnceAndRecordsALinkActor(t *testing.T) {
	e, m := newEnv(t)
	r := e.post(path(m.AckLink), nil)
	if r.Code != 200 || !strings.Contains(string(r.Body), "Incident acknowledged") || e.state(t) != "acknowledged" {
		t.Fatalf("post: %d state=%s\n%s", r.Code, e.state(t), r.Body)
	}
	var kind string
	var actor uuid.UUID
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT actor_kind, actor_id FROM incident_events WHERE incident_id = $1::uuid AND kind = 'acknowledged'`, e.inc).Scan(&kind, &actor); err != nil || kind != "link" || actor == uuid.Nil {
		t.Fatalf("timeline actor: %q %v %v", kind, actor, err)
	}
	var auditKind string
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT actor_kind FROM audit_log WHERE action = 'incident.acknowledged'`).Scan(&auditKind); err != nil || auditKind != "link" {
		t.Fatalf("audit actor: %q %v", auditKind, err)
	}
	// Single use, whether by POST or GET.
	if r := e.post(path(m.AckLink), nil); r.Code != http.StatusGone || !strings.Contains(string(r.Body), "already used") {
		t.Fatalf("replay POST: %d", r.Code)
	}
	if r := e.get(path(m.AckLink), nil); r.Code != http.StatusGone {
		t.Fatalf("replay GET: %d", r.Code)
	}
	// The resolve link from the same message still works afterwards.
	if r := e.post(path(m.ResolveLink), nil); r.Code != 200 || e.state(t) != "resolved" {
		t.Fatalf("resolve: %d state=%s", r.Code, e.state(t))
	}
}

func TestParallelPostsApplyExactlyOnce(t *testing.T) {
	e, m := newEnv(t)
	var wg sync.WaitGroup
	codes := make(chan int, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		c := &apitest.Client{H: e.h, IP: fmt.Sprintf("203.0.113.%d:1", i+1)}
		go func() {
			defer wg.Done()
			codes <- c.Do("POST", path(m.AckLink), nil).Code
		}()
	}
	wg.Wait()
	close(codes)
	ok, gone := 0, 0
	for c := range codes {
		switch c {
		case 200:
			ok++
		case http.StatusGone:
			gone++
		default:
			t.Errorf("unexpected status %d", c)
		}
	}
	if ok != 1 || gone != 11 {
		t.Fatalf("applied=%d replays=%d", ok, gone)
	}
	var n int
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM incident_events WHERE incident_id = $1::uuid AND kind = 'acknowledged'`, e.inc).Scan(&n); err != nil || n != 1 {
		t.Fatalf("acknowledged events: %d %v", n, err)
	}
}

func TestExpiredLinksAreRefusedAndNotConsumed(t *testing.T) {
	e, m := newEnv(t)
	e.h.Clock.Advance(13 * time.Hour)
	for name, r := range map[string]*apitest.Resp{"GET": e.get(path(m.AckLink), nil), "POST": e.post(path(m.AckLink), nil)} {
		if r.Code != 404 || !strings.Contains(string(r.Body), "not valid") {
			t.Errorf("%s after expiry: %d", name, r.Code)
		}
	}
	if e.state(t) != "open" {
		t.Fatal("an expired link changed the incident")
	}
}

func TestForgedAndTamperedLinksAreRejectedUniformly(t *testing.T) {
	e, m := newEnv(t)
	good := m.AckLink[strings.LastIndex(m.AckLink, "/l/")+3:]
	parts := strings.Split(good, ".")
	flip := func(s string) string {
		b := []byte(s)
		if b[0] == 'A' {
			b[0] = 'B'
		} else {
			b[0] = 'A'
		}
		return string(b)
	}
	other := uuid.NewString()
	bad := map[string]string{
		"signature changed": parts[0] + "." + parts[1] + "." + flip(parts[2]),
		"expiry extended":   parts[0] + "." + fmt.Sprint(time.Now().Add(72*time.Hour).Unix()) + "." + parts[2],
		"unknown id":        other + "." + parts[1] + "." + parts[2],
		"id of resolve":     strings.Split(m.ResolveLink[strings.LastIndex(m.ResolveLink, "/l/")+3:], ".")[0] + "." + parts[1] + "." + parts[2],
		"missing parts":     parts[0] + "." + parts[1],
		"extra part":        good + ".x",
		"garbage":           "not-a-token",
		"huge":              strings.Repeat("a", 5000),
		"sql":               "' OR 1=1 --",
		"empty signature":   parts[0] + "." + parts[1] + ".",
	}
	var first string
	for name, tok := range bad {
		r := e.post("/l/"+strings.ReplaceAll(tok, " ", "%20"), nil)
		if r.Code != 404 && r.Code != 400 {
			t.Errorf("%s: %d", name, r.Code)
		}
		if first == "" {
			first = string(r.Body)
		}
	}
	if e.state(t) != "open" {
		t.Fatal("a forged link changed the incident")
	}

	// Tampering with the stored row (for example retargeting the link at another incident or action) breaks
	// the signature, because the row's fields are part of what was signed.
	var tenant uuid.UUID
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT tenant_id FROM incidents WHERE id = $1::uuid`, e.inc).Scan(&tenant)
	r := e.owner.Do("POST", "/v1/incidents", map[string]any{"title": "another"})
	if _, err := e.h.Env.Admin.Exec(ctx, `UPDATE signed_links SET incident_id = $1::uuid WHERE id = $2::uuid`, r.Str("id"), parts[0]); err != nil {
		t.Fatal(err)
	}
	if rr := e.post(path(m.AckLink), nil); rr.Code != 404 {
		t.Fatalf("link retargeted in the database still worked: %d", rr.Code)
	}
	if _, err := e.h.Env.Admin.Exec(ctx, `UPDATE signed_links SET incident_id = $1::uuid, action = 'resolve' WHERE id = $2::uuid`, e.inc, parts[0]); err != nil {
		t.Fatal(err)
	}
	if rr := e.post(path(m.AckLink), nil); rr.Code != 404 {
		t.Fatalf("link whose action was changed in the database still worked: %d", rr.Code)
	}
	if e.state(t) != "open" {
		t.Fatalf("state: %s", e.state(t))
	}
}

func TestAlreadyHandledIncidentsReportThatAndConsumeTheLink(t *testing.T) {
	e, m := newEnv(t)
	e.owner.Do("POST", "/v1/incidents/"+e.inc+"/acknowledge", nil) // a human got there first
	r := e.post(path(m.AckLink), nil)
	if r.Code != 200 || !strings.Contains(string(r.Body), "Already handled") || !strings.Contains(string(r.Body), "already acknowledged") {
		t.Fatalf("already handled: %d\n%s", r.Code, r.Body)
	}
	var used int
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM signed_links WHERE used_at IS NOT NULL`).Scan(&used); err != nil || used != 1 {
		t.Fatalf("used links: %d %v", used, err)
	}
	var n int
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM incident_events WHERE incident_id = $1::uuid AND kind = 'acknowledged'`, e.inc).Scan(&n); err != nil || n != 1 {
		t.Fatalf("duplicate acknowledgement recorded: %d", n)
	}
}

func TestRetriedDeliveriesReuseTheSameLinks(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	ch := slack(t, owner)
	owner.Do("POST", "/v1/alert-routes", map[string]any{"channel_id": ch})
	inc := owner.Do("POST", "/v1/incidents", map[string]any{"title": "x", "severity": "major"}).Str("id")

	first := true
	h.Sender.Script = func(string, json.RawMessage, send.Message) error {
		if first {
			first = false
			return &send.Error{Class: "timeout", Retryable: true}
		}
		return nil
	}
	if _, err := h.Dispatch.Fanout(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := h.Dispatch.Deliver(ctx); err != nil {
		t.Fatal(err)
	}
	h.Clock.Advance(time.Minute)
	if _, _, _, err := h.Dispatch.Deliver(ctx); err != nil {
		t.Fatal(err)
	}
	var opened []send.Message
	for _, m := range h.Sender.Sent() {
		if m.Msg.Kind == "opened" && m.Msg.IncidentID.String() == inc {
			opened = append(opened, m.Msg)
		}
	}
	if len(opened) != 2 {
		t.Fatalf("attempts: %d", len(opened))
	}
	if opened[0].AckLink == "" || opened[0].AckLink != opened[1].AckLink || opened[0].ResolveLink != opened[1].ResolveLink {
		t.Fatalf("a retry must reuse the links of the first attempt: %q vs %q", opened[0].AckLink, opened[1].AckLink)
	}
	var n int
	if err := h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM signed_links WHERE incident_id = $1::uuid`, inc).Scan(&n); err != nil || n != 2 {
		t.Fatalf("link rows after a retry: %d %v (want one per action)", n, err)
	}
}

func TestRateLimitAndProbing(t *testing.T) {
	e, _ := newEnv(t)
	prober := e.h.NewClient()
	limited := false
	for i := 0; i < 60 && !limited; i++ {
		limited = prober.Do("GET", "/l/"+uuid.NewString()+".1.x", nil).Code == 429
	}
	if !limited {
		t.Fatal("probing was never rate limited")
	}
	if r := prober.Do("GET", "/l/"+uuid.NewString()+".1.x", nil); r.Code != 429 || !strings.Contains(string(r.Body), "Too many requests") {
		t.Fatalf("limited response: %d", r.Code)
	}
	// Other addresses are unaffected.
	if r := e.h.NewClient().Do("GET", "/l/nope", nil); r.Code != 404 {
		t.Fatalf("other address: %d", r.Code)
	}
}

func TestOnlyGetAndPostAreRouted(t *testing.T) {
	e, m := newEnv(t)
	for _, method := range []string{"PUT", "DELETE", "PATCH"} {
		if r := e.h.NewClient().Do(method, path(m.AckLink), nil); r.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d", method, r.Code)
		}
	}
}
