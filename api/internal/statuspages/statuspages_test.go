package statuspages_test

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
	"github.com/vel-app/vel/api/internal/statuspages"
)

var ctx = context.Background()

func monitor(t *testing.T, c *apitest.Client, name string) string {
	t.Helper()
	r := c.Do("POST", "/v1/monitors", map[string]any{"name": name, "type": "http", "target": "https://example.com/" + name})
	if r.Code != 201 {
		t.Fatalf("monitor %s: %d %s", name, r.Code, r.Body)
	}
	return r.Str("id")
}

func page(t *testing.T, c *apitest.Client, slug string, comps ...map[string]any) *apitest.Resp {
	t.Helper()
	if comps == nil {
		comps = []map[string]any{}
	}
	return c.Do("POST", "/v1/status-pages", map[string]any{"slug": slug, "title": "Acme status", "components": comps})
}

func TestPageLifecycleAndValidation(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	m1, m2 := monitor(t, c, "web"), monitor(t, c, "api")

	r := page(t, c, "Acme-Status", map[string]any{"monitor_id": m1, "display_name": "Website"}, map[string]any{"monitor_id": m2, "display_name": "API"})
	if r.Code != 201 {
		t.Fatalf("create: %d %s", r.Code, r.Body)
	}
	id := r.Str("id")
	if r.Str("slug") != "acme-status" {
		t.Fatalf("slug is normalised to lower case: %s", r.Str("slug"))
	}
	comps := r.JSON()["components"].([]any)
	if len(comps) != 2 || comps[0].(map[string]any)["display_name"] != "Website" || comps[1].(map[string]any)["position"] != float64(1) {
		t.Fatalf("components: %v", comps)
	}
	if r.JSON()["is_public"] != true {
		t.Fatal("pages are public by default")
	}

	// Replace: new title, hide the page, reorder and rename; the slug stays.
	r = c.Do("PUT", "/v1/status-pages/"+id, map[string]any{"title": "Renamed", "is_public": false, "components": []map[string]any{{"monitor_id": m2, "display_name": "Core API"}}})
	if r.Code != 200 || r.Str("title") != "Renamed" || r.JSON()["is_public"] != false || len(r.JSON()["components"].([]any)) != 1 {
		t.Fatalf("replace: %d %s", r.Code, r.Body)
	}
	if r := c.Do("PUT", "/v1/status-pages/"+id, map[string]any{"slug": "other-slug", "title": "x"}); r.Code != 422 {
		t.Fatalf("slug is immutable: %d", r.Code)
	}
	if r := c.Do("PUT", "/v1/status-pages/"+id, map[string]any{"slug": "ACME-status", "title": "same slug, any case"}); r.Code != 200 {
		t.Fatalf("sending the same slug is fine: %d %s", r.Code, r.Body)
	}

	if r := c.Do("GET", "/v1/status-pages", nil); r.Code != 200 || len(r.JSON()["status_pages"].([]any)) != 1 {
		t.Fatalf("list: %d %s", r.Code, r.Body)
	}
	if r := c.Do("DELETE", "/v1/status-pages/"+id, nil); r.Code != 204 {
		t.Fatalf("delete: %d", r.Code)
	}
	if r := c.Do("GET", "/v1/status-pages/"+id, nil); r.Code != 404 {
		t.Fatalf("after delete: %d", r.Code)
	}
	var comp int
	if err := h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM status_page_components`).Scan(&comp); err != nil || comp != 0 {
		t.Fatalf("components cascade: %d %v", comp, err)
	}
}

func TestPageInputIsValidated(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	m := monitor(t, c, "web")
	other := h.User("other@example.test", "Other")
	foreign := monitor(t, other, "theirs")

	bad := []struct {
		name string
		body map[string]any
	}{
		{"short slug", map[string]any{"slug": "ab", "title": "t"}},
		{"leading hyphen", map[string]any{"slug": "-abc", "title": "t"}},
		{"trailing hyphen", map[string]any{"slug": "abc-", "title": "t"}},
		{"underscore", map[string]any{"slug": "ab_cd", "title": "t"}},
		{"double hyphen", map[string]any{"slug": "ab--cd", "title": "t"}},
		{"path chars", map[string]any{"slug": "ab/../cd", "title": "t"}},
		{"unicode slug", map[string]any{"slug": "café-page", "title": "t"}},
		{"reserved admin", map[string]any{"slug": "admin", "title": "t"}},
		{"reserved healthz", map[string]any{"slug": "healthz", "title": "t"}},
		{"empty title", map[string]any{"slug": "good-slug", "title": "   "}},
		{"control char in title", map[string]any{"slug": "good-slug", "title": "a\u0007b"}},
		{"too long title", map[string]any{"slug": "good-slug", "title": strings.Repeat("x", 201)}},
		{"duplicate component", map[string]any{"slug": "good-slug", "title": "t", "components": []map[string]any{{"monitor_id": m, "display_name": "a"}, {"monitor_id": m, "display_name": "b"}}}},
		{"empty display name", map[string]any{"slug": "good-slug", "title": "t", "components": []map[string]any{{"monitor_id": m, "display_name": ""}}}},
		{"another team's monitor", map[string]any{"slug": "good-slug", "title": "t", "components": []map[string]any{{"monitor_id": foreign, "display_name": "x"}}}},
		{"unknown monitor", map[string]any{"slug": "good-slug", "title": "t", "components": []map[string]any{{"monitor_id": uuid.NewString(), "display_name": "x"}}}},
	}
	for _, b := range bad {
		if r := c.Do("POST", "/v1/status-pages", b.body); r.Code != 422 {
			t.Errorf("%s: %d %s", b.name, r.Code, r.Body)
		}
	}
	// Unknown JSON fields are refused, not ignored.
	if r := c.Do("POST", "/v1/status-pages", map[string]any{"slug": "good-slug", "title": "t", "tenant_id": uuid.NewString()}); r.Code != 400 {
		t.Errorf("unknown field: %d", r.Code)
	}
	// No page was created by any of the above.
	if r := c.Do("GET", "/v1/status-pages", nil); len(r.JSON()["status_pages"].([]any)) != 0 {
		t.Fatalf("rejected input must not leave pages behind: %s", r.Body)
	}
}

func TestSlugsAreGlobalAndLimitedPerTeam(t *testing.T) {
	h := apitest.New(t)
	a := h.User("a@example.test", "A")
	b := h.User("b@example.test", "B")
	if r := page(t, a, "taken-slug"); r.Code != 201 {
		t.Fatal(r.Body)
	}
	if r := page(t, b, "taken-slug"); r.Code != 409 || r.ErrCode() != "slug_taken" {
		t.Fatalf("slug collision across teams: %d %s", r.Code, r.Body)
	}
	if r := page(t, a, "second-on-free"); r.Code != 422 || !strings.Contains(string(r.Body), "plan allows 1") {
		t.Fatalf("the free plan allows one page: %d %s", r.Code, r.Body)
	}
	if _, err := h.Env.Admin.Exec(context.Background(), `UPDATE tenants SET plan_id = 'scale'`); err != nil {
		t.Fatal(err)
	}
	for i := 2; i <= statuspages.MaxPages; i++ {
		if r := page(t, a, fmt.Sprintf("team-a-%d", i)); r.Code != 201 {
			t.Fatalf("page %d: %d %s", i, r.Code, r.Body)
		}
	}
	if r := page(t, a, "one-too-many"); r.Code != 422 || !strings.Contains(string(r.Body), "plan allows") {
		t.Fatalf("page limit: %d %s", r.Code, r.Body)
	}
}

func TestAccessControlAndIsolation(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	other := h.User("other@example.test", "Other")
	viewer := h.APIKey(owner, "viewer")
	member := h.APIKey(owner, "member")
	id := page(t, owner, "acme").Str("id")

	if r := viewer.Do("GET", "/v1/status-pages/"+id, nil); r.Code != 200 {
		t.Errorf("viewer read: %d", r.Code)
	}
	for name, req := range map[string][3]string{
		"create":  {"POST", "/v1/status-pages", `{"slug":"viewer-page","title":"t"}`},
		"replace": {"PUT", "/v1/status-pages/" + id, `{"title":"t"}`},
		"delete":  {"DELETE", "/v1/status-pages/" + id, ""},
		"domain":  {"POST", "/v1/status-pages/" + id + "/domains", `{"hostname":"status.acme.example"}`},
	} {
		var body any
		if req[2] != "" {
			body = req[2]
		}
		if r := viewer.Do(req[0], req[1], body); r.Code != 403 {
			t.Errorf("viewer %s: %d", name, r.Code)
		}
	}
	if r := member.Do("PUT", "/v1/status-pages/"+id, map[string]any{"title": "by member"}); r.Code != 200 {
		t.Errorf("member write: %d %s", r.Code, r.Body)
	}
	for _, req := range [][2]string{{"GET", ""}, {"PUT", `{"title":"x"}`}, {"DELETE", ""}} {
		var body any
		if req[1] != "" {
			body = req[1]
		}
		if r := other.Do(req[0], "/v1/status-pages/"+id, body); r.Code != 404 {
			t.Errorf("cross-tenant %s: %d", req[0], r.Code)
		}
	}
	if r := h.NewClient().Do("GET", "/v1/status-pages", nil); r.Code != 401 {
		t.Errorf("anonymous: %d", r.Code)
	}
	if r := other.Do("GET", "/v1/status-pages", nil); len(r.JSON()["status_pages"].([]any)) != 0 {
		t.Errorf("other team must not see the page: %s", r.Body)
	}
	if r := owner.Do("GET", "/v1/status-pages/not-a-uuid", nil); r.Code != 404 {
		t.Errorf("bad id: %d", r.Code)
	}
}

func incident(t *testing.T, c *apitest.Client, title string) string {
	t.Helper()
	r := c.Do("POST", "/v1/incidents", map[string]any{"title": title, "severity": "major"})
	if r.Code != 201 {
		t.Fatalf("incident: %d %s", r.Code, r.Body)
	}
	return r.Str("id")
}

func TestPublicUpdates(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	other := h.User("other@example.test", "Other")
	viewer := h.APIKey(owner, "viewer")
	pid := page(t, owner, "acme").Str("id")
	iid := incident(t, owner, "INTERNAL: db failover, customer X impacted")
	base := "/v1/status-pages/" + pid + "/incidents/" + iid + "/updates"

	// The first update needs a public headline: the internal incident title is never published.
	if r := owner.Do("POST", base, map[string]any{"status": "investigating", "body": "We are looking into it."}); r.Code != 422 || !strings.Contains(string(r.Body), "headline") {
		t.Fatalf("first update without a headline: %d %s", r.Code, r.Body)
	}
	r := owner.Do("POST", base, map[string]any{"status": "investigating", "headline": " Elevated error rates ", "body": "  We are looking into elevated errors.\nMore soon.  "})
	if r.Code != 201 || r.Str("status") != "investigating" || r.Str("headline") != "Elevated error rates" || r.Str("body") != "We are looking into elevated errors.\nMore soon." {
		t.Fatalf("publish: %d %s", r.Code, r.Body)
	}
	h.Clock.Advance(time.Minute)
	if r := owner.Do("POST", base, map[string]any{"status": "resolved", "body": "Fixed."}); r.Code != 201 || r.Str("headline") != "Elevated error rates" {
		t.Fatalf("later updates inherit the headline: %d %s", r.Code, r.Body)
	}
	h.Clock.Advance(time.Minute)
	if r := owner.Do("POST", base, map[string]any{"status": "resolved", "headline": "Elevated error rates (resolved)", "body": "Postmortem to follow."}); r.Code != 201 || r.Str("headline") != "Elevated error rates (resolved)" {
		t.Fatalf("a new headline replaces the old one: %d %s", r.Code, r.Body)
	}
	// Nothing from the internal incident is readable by the public role.
	var leaked int
	if err := h.Env.StatusPage.QueryRow(ctx, `SELECT count(*) FROM incident_public_updates WHERE headline LIKE '%INTERNAL%' OR body LIKE '%INTERNAL%'`).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("internal title leaked: %d %v", leaked, err)
	}

	list := owner.Do("GET", "/v1/status-pages/"+pid+"/updates?incident_id="+iid, nil).JSON()["updates"].([]any)
	if len(list) != 3 || list[0].(map[string]any)["status"] != "resolved" {
		t.Fatalf("newest first: %v", list)
	}
	if r := viewer.Do("GET", "/v1/status-pages/"+pid+"/updates", nil); r.Code != 200 {
		t.Fatalf("viewer can read updates: %d", r.Code)
	}
	if r := viewer.Do("POST", base, map[string]any{"status": "resolved", "body": "x"}); r.Code != 403 {
		t.Fatalf("viewer cannot publish: %d", r.Code)
	}
	if r := owner.Do("GET", "/v1/status-pages/"+pid+"/updates?incident_id=nope", nil); r.Code != 400 {
		t.Fatalf("bad incident filter: %d", r.Code)
	}

	for name, body := range map[string]map[string]any{
		"unknown status": {"status": "fixed", "body": "x"},
		"long headline":  {"status": "resolved", "headline": strings.Repeat("h", 201), "body": "x"},
		"headline ctrl":  {"status": "resolved", "headline": "a\ab", "body": "x"},
		"empty body":     {"status": "resolved", "body": "  "},
		"huge body":      {"status": "resolved", "body": strings.Repeat("x", statuspages.MaxUpdateBody+1)},
		"control chars":  {"status": "resolved", "body": "a\x00b"},
		"escape char":    {"status": "resolved", "body": "a\x1b[31mb"},
	} {
		if r := owner.Do("POST", base, body); r.Code != 422 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}

	// Another team's incident, or someone else's page, cannot be used.
	foreignIncident := incident(t, other, "theirs")
	if r := owner.Do("POST", "/v1/status-pages/"+pid+"/incidents/"+foreignIncident+"/updates", map[string]any{"status": "resolved", "body": "x"}); r.Code != 404 {
		t.Errorf("foreign incident: %d", r.Code)
	}
	if r := other.Do("POST", base, map[string]any{"status": "resolved", "body": "x"}); r.Code != 404 {
		t.Errorf("foreign page: %d", r.Code)
	}
	// Updates are append-only: there is no edit or delete.
	if r := owner.Do("DELETE", base, nil); r.Code != 405 && r.Code != 404 {
		t.Errorf("delete must not exist: %d", r.Code)
	}
}

func TestHostnameValidation(t *testing.T) {
	reserved := []string{"app.example.test", "status.example.test"}
	good := map[string]string{
		"status.acme.example":        "status.acme.example",
		"  Status.ACME.example  ":    "status.acme.example",
		"bücher.example":             "xn--bcher-kva.example",
		"a-b.c-d.example.co.uk":      "a-b.c-d.example.co.uk",
		"status-1.acme.example":      "status-1.acme.example",
		"xn--bcher-kva.example":      "xn--bcher-kva.example",
		"deep.sub.domain.acme.io":    "deep.sub.domain.acme.io",
		"acme.example.status.org":    "acme.example.status.org",
		"notapp.example.test.evil.x": "notapp.example.test.evil.x",
	}
	for in, want := range good {
		got, err := statuspages.NormalizeHostname(in, reserved)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "localhost", "intranet", "127.0.0.1", "10.0.0.1", "[::1]", "2130706433", "0x7f.1", "1.2.3", "::1",
		"status.acme.example.", "http://status.acme.example", "status.acme.example/path", "status.acme.example:443", "user@acme.example",
		"-bad.example", "bad-.example", "a..b.example", "_dmarc.example.com", "has space.example", "wild*.example",
		"foo.local", "foo.internal", "foo.localhost", "printer.lan", "foo.corp",
		"app.example.test", "www.app.example.test", "status.example.test", "x.status.example.test", "APP.EXAMPLE.TEST",
		strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 130) + "example", "１２７.０.０.１",
	} {
		if got, err := statuspages.NormalizeHostname(in, reserved); err == nil {
			t.Errorf("%q should be rejected, got %q", in, got)
		}
	}
}

func claim(t *testing.T, c *apitest.Client, pageID, host string) (id, token string) {
	t.Helper()
	r := c.Do("POST", "/v1/status-pages/"+pageID+"/domains", map[string]any{"hostname": host})
	if r.Code != 201 {
		t.Fatalf("claim %s: %d %s", host, r.Code, r.Body)
	}
	v := r.JSON()["verification"].(map[string]any)
	if v["record_type"] != "TXT" || v["name"] != "_vel-verify."+strings.ToLower(host) || !strings.HasPrefix(v["value"].(string), "vel-verify=") {
		t.Fatalf("verification instructions: %v", v)
	}
	return r.Str("id"), strings.TrimPrefix(v["value"].(string), "vel-verify=")
}

func verify(c *apitest.Client, pageID, domainID string) *apitest.Resp {
	return c.Do("POST", "/v1/status-pages/"+pageID+"/domains/"+domainID+"/verify", nil)
}

func TestDomainVerificationFlow(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	pid := page(t, c, "acme").Str("id")
	did, token := claim(t, c, pid, "Status.Acme.example")

	// Not published yet.
	if r := verify(c, pid, did); r.Code != 422 || r.ErrCode() != "domain_not_verified" {
		t.Fatalf("before publishing: %d %s", r.Code, r.Body)
	}
	// Asking again immediately is rate limited (verification must not become a DNS query generator).
	if r := verify(c, pid, did); r.Code != 429 || r.Header.Get("Retry-After") == "" {
		t.Fatalf("rapid retry: %d %s", r.Code, r.Body)
	}
	h.Clock.Advance(20 * time.Second)

	// A wrong value does not verify.
	h.DNS.Set("_vel-verify.status.acme.example", "vel-verify=somebody-elses-token", "v=spf1 -all")
	if r := verify(c, pid, did); r.Code != 422 {
		t.Fatalf("wrong token: %d %s", r.Code, r.Body)
	}
	h.Clock.Advance(20 * time.Second)

	// DNS outage is reported as "not yet", never as success.
	h.DNS.Err = &net.DNSError{Err: "server misbehaving", IsTemporary: true}
	if r := verify(c, pid, did); r.Code != 422 {
		t.Fatalf("dns outage: %d", r.Code)
	}
	h.DNS.Err = nil
	h.Clock.Advance(20 * time.Second)

	// The right record, with unrelated records beside it.
	h.DNS.Set("_vel-verify.status.acme.example", "v=spf1 -all", "vel-verify="+token)
	r := verify(c, pid, did)
	if r.Code != 200 || r.JSON()["verified"] != true || r.JSON()["verification"] != nil {
		t.Fatalf("verify: %d %s", r.Code, r.Body)
	}
	// Verified domains are visible to the public service role, unverified ones are not.
	var visible int
	if err := h.Env.StatusPage.QueryRow(ctx, `SELECT count(*) FROM custom_domains`).Scan(&visible); err != nil || visible != 1 {
		t.Fatalf("status page role sees %d domains: %v", visible, err)
	}
	// Verifying again is harmless.
	h.Clock.Advance(20 * time.Second)
	if r := verify(c, pid, did); r.Code != 200 {
		t.Fatalf("re-verify: %d", r.Code)
	}
	if r := c.Do("DELETE", "/v1/status-pages/"+pid+"/domains/"+did, nil); r.Code != 204 {
		t.Fatalf("delete domain: %d", r.Code)
	}
	if err := h.Env.StatusPage.QueryRow(ctx, `SELECT count(*) FROM custom_domains`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("deleted domain must stop being served: %d %v", visible, err)
	}
}

func TestSquattingOnAHostnameCannotLockOutTheRealOwner(t *testing.T) {
	h := apitest.New(t)
	attacker := h.User("attacker@example.test", "Attacker")
	owner := h.User("owner@example.test", "Real Owner")
	ap := page(t, attacker, "attacker-page").Str("id")
	op := page(t, owner, "real-page").Str("id")

	// The attacker claims the victim's hostname first. They cannot prove DNS control, so nothing is served.
	aid, _ := claim(t, attacker, ap, "status.victim.example")
	oid, otoken := claim(t, owner, op, "status.victim.example") // the claim is not blocked
	h.DNS.Set("_vel-verify.status.victim.example", "vel-verify="+otoken)
	if r := verify(attacker, ap, aid); r.Code != 422 {
		t.Fatalf("attacker verified without the record: %d %s", r.Code, r.Body)
	}
	if r := verify(owner, op, oid); r.Code != 200 {
		t.Fatalf("real owner could not verify: %d %s", r.Code, r.Body)
	}

	// Even if the attacker later learns the owner's token and the record is public, the hostname is taken.
	h.Clock.Advance(time.Minute)
	var attackerToken string
	if err := h.Env.Admin.QueryRow(ctx, `SELECT verification_token FROM custom_domains WHERE id = $1`, aid).Scan(&attackerToken); err != nil {
		t.Fatal(err)
	}
	h.DNS.Set("_vel-verify.status.victim.example", "vel-verify="+otoken, "vel-verify="+attackerToken)
	if r := verify(attacker, ap, aid); r.Code != 409 || r.ErrCode() != "domain_taken" {
		t.Fatalf("a hostname verified by one team cannot be verified by another: %d %s", r.Code, r.Body)
	}
	// Tokens are per claim and random.
	var tokens int
	if err := h.Env.Admin.QueryRow(ctx, `SELECT count(DISTINCT verification_token) FROM custom_domains`).Scan(&tokens); err != nil || tokens != 2 {
		t.Fatalf("per-claim tokens: %d %v", tokens, err)
	}
}

func TestDomainRulesAndLimits(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	other := h.User("other@example.test", "Other")
	if _, err := h.Env.Admin.Exec(context.Background(), `UPDATE tenants SET plan_id = 'scale'`); err != nil {
		t.Fatal(err)
	}
	pid := page(t, c, "acme").Str("id")

	for _, host := range []string{"127.0.0.1", "localhost", "app.example.test", "foo.status.example.test", "no-dots", "a b.example"} {
		if r := c.Do("POST", "/v1/status-pages/"+pid+"/domains", map[string]any{"hostname": host}); r.Code != 422 || r.ErrCode() != "invalid_domain" {
			t.Errorf("%q: %d %s", host, r.Code, r.Body)
		}
	}
	claim(t, c, pid, "one.acme.example")
	if r := c.Do("POST", "/v1/status-pages/"+pid+"/domains", map[string]any{"hostname": "ONE.acme.example"}); r.Code != 422 {
		t.Errorf("duplicate on the same page: %d", r.Code)
	}
	claim(t, c, pid, "two.acme.example")
	claim(t, c, pid, "three.acme.example")
	if r := c.Do("POST", "/v1/status-pages/"+pid+"/domains", map[string]any{"hostname": "four.acme.example"}); r.Code != 422 {
		t.Errorf("domain limit: %d", r.Code)
	}
	// Other teams cannot touch the page's domains.
	var did string
	if err := h.Env.Admin.QueryRow(ctx, `SELECT id::text FROM custom_domains LIMIT 1`).Scan(&did); err != nil {
		t.Fatal(err)
	}
	if r := other.Do("POST", "/v1/status-pages/"+pid+"/domains", map[string]any{"hostname": "x.other.example"}); r.Code != 404 {
		t.Errorf("foreign add: %d", r.Code)
	}
	if r := verify(other, pid, did); r.Code != 404 {
		t.Errorf("foreign verify: %d", r.Code)
	}
	if r := other.Do("DELETE", "/v1/status-pages/"+pid+"/domains/"+did, nil); r.Code != 404 {
		t.Errorf("foreign delete: %d", r.Code)
	}
	// A domain id from a different page of the same team does not work through the wrong page.
	pid2 := page(t, c, "acme-two").Str("id")
	if r := verify(c, pid2, did); r.Code != 404 {
		t.Errorf("domain through the wrong page: %d", r.Code)
	}
}

func TestRecheckRevokesDomainsWhoseProofIsGone(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	pid := page(t, c, "acme").Str("id")
	did, token := claim(t, c, pid, "status.acme.example")
	h.DNS.Set("_vel-verify.status.acme.example", "vel-verify="+token)
	if r := verify(c, pid, did); r.Code != 200 {
		t.Fatalf("verify: %d %s", r.Code, r.Body)
	}
	rc := statuspages.NewRechecker(h.Env.System, h.DNS, slog.New(slog.DiscardHandler))
	rc.SetClock(h.Clock.Now)
	verified := func() bool {
		var v bool
		if err := h.Env.Admin.QueryRow(ctx, `SELECT verified_at IS NOT NULL FROM custom_domains WHERE id = $1`, did).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}

	// Not due yet.
	if n, _, err := rc.Run(ctx, 10); err != nil || n != 0 {
		t.Fatalf("not due: %d %v", n, err)
	}
	// Still proven: stays verified.
	h.Clock.Advance(statuspages.RecheckAfter + time.Hour)
	if n, rev, err := rc.Run(ctx, 10); err != nil || n != 1 || rev != 0 || !verified() {
		t.Fatalf("proven: checked=%d revoked=%d err=%v verified=%v", n, rev, err, verified())
	}
	// A DNS outage never counts against the owner, however long it lasts.
	h.DNS.Err = &net.DNSError{Err: "timeout", IsTimeout: true}
	for i := 0; i < statuspages.RecheckFailures+2; i++ {
		h.Clock.Advance(statuspages.RecheckAfter + time.Hour)
		if _, rev, err := rc.Run(ctx, 10); err != nil || rev != 0 || !verified() {
			t.Fatalf("outage round %d: revoked=%d err=%v verified=%v", i, rev, err, verified())
		}
	}
	h.DNS.Err = nil
	// The record disappears: it takes several consecutive misses to revoke.
	h.DNS.Set("_vel-verify.status.acme.example")
	for i := 1; i < statuspages.RecheckFailures; i++ {
		h.Clock.Advance(statuspages.RecheckAfter + time.Hour)
		if _, rev, err := rc.Run(ctx, 10); err != nil || rev != 0 || !verified() {
			t.Fatalf("miss %d: revoked=%d err=%v verified=%v", i, rev, err, verified())
		}
	}
	// The record comes back before the last miss: the counter resets.
	h.DNS.Set("_vel-verify.status.acme.example", "vel-verify="+token)
	h.Clock.Advance(statuspages.RecheckAfter + time.Hour)
	if _, rev, _ := rc.Run(ctx, 10); rev != 0 || !verified() {
		t.Fatal("a returning record must reset the failure count")
	}
	h.DNS.Set("_vel-verify.status.acme.example")
	for i := 1; i <= statuspages.RecheckFailures; i++ {
		h.Clock.Advance(statuspages.RecheckAfter + time.Hour)
		if _, _, err := rc.Run(ctx, 10); err != nil {
			t.Fatal(err)
		}
	}
	if verified() {
		t.Fatal("after repeated misses the domain must stop being served")
	}
	var visible int
	if err := h.Env.StatusPage.QueryRow(ctx, `SELECT count(*) FROM custom_domains`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("revoked domain visible to the public role: %d %v", visible, err)
	}
}
