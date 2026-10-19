package security_test

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/alerting/send"
	"github.com/vel-app/vel/api/internal/apitest"
	"github.com/vel-app/vel/api/internal/security"
	"github.com/vel-app/vel/pkg/watch"
)

var ctx = context.Background()

const slackURL = "https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXXXXXX"

type env struct {
	h      *apitest.Harness
	owner  *apitest.Client
	tenant uuid.UUID
}

func newEnv(t *testing.T) *env {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	_, tenant := owner.IDs()
	if _, err := h.Env.Admin.Exec(ctx, `UPDATE tenants SET plan_id = 'team'`); err != nil {
		t.Fatal(err)
	}
	return &env{h: h, owner: owner, tenant: tenant}
}

func goodTLS() *watch.TLSReport {
	return &watch.TLSReport{Supports: map[string]bool{"TLS 1.2": true, "TLS 1.3": true}, DaysLeft: 80, Version: "TLS 1.3",
		Chain: []watch.CertInfo{{KeyAlg: "ECDSA", KeyBits: 256, SigAlg: "ECDSA-SHA256"}}}
}

func legacyTLS() *watch.TLSReport {
	r := goodTLS()
	r.Supports["TLS 1.0"] = true
	return r
}

func weakHeaders() *watch.HeaderResult {
	return &watch.HeaderResult{Status: 200, Headers: map[string]string{"server": "nginx"}}
}

func bestHeaders() *watch.HeaderResult {
	yes := true
	return &watch.HeaderResult{Status: 200, HTTPRedirect: &yes, Headers: map[string]string{
		"strict-transport-security": "max-age=63072000; includeSubDomains; preload",
		"content-security-policy":   "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
		"x-content-type-options":    "nosniff", "referrer-policy": "no-referrer", "permissions-policy": "camera=()",
	}}
}

func page(sum byte, title string, ext ...string) *watch.Page {
	return &watch.Page{Status: 200, Size: 4000, SHA256: bytes.Repeat([]byte{sum}, 32), Title: title, ExternalHosts: append([]string{}, ext...), Phrases: []string{}}
}

// verified adds a domain and proves it.
func (e *env) verified(t *testing.T, host string) string {
	t.Helper()
	r := e.owner.Do("POST", "/v1/security/domains", map[string]any{"hostname": host})
	if r.Code != 201 {
		t.Fatalf("add %s: %d %s", host, r.Code, r.Body)
	}
	id := r.Str("id")
	e.h.Prober.SetProof(host, watch.Proven)
	if v := e.owner.Do("POST", "/v1/security/domains/"+id+"/verify", nil); v.Code != 200 || v.JSON()["verified"] != true {
		t.Fatalf("verify %s: %d %s", host, v.Code, v.Body)
	}
	return id
}

func (e *env) run(t *testing.T) int {
	t.Helper()
	n, err := e.h.Scanner.RunDue(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

type finding struct{ ID, Rule, Severity, Status, Source string }

func (e *env) findings(t *testing.T, c *apitest.Client, query string) []finding {
	t.Helper()
	r := c.Do("GET", "/v1/security/findings?"+query, nil)
	if r.Code != 200 {
		t.Fatalf("findings: %d %s", r.Code, r.Body)
	}
	var out []finding
	for _, x := range r.JSON()["findings"].([]any) {
		m := x.(map[string]any)
		out = append(out, finding{fmt.Sprint(m["id"]), fmt.Sprint(m["rule"]), fmt.Sprint(m["severity"]), fmt.Sprint(m["status"]), fmt.Sprint(m["source"])})
	}
	return out
}

func find(fs []finding, rule string) *finding {
	for i := range fs {
		if fs[i].Rule == rule {
			return &fs[i]
		}
	}
	return nil
}

func (e *env) setSeen(t *testing.T) {
	t.Helper()
	p := e.h.Prober
	p.TLSRep, p.Hdr = goodTLS(), bestHeaders()
	p.Recs = map[string]watch.Records{}
	p.Exp = &watch.Expiry{Domain: "example.org", ExpiresAt: e.h.Clock.Now().Add(300 * 24 * time.Hour)}
	p.Pages = map[string]*watch.Page{"shop.example.org/": page(1, "Shop")}
}

// ---- access control and validation ---------------------------------------------------------------

func TestPermissionsAndValidation(t *testing.T) {
	e := newEnv(t)
	anon := e.h.NewClient()
	if r := anon.Do("GET", "/v1/security/domains", nil); r.Code != 401 {
		t.Fatalf("anonymous: %d", r.Code)
	}
	viewer := e.h.Member(e.owner, "viewer@example.test", "viewer")
	member := e.h.Member(e.owner, "member@example.test", "member")
	body := map[string]any{"hostname": "shop.example.org"}
	for name, c := range map[string]*apitest.Client{"viewer": viewer, "member": member} {
		if r := c.Do("POST", "/v1/security/domains", body); r.Code != 403 {
			t.Errorf("%s adding a domain: %d", name, r.Code)
		}
	}
	if r := viewer.Do("GET", "/v1/security/domains", nil); r.Code != 200 {
		t.Errorf("viewer list: %d", r.Code)
	}
	admin := e.h.Member(e.owner, "admin@example.test", "admin")
	r := admin.Do("POST", "/v1/security/domains", body)
	if r.Code != 201 {
		t.Fatalf("admin add: %d %s", r.Code, r.Body)
	}
	id := r.Str("id")
	// Writers can scan or triage but not verify, delete or authorise the port check.
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/v1/security/domains/" + id + "/verify", nil},
		{"DELETE", "/v1/security/domains/" + id, nil},
		{"PATCH", "/v1/security/domains/" + id, map[string]any{"port_check": true}},
		{"PUT", "/v1/security/settings", map[string]any{"min_severity": "low", "digest_enabled": true, "channel_ids": []string{}}},
	} {
		if r := member.Do(c.method, c.path, c.body); r.Code != 403 {
			t.Errorf("member %s %s: %d", c.method, c.path, r.Code)
		}
		if r := viewer.Do(c.method, c.path, c.body); r.Code != 403 {
			t.Errorf("viewer %s %s: %d", c.method, c.path, r.Code)
		}
	}
	if r := viewer.Do("POST", "/v1/security/domains/"+id+"/scan", nil); r.Code != 403 {
		t.Errorf("viewer scan: %d", r.Code)
	}

	for _, bad := range []string{"", "localhost", "127.0.0.1", "10.0.0.5", "[::1]", "intranet", "a.internal", "http://shop.example.org", "shop.example.org/x", "user@example.org", "app.example.test", "_x.example.org", "169.254.169.254", "0x7f.1"} {
		if r := e.owner.Do("POST", "/v1/security/domains", map[string]any{"hostname": bad}); r.Code != 422 {
			t.Errorf("hostname %q: %d %s", bad, r.Code, r.Body)
		}
	}
	if r := e.owner.Do("POST", "/v1/security/domains", map[string]any{"hostname": "ok.example.org", "method": "carrier_pigeon"}); r.Code != 422 {
		t.Errorf("bad method: %d", r.Code)
	}
	if r := e.owner.Do("POST", "/v1/security/domains", `{"hostname":"ok.example.org","extra":1}`); r.Code != 400 && r.Code != 422 {
		t.Errorf("unknown field accepted: %d", r.Code)
	}
	if r := e.owner.Do("POST", "/v1/security/domains", body); r.Code != 422 {
		t.Errorf("duplicate: %d", r.Code)
	}
}

func TestPlanLimit(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("free@example.test", "Free")
	if r := owner.Do("POST", "/v1/security/domains", map[string]any{"hostname": "one.example.org"}); r.Code != 201 {
		t.Fatalf("first: %d %s", r.Code, r.Body)
	}
	if r := owner.Do("POST", "/v1/security/domains", map[string]any{"hostname": "two.example.org"}); r.Code != 409 || r.ErrCode() != "plan_limit" {
		t.Fatalf("second on the free plan: %d %s", r.Code, r.Body)
	}
}

// ---- ownership ----------------------------------------------------------------------------------------

func TestOwnershipVerification(t *testing.T) {
	e := newEnv(t)
	r := e.owner.Do("POST", "/v1/security/domains", map[string]any{"hostname": "Shop.Example.org"})
	if r.Code != 201 {
		t.Fatal(r.Body)
	}
	id := r.Str("id")
	v := r.JSON()["verification"].(map[string]any)
	if r.Str("hostname") != "shop.example.org" || v["record_type"] != "TXT" || v["name"] != "_vel-verify.shop.example.org" || !strings.HasPrefix(fmt.Sprint(v["value"]), "vel-verify=") {
		t.Fatalf("instructions: %s", r.Body)
	}
	if got := e.owner.Do("GET", "/v1/security/domains/"+id, nil).JSON()["domain"].(map[string]any)["verification"]; got == nil {
		t.Fatal("an unverified domain must keep showing its instructions")
	}

	if r := e.owner.Do("POST", "/v1/security/domains/"+id+"/verify", nil); r.Code != 422 || r.ErrCode() != "domain_not_verified" {
		t.Fatalf("no proof yet: %d %s", r.Code, r.Body)
	}
	if r := e.owner.Do("POST", "/v1/security/domains/"+id+"/verify", nil); r.Code != 429 {
		t.Fatalf("verification must be rate limited: %d", r.Code)
	}
	e.h.Clock.Advance(11 * time.Second)
	e.h.Prober.SetProof("shop.example.org", watch.Unknown) // a DNS hiccup is not proof
	if r := e.owner.Do("POST", "/v1/security/domains/"+id+"/verify", nil); r.Code != 422 {
		t.Fatalf("unknown outcome verified the domain: %d", r.Code)
	}
	e.h.Clock.Advance(11 * time.Second)
	e.h.Prober.SetProof("shop.example.org", watch.Proven)
	r = e.owner.Do("POST", "/v1/security/domains/"+id+"/verify", nil)
	if r.Code != 200 || r.JSON()["verified"] != true || r.JSON()["verification"] != nil {
		t.Fatalf("verify: %d %s", r.Code, r.Body)
	}

	// http_file method
	h := e.owner.Do("POST", "/v1/security/domains", map[string]any{"hostname": "files.example.org", "method": "http_file"})
	hv := h.JSON()["verification"].(map[string]any)
	if h.Code != 201 || hv["path"] != "/.well-known/vel-verify.txt" || hv["name"] != nil {
		t.Fatalf("http instructions: %d %s", h.Code, h.Body)
	}
	var n int
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action IN ('security.domain.add', 'security.domain.verify')`, e.tenant).Scan(&n); err != nil || n != 3 {
		t.Fatalf("audit entries: %d %v", n, err)
	}
}

func TestUnverifiedDomainsAreNeverScanned(t *testing.T) {
	e := newEnv(t)
	r := e.owner.Do("POST", "/v1/security/domains", map[string]any{"hostname": "shop.example.org"})
	id := r.Str("id")
	e.setSeen(t)
	for i := 0; i < 3; i++ {
		if n := e.run(t); n != 0 {
			t.Fatalf("ran %d checks for an unverified domain", n)
		}
		e.h.Clock.Advance(48 * time.Hour)
	}
	if calls := e.h.Prober.Calls(); len(calls) != 0 {
		t.Fatalf("an unverified domain was probed: %v", calls)
	}
	if r := e.owner.Do("POST", "/v1/security/domains/"+id+"/scan", nil); r.Code != 409 {
		t.Fatalf("scan now on an unverified domain: %d", r.Code)
	}
	if r := e.owner.Do("PATCH", "/v1/security/domains/"+id, map[string]any{"port_check": true}); r.Code != 409 {
		t.Fatalf("port check on an unverified domain: %d", r.Code)
	}
	var n int
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM watch_schedule`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("schedule rows for an unverified domain: %d %v", n, err)
	}
}

func TestOwnershipLossStopsScanningAndRaisesAFinding(t *testing.T) {
	e := newEnv(t)
	e.setSeen(t)
	id := e.verified(t, "shop.example.org")
	e.run(t) // everything runs once, including the baseline
	e.h.Prober.Reset()
	e.h.Prober.SetProof("shop.example.org", watch.Unknown)
	for i := 0; i < 5; i++ { // lookups that fail say nothing
		e.h.Clock.Advance(25 * time.Hour)
		e.run(t)
	}
	if v := e.owner.Do("GET", "/v1/security/domains/"+id, nil).JSON()["domain"].(map[string]any); v["verified"] != true {
		t.Fatal("unknown proof results revoked the domain")
	}
	e.h.Prober.SetProof("shop.example.org", watch.Missing)
	for i := 0; i < 3; i++ {
		e.h.Clock.Advance(25 * time.Hour)
		e.run(t)
	}
	if v := e.owner.Do("GET", "/v1/security/domains/"+id, nil).JSON()["domain"].(map[string]any); v["verified"] != false || v["verification"] == nil {
		t.Fatalf("domain should be revoked: %v", v)
	}
	if f := find(e.findings(t, e.owner, ""), "ownership.lost"); f == nil || f.Severity != "high" {
		t.Fatal("no ownership.lost finding")
	}
	e.h.Prober.Reset()
	e.h.Clock.Advance(48 * time.Hour)
	if n := e.run(t); n != 0 || e.h.Prober.ActiveCalls("shop.example.org") != 0 {
		t.Fatalf("a revoked domain was still scanned: %d %v", n, e.h.Prober.Calls())
	}
}

// ---- scanning -----------------------------------------------------------------------------------------

func TestScanProducesExplainableFindingsAndResolvesThem(t *testing.T) {
	e := newEnv(t)
	p := e.h.Prober
	p.TLSRep, p.Hdr = legacyTLS(), weakHeaders()
	p.Exp = &watch.Expiry{Domain: "example.org", ExpiresAt: e.h.Clock.Now().Add(10 * 24 * time.Hour), Registrar: "Test Registrar"}
	p.Pages = map[string]*watch.Page{"shop.example.org/": page(1, "Shop")}
	id := e.verified(t, "shop.example.org")

	if n := e.run(t); n != 7 {
		t.Fatalf("ran %d checks, want 7 (the port check is opt-in)", n)
	}
	for _, c := range p.Calls() {
		if strings.HasPrefix(c, "ports") {
			t.Fatal("the port check ran without authorisation")
		}
	}
	fs := e.findings(t, e.owner, "")
	for rule, sev := range map[string]string{"headers.hsts_missing": "medium", "headers.csp_missing": "medium", "tls.legacy_protocols": "medium", "expiry.domain": "medium", "headers.nosniff_missing": "low"} {
		if f := find(fs, rule); f == nil || f.Severity != sev || f.Status != "open" {
			t.Errorf("%s: %+v", rule, f)
		}
	}
	if find(fs, "dns.changed") != nil || find(fs, "ct.new_certificate") != nil {
		t.Fatal("the first DNS snapshot and CT list are baselines, not findings")
	}
	d := e.owner.Do("GET", "/v1/security/domains/"+id, nil)
	j := d.JSON()
	if j["tls"].(map[string]any)["grade"] == nil || j["headers"].(map[string]any)["score"] == nil || j["expiry"].(map[string]any)["registrar"] != "Test Registrar" || len(j["schedule"].([]any)) != 7 {
		t.Fatalf("detail: %s", d.Body)
	}
	if dom := j["domain"].(map[string]any); dom["header_score"] == nil || dom["tls_grade"] == nil || dom["open_findings"].(float64) < 5 {
		t.Fatalf("summary: %v", dom)
	}
	ev := e.owner.Do("GET", "/v1/security/findings?status=open&severity=medium", nil)
	if !strings.Contains(string(ev.Body), `"rule":"headers.hsts_missing"`) || strings.Contains(string(ev.Body), `"severity":"low"`) {
		t.Fatalf("severity filter: %s", ev.Body)
	}

	// Team marks one as a false positive.
	csp := find(fs, "headers.csp_missing")
	if r := e.owner.Do("POST", "/v1/security/findings/"+csp.ID+"/status", map[string]any{"status": "false_positive", "note": "CSP is set by our CDN"}); r.Code != 200 || r.Str("status") != "false_positive" {
		t.Fatalf("false positive: %d %s", r.Code, r.Body)
	}

	// Fixes are noticed: state findings resolve by themselves.
	p.TLSRep, p.Hdr = goodTLS(), bestHeaders()
	p.Exp = &watch.Expiry{Domain: "example.org", ExpiresAt: e.h.Clock.Now().Add(400 * 24 * time.Hour)}
	e.h.Clock.Advance(25 * time.Hour)
	e.run(t)
	fs = e.findings(t, e.owner, "status=all")
	for _, rule := range []string{"headers.hsts_missing", "tls.legacy_protocols", "expiry.domain", "headers.nosniff_missing"} {
		if f := find(fs, rule); f == nil || f.Status != "resolved" {
			t.Errorf("%s should be resolved: %+v", rule, f)
		}
	}
	if f := find(fs, "headers.csp_missing"); f.Status != "false_positive" {
		t.Fatalf("a false positive must not be resolved or reopened: %+v", f)
	}
	if open := e.findings(t, e.owner, ""); len(open) != 0 {
		t.Fatalf("open findings after fixes: %+v", open)
	}

	// The problem comes back: resolved findings reopen, the false positive stays quiet.
	p.Hdr = weakHeaders()
	e.h.Clock.Advance(7 * time.Hour)
	e.run(t)
	fs = e.findings(t, e.owner, "status=all")
	if f := find(fs, "headers.hsts_missing"); f.Status != "open" {
		t.Fatalf("regression not reopened: %+v", f)
	}
	if f := find(fs, "headers.csp_missing"); f.Status != "false_positive" {
		t.Fatalf("false positive reopened: %+v", f)
	}
}

func TestAcknowledgeStaysQuietUntilSeverityRises(t *testing.T) {
	e := newEnv(t)
	p := e.h.Prober
	e.setSeen(t)
	p.Exp = &watch.Expiry{Domain: "example.org", ExpiresAt: e.h.Clock.Now().Add(20 * 24 * time.Hour)}
	e.verified(t, "shop.example.org")
	e.run(t)
	f := find(e.findings(t, e.owner, ""), "expiry.domain")
	if f == nil || f.Severity != "low" {
		t.Fatalf("%+v", f)
	}
	if r := e.owner.Do("POST", "/v1/security/findings/"+f.ID+"/status", map[string]any{"status": "acknowledged"}); r.Code != 200 {
		t.Fatal(r.Body)
	}
	e.h.Clock.Advance(25 * time.Hour) // 19 days left: still low, stays acknowledged
	e.run(t)
	if f := find(e.findings(t, e.owner, ""), "expiry.domain"); f.Status != "acknowledged" {
		t.Fatalf("%+v", f)
	}
	p.Exp = &watch.Expiry{Domain: "example.org", ExpiresAt: e.h.Clock.Now().Add(5 * 24 * time.Hour)}
	e.h.Clock.Advance(25 * time.Hour)
	e.run(t)
	if f := find(e.findings(t, e.owner, ""), "expiry.domain"); f.Status != "open" || f.Severity != "high" {
		t.Fatalf("a worse state must reopen an acknowledged finding: %+v", f)
	}
	if r := e.owner.Do("POST", "/v1/security/findings/"+f.ID+"/status", map[string]any{"status": "shrug"}); r.Code != 422 {
		t.Fatalf("bad status: %d", r.Code)
	}
	if r := e.owner.Do("POST", "/v1/security/findings/"+f.ID+"/status", map[string]any{"status": "resolved", "note": strings.Repeat("x", 501)}); r.Code != 422 {
		t.Fatalf("long note: %d", r.Code)
	}
}

func TestDNSChangeDetection(t *testing.T) {
	e := newEnv(t)
	e.setSeen(t)
	p := e.h.Prober
	p.Recs["shop.example.org"] = watch.Records{"A": {"203.0.113.1"}, "NS": {"ns1.example.net"}, "MX": {"10 mail.example.org"}}
	id := e.verified(t, "shop.example.org")
	e.run(t)
	if len(e.findings(t, e.owner, "status=all")) != 0 {
		t.Fatalf("baseline raised findings: %+v", e.findings(t, e.owner, "status=all"))
	}
	e.h.Clock.Advance(2 * time.Hour)
	e.run(t) // unchanged: nothing
	p.Recs["shop.example.org"] = watch.Records{"A": {"203.0.113.9"}, "NS": {"ns.evil.test"}, "MX": {"10 mail.example.org"}}
	e.h.Clock.Advance(2 * time.Hour)
	e.run(t)
	f := find(e.findings(t, e.owner, ""), "dns.changed")
	if f == nil || f.Severity != "high" {
		t.Fatalf("nameserver change must be high: %+v", f)
	}
	e.h.Clock.Advance(2 * time.Hour)
	e.run(t)
	n := 0
	for _, x := range e.findings(t, e.owner, "status=all") {
		if x.Rule == "dns.changed" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("the same change was reported %d times", n)
	}
	// Only address records: low. Narrowing the watched types removes the noise.
	p.Recs["shop.example.org"] = watch.Records{"A": {"203.0.113.77"}, "NS": {"ns.evil.test"}, "MX": {"10 mail.example.org"}}
	e.h.Clock.Advance(2 * time.Hour)
	e.run(t)
	cnt := 0
	for _, x := range e.findings(t, e.owner, "status=all") {
		if x.Rule == "dns.changed" && x.Severity == "low" {
			cnt++
		}
	}
	if cnt != 1 {
		t.Fatalf("address change should be one low finding, got %d", cnt)
	}
	if r := e.owner.Do("PATCH", "/v1/security/domains/"+id, map[string]any{"dns_record_types": []string{"NS", "MX"}}); r.Code != 200 {
		t.Fatalf("patch: %d %s", r.Code, r.Body)
	}
	if r := e.owner.Do("PATCH", "/v1/security/domains/"+id, map[string]any{"dns_record_types": []string{"SRV"}}); r.Code != 422 {
		t.Fatalf("bad type: %d", r.Code)
	}
	if r := e.owner.Do("PATCH", "/v1/security/domains/"+id, map[string]any{"dns_record_types": []string{}}); r.Code != 422 {
		t.Fatalf("empty types: %d", r.Code)
	}
	p.Recs["shop.example.org"] = watch.Records{"A": {"203.0.113.100"}, "NS": {"ns.evil.test"}, "MX": {"10 mail.example.org"}}
	e.h.Clock.Advance(2 * time.Hour)
	e.run(t)
	cnt = 0
	for _, x := range e.findings(t, e.owner, "status=all") {
		if x.Rule == "dns.changed" {
			cnt++
		}
	}
	if cnt != 2 {
		t.Fatalf("A is no longer watched; findings: %d", cnt)
	}

	p.RecsErr = fmt.Errorf("dns A lookup failed")
	e.h.Clock.Advance(2 * time.Hour)
	e.run(t)
	d := e.owner.Do("GET", "/v1/security/domains/"+id, nil).JSON()
	for _, s := range d["schedule"].([]any) {
		m := s.(map[string]any)
		if m["check"] == "dns" && (m["last_ok"] != false || m["last_error"] == nil) {
			t.Fatalf("a resolver failure must be recorded as a failed run, not as changed records: %v", m)
		}
	}
	if cnt := len(e.findings(t, e.owner, "status=all")); cnt != 2 {
		t.Fatalf("a resolver failure created findings: %d", cnt)
	}
}

func TestCertificateTransparency(t *testing.T) {
	e := newEnv(t)
	e.setSeen(t)
	p := e.h.Prober
	old := watch.CTCert{Serial: "01", Issuer: "C=US, O=Good CA", NotBefore: e.h.Clock.Now().Add(-30 * 24 * time.Hour), NotAfter: e.h.Clock.Now().Add(60 * 24 * time.Hour), Names: []string{"shop.example.org"}}
	p.CTs = []watch.CTCert{old}
	id := e.verified(t, "shop.example.org")
	e.run(t)
	if len(e.findings(t, e.owner, "status=all")) != 0 {
		t.Fatal("existing certificates must be a baseline")
	}
	same := watch.CTCert{Serial: "02", Issuer: "C=US, O=Good CA", NotBefore: e.h.Clock.Now(), NotAfter: e.h.Clock.Now().Add(90 * 24 * time.Hour), Names: []string{"shop.example.org"}}
	rogue := watch.CTCert{Serial: "03", Issuer: "C=XX, O=Unknown CA", NotBefore: e.h.Clock.Now(), NotAfter: e.h.Clock.Now().Add(90 * 24 * time.Hour), Names: []string{"shop.example.org", "login.shop.example.org"}}
	p.CTs = []watch.CTCert{rogue, same, old}
	e.h.Clock.Advance(7 * time.Hour)
	e.run(t)
	var got []finding
	for _, f := range e.findings(t, e.owner, "") {
		if f.Rule == "ct.new_certificate" {
			got = append(got, f)
		}
	}
	if len(got) != 2 {
		t.Fatalf("new certificates: %+v", got)
	}
	sev := map[string]int{}
	for _, f := range got {
		sev[f.Severity]++
	}
	if sev["low"] != 1 || sev["medium"] != 1 {
		t.Fatalf("a new issuer must rate higher than a known one: %v", sev)
	}
	e.h.Clock.Advance(7 * time.Hour)
	e.run(t)
	if again := e.owner.Do("GET", "/v1/security/findings?status=all", nil); strings.Count(string(again.Body), "ct.new_certificate") != 2 {
		t.Fatal("certificates reported twice")
	}
	if d := e.owner.Do("GET", "/v1/security/domains/"+id, nil); len(d.JSON()["certificates"].([]any)) != 3 {
		t.Fatalf("certificate list: %s", d.Body)
	}
	p.CTErr = fmt.Errorf("certificate transparency lookup failed")
	e.h.Clock.Advance(7 * time.Hour)
	e.run(t) // third-party outage: recorded, no findings
	if strings.Count(string(e.owner.Do("GET", "/v1/security/findings?status=all", nil).Body), "ct.new_certificate") != 2 {
		t.Fatal("an outage of the CT service changed findings")
	}
}

func TestContentChangeAndDefacementIndicators(t *testing.T) {
	e := newEnv(t)
	e.setSeen(t)
	p := e.h.Prober
	id := e.verified(t, "shop.example.org")
	if r := e.owner.Do("POST", "/v1/security/domains/"+id+"/urls", map[string]any{"path": "/", "mode": "dynamic"}); r.Code != 201 {
		t.Fatalf("add home page: %d %s", r.Code, r.Body)
	}
	for _, body := range []any{
		map[string]any{"path": "/app.js", "mode": "static"},
		map[string]any{"path": "/../etc/passwd"}, map[string]any{"path": "/a?b=1"}, map[string]any{"path": "x"}, map[string]any{"path": "/ok", "mode": "wild"},
	} {
		r := e.owner.Do("POST", "/v1/security/domains/"+id+"/urls", body)
		if m := body.(map[string]any); m["path"] == "/app.js" {
			if r.Code != 201 {
				t.Fatalf("add url: %d %s", r.Code, r.Body)
			}
		} else if r.Code != 422 {
			t.Errorf("%v: %d", body, r.Code)
		}
	}
	p.Pages = map[string]*watch.Page{"shop.example.org/app.js": page(1, ""), "shop.example.org/": page(5, "Shop", "cdn.example.net")}
	e.run(t)
	if len(e.findings(t, e.owner, "status=all")) != 0 {
		t.Fatal("first fingerprints are baselines")
	}
	// The static file changes in place, and the home page starts loading a script from a new host and gets defaced.
	p.Pages["shop.example.org/app.js"] = page(2, "")
	hacked := page(6, "Shop", "cdn.example.net", "evil.example.net")
	hacked.Phrases = []string{"hacked by"}
	p.Pages["shop.example.org/"] = hacked
	e.h.Clock.Advance(2 * time.Hour)
	e.run(t)
	fs := e.findings(t, e.owner, "")
	if f := find(fs, "content.changed"); f == nil || f.Severity != "low" {
		t.Fatalf("static file change: %+v", f)
	}
	if f := find(fs, "content.new_external_host"); f == nil || f.Severity != "high" {
		t.Fatalf("new external host: %+v", f)
	}
	if f := find(fs, "content.defacement_phrase"); f == nil || f.Severity != "high" {
		t.Fatalf("defacement phrase: %+v", f)
	}
	// Ordinary change of a dynamic page is not an alarm.
	p.Pages["shop.example.org/"] = page(7, "Shop — new sale", "cdn.example.net", "evil.example.net")
	e.h.Clock.Advance(2 * time.Hour)
	before := len(e.findings(t, e.owner, "status=all"))
	e.run(t)
	if after := len(e.findings(t, e.owner, "status=all")); after != before {
		t.Fatalf("a dynamic page change raised %d findings", after-before)
	}
	// An outage is the uptime monitors' business and does not replace the baseline.
	p.Pages["shop.example.org/app.js"] = &watch.Page{Status: 503, SHA256: bytes.Repeat([]byte{9}, 32)}
	e.h.Clock.Advance(2 * time.Hour)
	e.run(t)
	d := e.owner.Do("GET", "/v1/security/domains/"+id, nil).JSON()
	for _, u := range d["urls"].([]any) {
		m := u.(map[string]any)
		if m["path"] == "/app.js" && m["status"].(float64) != 200 {
			t.Fatalf("a 503 became the baseline: %v", m)
		}
	}
	// delete url
	uid := e.owner.Do("GET", "/v1/security/domains/"+id, nil).JSON()["urls"].([]any)[0].(map[string]any)["id"].(string)
	if r := e.owner.Do("DELETE", "/v1/security/domains/"+id+"/urls/"+uid, nil); r.Code != 204 {
		t.Fatalf("delete url: %d", r.Code)
	}
	for i := 0; i < 5; i++ {
		e.owner.Do("POST", "/v1/security/domains/"+id+"/urls", map[string]any{"path": fmt.Sprintf("/p%d", i)})
	}
	if r := e.owner.Do("POST", "/v1/security/domains/"+id+"/urls", map[string]any{"path": "/one-too-many"}); r.Code != 422 {
		t.Fatalf("path limit: %d", r.Code)
	}
}

func TestPortCheckIsOptInAndReportsNewExposure(t *testing.T) {
	e := newEnv(t)
	e.setSeen(t)
	p := e.h.Prober
	p.PortRes = &watch.PortResult{IPs: []string{"203.0.113.5"}, Open: []int{22}}
	id := e.verified(t, "shop.example.org")
	e.run(t)
	if e.h.Prober.ActiveCalls("shop.example.org") == 0 {
		t.Fatal("setup: other active checks should have run")
	}
	for _, c := range p.Calls() {
		if strings.HasPrefix(c, "ports") {
			t.Fatal("ports scanned without authorisation")
		}
	}
	if r := e.owner.Do("PATCH", "/v1/security/domains/"+id, map[string]any{"port_check": true}); r.Code != 200 || r.JSON()["port_check_enabled"] != true {
		t.Fatalf("enable: %d %s", r.Code, r.Body)
	}
	e.h.Clock.Advance(time.Minute)
	e.run(t)
	if len(e.findings(t, e.owner, "status=all")) != 0 && find(e.findings(t, e.owner, "status=all"), "ports.opened") != nil {
		t.Fatal("first snapshot is a baseline")
	}
	p.PortRes = &watch.PortResult{IPs: []string{"203.0.113.5"}, Open: []int{22, 6379, 8080}}
	e.h.Clock.Advance(25 * time.Hour)
	e.run(t)
	sev := map[string]bool{}
	for _, f := range e.findings(t, e.owner, "") {
		if f.Rule == "ports.opened" {
			sev[f.Severity] = true
		}
	}
	if !sev["high"] || !sev["medium"] {
		t.Fatalf("redis (high) and 8080 (medium) expected: %v", sev)
	}
	if r := e.owner.Do("PATCH", "/v1/security/domains/"+id, map[string]any{"port_check": false}); r.Code != 200 || r.JSON()["port_check_enabled"] != false {
		t.Fatalf("disable: %d", r.Code)
	}
	p.Reset()
	e.h.Clock.Advance(25 * time.Hour)
	e.run(t)
	for _, c := range p.Calls() {
		if strings.HasPrefix(c, "ports") {
			t.Fatal("ports scanned after the authorisation was withdrawn")
		}
	}
	var n int
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action LIKE 'security.domain.port_check%'`, e.tenant).Scan(&n)
	if n != 2 {
		t.Fatalf("port check changes must be audited: %d", n)
	}
}

func TestScanNowAndConcurrentScanners(t *testing.T) {
	e := newEnv(t)
	e.setSeen(t)
	id := e.verified(t, "shop.example.org")
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = e.h.Scanner.RunDue(ctx, 100) }()
	}
	wg.Wait()
	counts := map[string]int{}
	for _, c := range e.h.Prober.Calls() {
		if !strings.HasPrefix(c, "proof") {
			counts[strings.Fields(c)[0]]++
		}
	}
	for check, n := range counts {
		if n != 1 {
			t.Errorf("%s ran %d times under concurrent scanners", check, n)
		}
	}
	if len(counts) != 6 {
		t.Fatalf("checks run: %v", counts)
	}
	if r := e.owner.Do("POST", "/v1/security/domains/"+id+"/scan", nil); r.Code != 202 {
		t.Fatalf("scan now: %d %s", r.Code, r.Body)
	}
	if r := e.owner.Do("POST", "/v1/security/domains/"+id+"/scan", nil); r.Code != 429 {
		t.Fatalf("second scan now: %d", r.Code)
	}
	e.h.Prober.Reset()
	if n := e.run(t); n != 6 { // all but the daily ownership re-check
		t.Fatalf("scan now ran %d checks", n)
	}
	e.h.Clock.Advance(11 * time.Minute)
	if r := e.owner.Do("POST", "/v1/security/domains/"+id+"/scan", nil); r.Code != 202 {
		t.Fatalf("scan now after the gap: %d", r.Code)
	}
}

// ---- isolation ----------------------------------------------------------------------------------------

func TestTenantIsolation(t *testing.T) {
	e := newEnv(t)
	e.setSeen(t)
	e.h.Prober.Hdr = weakHeaders()
	id := e.verified(t, "shop.example.org")
	e.run(t)
	other := e.h.User("other@example.test", "Other")
	if _, err := e.h.Env.Admin.Exec(ctx, `UPDATE tenants SET plan_id = 'team'`); err != nil {
		t.Fatal(err)
	}
	if r := other.Do("GET", "/v1/security/domains", nil); r.Code != 200 || strings.Contains(string(r.Body), "shop.example.org") {
		t.Fatalf("list leaks: %s", r.Body)
	}
	if strings.Contains(string(other.Do("GET", "/v1/security/findings?status=all", nil).Body), "headers.") {
		t.Fatal("findings leak")
	}
	fs := e.findings(t, e.owner, "")
	for _, c := range []struct{ m, p string }{
		{"GET", "/v1/security/domains/" + id}, {"POST", "/v1/security/domains/" + id + "/verify"}, {"DELETE", "/v1/security/domains/" + id},
		{"POST", "/v1/security/domains/" + id + "/scan"}, {"PATCH", "/v1/security/domains/" + id},
		{"POST", "/v1/security/domains/" + id + "/urls"}, {"POST", "/v1/security/findings/" + fs[0].ID + "/status"},
	} {
		var body any
		switch {
		case strings.HasSuffix(c.p, "/urls"):
			body = map[string]any{"path": "/x"}
		case strings.HasSuffix(c.p, "/status"):
			body = map[string]any{"status": "resolved"}
		case c.m == "PATCH":
			body = map[string]any{"port_check": true}
		}
		if r := other.Do(c.m, c.p, body); r.Code != 404 {
			t.Errorf("%s %s as another team: %d %s", c.m, c.p, r.Code, r.Body)
		}
	}
	// The other team can claim the same name and must prove it themselves.
	r := other.Do("POST", "/v1/security/domains", map[string]any{"hostname": "shop.example.org"})
	if r.Code != 201 {
		t.Fatalf("same hostname for another team: %d %s", r.Code, r.Body)
	}
	e.h.Prober.SetProof("shop.example.org", watch.Missing) // their own record is not published
	if r := other.Do("POST", "/v1/security/domains/"+r.Str("id")+"/verify", nil); r.Code != 422 {
		t.Fatalf("a proof for one team verified another: %d", r.Code)
	}
	// Another team's channel cannot be attached to our settings.
	ch := e.owner.Do("POST", "/v1/alert-channels", map[string]any{"name": "ops", "kind": "slack", "config": map[string]any{"webhook_url": slackURL}}).Str("id")
	if r := other.Do("PUT", "/v1/security/settings", map[string]any{"min_severity": "low", "digest_enabled": true, "channel_ids": []string{ch}}); r.Code != 422 {
		t.Fatalf("foreign channel: %d %s", r.Code, r.Body)
	}
	if d := e.owner.Do("GET", "/v1/security/domains/"+id, nil); d.Code != 200 {
		t.Fatal("the owner lost access")
	}
	if r := e.owner.Do("DELETE", "/v1/security/domains/"+id, nil); r.Code != 204 {
		t.Fatalf("delete: %d", r.Code)
	}
	var n int
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM security_findings) + (SELECT count(*) FROM watch_schedule) + (SELECT count(*) FROM header_scans)`).Scan(&n)
	if n != 0 {
		t.Fatalf("deleting a domain left %d rows behind", n)
	}
}

// ---- notifications and digests -----------------------------------------------------------------------

func TestFindingNotificationsFollowSettings(t *testing.T) {
	e := newEnv(t)
	e.setSeen(t)
	p := e.h.Prober
	p.Hdr = weakHeaders() // medium (hsts, csp, ...) and low findings
	ch := e.owner.Do("POST", "/v1/alert-channels", map[string]any{"name": "ops", "kind": "slack", "config": map[string]any{"webhook_url": slackURL}}).Str("id")
	e.verified(t, "shop.example.org")
	e.run(t)

	if n, err := e.h.Dispatch.FanoutSecurity(ctx); err != nil || n != 0 {
		t.Fatalf("no channel configured: %d %v", n, err) // announced as handled, nothing sent anywhere
	}
	if r := e.owner.Do("PUT", "/v1/security/settings", map[string]any{"min_severity": "medium", "digest_enabled": true, "channel_ids": []string{ch}}); r.Code != 200 {
		t.Fatalf("settings: %d %s", r.Code, r.Body)
	}
	if got := e.owner.Do("GET", "/v1/security/settings", nil).JSON(); got["min_severity"] != "medium" || len(got["channel_ids"].([]any)) != 1 {
		t.Fatalf("%v", got)
	}
	// The findings from the first scan were already handled while no channel existed. A new problem is announced.
	e.h.Clock.Advance(7 * time.Hour)
	p.TLSRep = legacyTLS()
	e.run(t)
	n, err := e.h.Dispatch.FanoutSecurity(ctx)
	if err != nil || n != 1 {
		t.Fatalf("fan-out: %d %v", n, err)
	}
	if again, _ := e.h.Dispatch.FanoutSecurity(ctx); again != 0 {
		t.Fatalf("announced twice: %d", again)
	}
	sent, _, _, err := e.h.Dispatch.Deliver(ctx)
	if err != nil || sent < 1 {
		t.Fatalf("deliver: %d %v", sent, err)
	}
	var got *send.Message
	for _, s := range e.h.Sender.Sent() {
		if s.Msg.Kind == send.SecurityFinding {
			m := s.Msg
			got = &m
		}
	}
	if got == nil || got.Domain != "shop.example.org" || got.Severity != "medium" || !strings.Contains(got.Title, "TLS 1.0") || !strings.HasSuffix(got.Link, "/security") {
		t.Fatalf("message: %+v", got)
	}
	// Low findings stay below the threshold.
	e.h.Clock.Advance(7 * time.Hour)
	p.Hdr = &watch.HeaderResult{Status: 200, Headers: bestHeaders().Headers, Cookies: []watch.CookieInfo{{Name: "sid"}}, HTTPRedirect: bestHeaders().HTTPRedirect}
	e.run(t)
	if n, _ := e.h.Dispatch.FanoutSecurity(ctx); n != 0 {
		t.Fatalf("a low finding was sent with min_severity=medium: %d", n)
	}
	// A reopened finding is announced again.
	e.h.Clock.Advance(7 * time.Hour)
	p.TLSRep = goodTLS()
	e.run(t)
	e.h.Clock.Advance(7 * time.Hour)
	p.TLSRep = legacyTLS()
	e.run(t)
	if n, _ := e.h.Dispatch.FanoutSecurity(ctx); n != 1 {
		t.Fatalf("regression not announced: %d", n)
	}
}

func TestWeeklyDigest(t *testing.T) {
	e := newEnv(t)
	e.setSeen(t)
	e.h.Prober.Hdr = weakHeaders()
	ch := e.owner.Do("POST", "/v1/alert-channels", map[string]any{"name": "ops", "kind": "slack", "config": map[string]any{"webhook_url": slackURL}}).Str("id")
	e.owner.Do("PUT", "/v1/security/settings", map[string]any{"min_severity": "high", "digest_enabled": true, "channel_ids": []string{ch}})
	e.verified(t, "shop.example.org")
	admin := e.h.APIKey(e.owner, "admin") // sessions expire during the clock jumps below; API keys do not
	e.run(t)
	if n, err := e.h.Digester.Run(ctx); err != nil || n != 0 {
		t.Fatalf("a digest for a week the domain did not exist in: %d %v", n, err)
	}
	// Jump to the middle of the next ISO week.
	next := security.WeekStart(e.h.Clock.Now()).AddDate(0, 0, 8)
	e.h.Clock.Advance(next.Sub(e.h.Clock.Now()))
	n, err := e.h.Digester.Run(ctx)
	if err != nil || n != 1 {
		t.Fatalf("digest: %d %v", n, err)
	}
	if again, _ := e.h.Digester.Run(ctx); again != 0 {
		t.Fatalf("digest created twice: %d", again)
	}
	if routed, err := e.h.Dispatch.FanoutDigests(ctx); err != nil || routed != 1 {
		t.Fatalf("route digest: %d %v", routed, err)
	}
	if routed, _ := e.h.Dispatch.FanoutDigests(ctx); routed != 0 {
		t.Fatalf("digest routed twice: %d", routed)
	}
	if _, _, _, err := e.h.Dispatch.Deliver(ctx); err != nil {
		t.Fatal(err)
	}
	var msg *send.Message
	for _, s := range e.h.Sender.Sent() {
		if s.Msg.Kind == send.SecurityDigest {
			m := s.Msg
			msg = &m
		}
	}
	if msg == nil || !strings.HasPrefix(msg.Title, "Week of ") || !strings.Contains(msg.Detail, "shop.example.org") || !strings.Contains(msg.Detail, "open") {
		t.Fatalf("digest message: %+v", msg)
	}
	r := admin.Do("GET", "/v1/security/digests", nil)
	if ds := r.JSON()["digests"].([]any); len(ds) != 1 || ds[0].(map[string]any)["body"].(map[string]any)["domains"] == nil {
		t.Fatalf("digests: %s", r.Body)
	}
	// Opting out stops digests.
	admin.Do("PUT", "/v1/security/settings", map[string]any{"min_severity": "high", "digest_enabled": false, "channel_ids": []string{ch}})
	e.h.Clock.Advance(7 * 24 * time.Hour)
	if n, _ := e.h.Digester.Run(ctx); n != 0 {
		t.Fatalf("digest created for an opted-out team: %d", n)
	}
}
