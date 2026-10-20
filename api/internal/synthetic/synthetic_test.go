package synthetic_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
	"github.com/vel-app/vel/api/internal/synthetic"
	psynthetic "github.com/vel-app/vel/pkg/synthetic"
	"github.com/vel-app/vel/pkg/watch"
)

var ctx = context.Background()

// Fixture values are assembled at run time so secret scanners do not mistake them for real credentials.
var (
	pw1 = "fx-one-" + strings.Repeat("a", 6)
	pw2 = "fx-one-" + strings.Repeat("b", 6)
)

const login = `{"steps":[
 {"action":"goto","path":"/login"},
 {"action":"fill","selector":"#email","value":"{{TEST_EMAIL}}"},
 {"action":"fill","selector":"#pw","value":"{{TEST_PASSWORD}}"},
 {"action":"press","key":"Enter"},
 {"action":"expect_text","text":"Welcome"}]}`

const plain = `{"steps":[{"action":"goto","path":"/"},{"action":"expect_text","text":"Shop"}]}`

type env struct {
	h      *apitest.Harness
	owner  *apitest.Client
	tenant uuid.UUID
	domain string
}

func newEnv(t *testing.T) *env {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	_, tenant := owner.IDs()
	if _, err := h.Env.Admin.Exec(ctx, `UPDATE tenants SET plan_id = 'team'`); err != nil {
		t.Fatal(err)
	}
	e := &env{h: h, owner: owner, tenant: tenant}
	e.domain = e.verified(t, owner, "shop.example.org")
	return e
}

func (e *env) verified(t *testing.T, c *apitest.Client, host string) string {
	t.Helper()
	r := c.Do("POST", "/v1/security/domains", map[string]any{"hostname": host})
	if r.Code != 201 {
		t.Fatalf("add domain: %d %s", r.Code, r.Body)
	}
	e.h.Prober.SetProof(host, watch.Proven)
	if v := c.Do("POST", "/v1/security/domains/"+r.Str("id")+"/verify", nil); v.Code != 200 {
		t.Fatalf("verify: %d %s", v.Code, v.Body)
	}
	return r.Str("id")
}

func (e *env) check(t *testing.T, def string, extra map[string]any) string {
	t.Helper()
	body := map[string]any{"name": "Login flow", "domain_id": e.domain, "definition": rawJSON(def), "interval_s": 300, "regions": []string{"eu"}}
	for k, v := range extra {
		body[k] = v
	}
	r := e.owner.Do("POST", "/v1/synthetic/checks", body)
	if r.Code != 201 {
		t.Fatalf("create: %d %s", r.Code, r.Body)
	}
	return r.Str("id")
}

type raw string

func (r raw) MarshalJSON() ([]byte, error) { return []byte(r), nil }
func rawJSON(s string) raw                 { return raw(s) }

func (e *env) setVar(t *testing.T, id, name, value string) {
	t.Helper()
	if r := e.owner.Do("PUT", "/v1/synthetic/checks/"+id+"/variables/"+name, map[string]any{"value": value}); r.Code != 200 {
		t.Fatalf("set variable: %d %s", r.Code, r.Body)
	}
}

func ok(steps int) psynthetic.Result {
	r := psynthetic.Result{OK: true, DurationMS: 800}
	for i := 0; i < steps; i++ {
		r.Steps = append(r.Steps, psynthetic.StepResult{Index: i, Action: "goto", OK: true, MS: 10})
	}
	return r
}

var png = append([]byte{0x89}, []byte("PNG\r\n\x1a\n-fake-image-bytes-")...)

func fail(step int, msg string) psynthetic.Result {
	n := step
	return psynthetic.Result{OK: false, DurationMS: 1200, FailedStep: &n, Error: msg, Screenshot: png,
		Steps: []psynthetic.StepResult{{Index: 0, Action: "goto", OK: true, MS: 5}, {Index: step - 1, Action: "fill", MS: 7, Error: msg}}}
}

// ---- API ----------------------------------------------------------------------------------------------

func TestPermissionsAndValidation(t *testing.T) {
	e := newEnv(t)
	if r := e.h.NewClient().Do("GET", "/v1/synthetic/checks", nil); r.Code != 401 {
		t.Fatalf("anonymous: %d", r.Code)
	}
	viewer := e.h.Member(e.owner, "viewer@example.test", "viewer")
	member := e.h.Member(e.owner, "member@example.test", "member")
	body := map[string]any{"name": "x", "domain_id": e.domain, "definition": rawJSON(plain)}
	if r := viewer.Do("POST", "/v1/synthetic/checks", body); r.Code != 403 {
		t.Errorf("viewer create: %d", r.Code)
	}
	if r := viewer.Do("GET", "/v1/synthetic/checks", nil); r.Code != 200 {
		t.Errorf("viewer list: %d", r.Code)
	}
	id := e.check(t, login, nil)
	if r := member.Do("PUT", "/v1/synthetic/checks/"+id+"/variables/TEST_EMAIL", map[string]any{"value": "qa@example.org"}); r.Code != 403 {
		t.Errorf("member must not set credentials: %d", r.Code)
	}
	if r := viewer.Do("POST", "/v1/synthetic/checks/"+id+"/run", nil); r.Code != 403 {
		t.Errorf("viewer run: %d", r.Code)
	}
	if r := member.Do("POST", "/v1/synthetic/checks/"+id+"/run", nil); r.Code != 202 {
		t.Errorf("member run: %d", r.Code)
	}
	for name, mut := range map[string]map[string]any{
		"empty name":      {"name": " "},
		"bad interval":    {"interval_s": 10},
		"bad timeout":     {"timeout_s": 500},
		"unknown region":  {"regions": []string{"mars"}},
		"duplicate":       {"regions": []string{"eu", "eu"}},
		"eval step":       {"definition": rawJSON(`{"steps":[{"action":"goto","path":"/"},{"action":"evaluate","value":"fetch('http://169.254.169.254')"}]}`)},
		"offsite goto":    {"definition": rawJSON(`{"steps":[{"action":"goto","path":"http://169.254.169.254/latest"}]}`)},
		"unknown domain":  {"domain_id": uuid.NewString()},
		"extra field":     {"headers": "x"},
		"no definition":   {"definition": rawJSON(`{"steps":[]}`)},
		"xpath selector":  {"definition": rawJSON(`{"steps":[{"action":"goto","path":"/"},{"action":"click","selector":"xpath=//a"}]}`)},
		"bad variable ok": {"definition": rawJSON(`{"steps":[{"action":"goto","path":"/"},{"action":"fill","selector":"a","value":"x{{Y}}"}]}`)},
	} {
		b := map[string]any{"name": "ok", "domain_id": e.domain, "definition": rawJSON(plain)}
		for k, v := range mut {
			b[k] = v
		}
		if r := e.owner.Do("POST", "/v1/synthetic/checks", b); r.Code != 422 && r.Code != 400 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	// A domain that is not verified cannot be used.
	un := e.owner.Do("POST", "/v1/security/domains", map[string]any{"hostname": "blog.example.org"})
	if r := e.owner.Do("POST", "/v1/synthetic/checks", map[string]any{"name": "n", "domain_id": un.Str("id"), "definition": rawJSON(plain)}); r.Code != 422 || !strings.Contains(string(r.Body), "verified") {
		t.Errorf("unverified domain: %d %s", r.Code, r.Body)
	}
	if r := e.owner.Do("PUT", "/v1/synthetic/checks/"+id+"/variables/lower", map[string]any{"value": "abcdef"}); r.Code != 422 {
		t.Errorf("bad variable name: %d", r.Code)
	}
	if r := e.owner.Do("PUT", "/v1/synthetic/checks/"+id+"/variables/OK_NAME", map[string]any{"value": "ab"}); r.Code != 422 {
		t.Errorf("too short value: %d", r.Code)
	}
}

func TestPlanLimit(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("free@example.test", "Free")
	r := owner.Do("POST", "/v1/security/domains", map[string]any{"hostname": "shop.example.org"})
	h.Prober.SetProof("shop.example.org", watch.Proven)
	owner.Do("POST", "/v1/security/domains/"+r.Str("id")+"/verify", nil)
	if c := owner.Do("POST", "/v1/synthetic/checks", map[string]any{"name": "n", "domain_id": r.Str("id"), "definition": rawJSON(plain)}); c.Code != 409 || c.ErrCode() != "plan_limit" {
		t.Fatalf("free plan: %d %s", c.Code, c.Body)
	}
	if _, err := h.Env.Admin.Exec(ctx, `UPDATE tenants SET plan_id = 'team'`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if c := owner.Do("POST", "/v1/synthetic/checks", map[string]any{"name": fmt.Sprint("c", i), "domain_id": r.Str("id"), "definition": rawJSON(plain)}); c.Code != 201 {
			t.Fatalf("check %d: %d %s", i, c.Code, c.Body)
		}
	}
	if c := owner.Do("POST", "/v1/synthetic/checks", map[string]any{"name": "six", "domain_id": r.Str("id"), "definition": rawJSON(plain)}); c.Code != 409 {
		t.Fatalf("sixth check on the team plan: %d", c.Code)
	}
}

func TestVariablesAreEncryptedAndNeverReturned(t *testing.T) {
	e := newEnv(t)
	id := e.check(t, login, nil)
	e.setVar(t, id, "TEST_EMAIL", "qa-user@example.org")
	e.setVar(t, id, "TEST_PASSWORD", pw1)
	e.setVar(t, id, "TEST_PASSWORD", pw2) // replacing keeps one row
	g := e.owner.Do("GET", "/v1/synthetic/checks/"+id, nil)
	if strings.Contains(string(g.Body), "fx-one") || strings.Contains(string(g.Body), "qa-user") {
		t.Fatalf("a variable value was returned: %s", g.Body)
	}
	vars := g.JSON()["variables"].([]any)
	if len(vars) != 2 {
		t.Fatalf("variables: %v", vars)
	}
	var blob []byte
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT value_enc FROM synthetic_variables WHERE name = 'TEST_PASSWORD'`).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte("fx-one")) {
		t.Fatal("password stored in plaintext")
	}
	var audited int
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action = 'synthetic.variable.set'`, e.tenant).Scan(&audited)
	var leaked int
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE position('fx-one' in convert_from(payload_enc, 'SQL_ASCII')) > 0`).Scan(&leaked)
	if audited != 3 || leaked != 0 {
		t.Fatalf("audit: %d entries, %d leaks", audited, leaked)
	}
	for i := 0; i < 8; i++ {
		e.setVar(t, id, fmt.Sprintf("EXTRA_%d", i), "value-123")
	}
	if r := e.owner.Do("PUT", "/v1/synthetic/checks/"+id+"/variables/ONE_TOO_MANY", map[string]any{"value": "value-123"}); r.Code != 422 {
		t.Fatalf("variable limit: %d", r.Code)
	}
	if r := e.owner.Do("DELETE", "/v1/synthetic/checks/"+id+"/variables/EXTRA_0", nil); r.Code != 204 {
		t.Fatalf("delete: %d", r.Code)
	}
}

func TestTenantIsolation(t *testing.T) {
	e := newEnv(t)
	id := e.check(t, plain, nil)
	other := e.h.User("other@example.test", "Other")
	if r := other.Do("GET", "/v1/synthetic/checks", nil); r.Code != 200 || strings.Contains(string(r.Body), id) {
		t.Fatalf("list leaks: %s", r.Body)
	}
	for _, c := range []struct{ m, p string }{
		{"GET", "/v1/synthetic/checks/" + id}, {"DELETE", "/v1/synthetic/checks/" + id}, {"POST", "/v1/synthetic/checks/" + id + "/run"},
		{"GET", "/v1/synthetic/checks/" + id + "/runs"}, {"PUT", "/v1/synthetic/checks/" + id + "/variables/TEST_EMAIL"},
		{"DELETE", "/v1/synthetic/checks/" + id + "/variables/TEST_EMAIL"}, {"GET", "/v1/synthetic/runs/" + uuid.NewString() + "/screenshot"},
	} {
		if r := other.Do(c.m, c.p, map[string]any{"value": "abcdef"}); r.Code != 404 {
			t.Errorf("%s %s as another team: %d", c.m, c.p, r.Code)
		}
	}
	if r := other.Do("PUT", "/v1/synthetic/checks/"+id, map[string]any{"name": "x", "definition": rawJSON(plain)}); r.Code != 404 {
		t.Errorf("replace as another team: %d", r.Code)
	}
	// Another team's verified domain cannot be used by this team's check.
	other2 := e.verified(t, other, "other.example.org")
	_ = other2
	if r := e.owner.Do("POST", "/v1/synthetic/checks", map[string]any{"name": "n", "domain_id": other2, "definition": rawJSON(plain)}); r.Code != 422 {
		t.Errorf("foreign domain: %d", r.Code)
	}
}

func TestReplaceKeepsDomainAndDeleteCleansUp(t *testing.T) {
	e := newEnv(t)
	id := e.check(t, plain, nil)
	e.setVar(t, id, "TEST_EMAIL", "qa@example.org")
	r := e.owner.Do("PUT", "/v1/synthetic/checks/"+id, map[string]any{"name": "Renamed", "definition": rawJSON(login), "interval_s": 600, "timeout_s": 90, "regions": []string{"in", "eu"}})
	if r.Code != 200 || r.Str("name") != "Renamed" {
		t.Fatalf("replace: %d %s", r.Code, r.Body)
	}
	if r := e.owner.Do("PUT", "/v1/synthetic/checks/"+id, map[string]any{"name": "x", "domain_id": uuid.NewString(), "definition": rawJSON(plain)}); r.Code != 422 {
		t.Fatalf("moving a check to another domain: %d", r.Code)
	}
	if r := e.owner.Do("DELETE", "/v1/synthetic/checks/"+id, nil); r.Code != 204 {
		t.Fatalf("delete: %d", r.Code)
	}
	var n int
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM synthetic_variables) + (SELECT count(*) FROM synthetic_jobs)`).Scan(&n)
	if n != 0 {
		t.Fatalf("leftovers: %d", n)
	}
}

// ---- queue --------------------------------------------------------------------------------------------

func TestScheduleClaimCompleteFlow(t *testing.T) {
	e := newEnv(t)
	q := e.h.Browser
	id := e.check(t, login, map[string]any{"regions": []string{"eu", "us"}, "timeout_s": 30})
	e.setVar(t, id, "TEST_EMAIL", "qa-user@example.org")
	e.setVar(t, id, "TEST_PASSWORD", pw1)

	if n, err := q.Schedule(ctx); err != nil || n != 2 {
		t.Fatalf("schedule: %d %v", n, err)
	}
	if n, _ := q.Schedule(ctx); n != 0 {
		t.Fatalf("scheduled again before the interval: %d", n)
	}
	if jobs, err := q.Claim(ctx, "in", 5); err != nil || len(jobs) != 0 {
		t.Fatalf("a region without runs got work: %d %v", len(jobs), err)
	}
	jobs, err := q.Claim(ctx, "eu", 5)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim: %d %v", len(jobs), err)
	}
	j := jobs[0]
	if j.Host != "shop.example.org" || j.TimeoutS != 30 || j.Variables["TEST_PASSWORD"] != pw1 || j.Variables["TEST_EMAIL"] != "qa-user@example.org" || len(j.Variables) != 2 {
		t.Fatalf("job: %+v", j)
	}
	if again, _ := q.Claim(ctx, "eu", 5); len(again) != 0 {
		t.Fatal("a leased run was handed out twice")
	}
	// Wrong region and unknown leases are refused.
	if err := q.Complete(ctx, "us", "runner-us", j.LeaseID, ok(5)); !errors.Is(err, synthetic.ErrUnknownLease) {
		t.Fatalf("another region answered the lease: %v", err)
	}
	if err := q.Complete(ctx, "eu", "runner-eu", uuid.New(), ok(5)); !errors.Is(err, synthetic.ErrUnknownLease) {
		t.Fatalf("random lease: %v", err)
	}
	// A report that leaks the password is stored redacted; the screenshot is kept.
	res := fail(3, "typed "+pw1+" into the wrong field")
	if err := q.Complete(ctx, "eu", "runner-eu", j.LeaseID, res); err != nil {
		t.Fatal(err)
	}
	if err := q.Complete(ctx, "eu", "runner-eu", j.LeaseID, ok(5)); !errors.Is(err, synthetic.ErrUnknownLease) {
		t.Fatalf("a lease was answered twice: %v", err)
	}
	runs := e.owner.Do("GET", "/v1/synthetic/checks/"+id+"/runs", nil)
	if runs.Code != 200 || strings.Contains(string(runs.Body), "fx-one") {
		t.Fatalf("runs leak the secret: %s", runs.Body)
	}
	list := runs.JSON()["runs"].([]any)
	if len(list) != 1 {
		t.Fatalf("runs: %s", runs.Body)
	}
	run := list[0].(map[string]any)
	if run["ok"] != false || run["has_screenshot"] != true || run["failed_step"].(float64) != 3 || !strings.Contains(fmt.Sprint(run["error"]), "[redacted]") {
		t.Fatalf("run: %v", run)
	}
	shot := e.owner.Do("GET", "/v1/synthetic/runs/"+fmt.Sprint(run["id"])+"/screenshot", nil)
	if shot.Code != 200 || shot.Header.Get("Content-Type") != "image/png" || !bytes.Equal(shot.Body, png) || !strings.Contains(shot.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("screenshot: %d %v", shot.Code, shot.Header)
	}
	g := e.owner.Do("GET", "/v1/synthetic/checks/"+id, nil).JSON()
	if g["last_ok"] != false || g["last_run_at"] == nil {
		t.Fatalf("check state: %v", g)
	}

	// Next interval: a passing run.
	e.h.Clock.Advance(6 * time.Minute)
	if n, _ := q.Schedule(ctx); n != 1 { // the us run is still pending, only eu is new
		t.Fatalf("second round: %d", n)
	}
	jobs, _ = q.Claim(ctx, "eu", 1)
	good := ok(5)
	ttfb, lcp := 120, 900
	good.TTFBMS, good.LCPMS = &ttfb, &lcp
	if err := q.Complete(ctx, "eu", "runner-eu", jobs[0].LeaseID, good); err != nil {
		t.Fatal(err)
	}
	if g := e.owner.Do("GET", "/v1/synthetic/checks/"+id, nil).JSON(); g["last_ok"] != true {
		t.Fatalf("recovery not recorded: %v", g)
	}
}

func TestBadReportsAreRejected(t *testing.T) {
	e := newEnv(t)
	q := e.h.Browser
	id := e.check(t, plain, nil)
	_ = id
	_, _ = q.Schedule(ctx)
	jobs, _ := q.Claim(ctx, "eu", 1)
	steps := 2
	for name, r := range map[string]psynthetic.Result{
		"more steps than defined": ok(steps + 3),
		"pass with failure":       {OK: true, DurationMS: 5, FailedStep: &steps, Steps: ok(1).Steps},
		"fail without step":       {OK: false, DurationMS: 5, Steps: ok(1).Steps},
		"fake screenshot":         {OK: false, DurationMS: 5, FailedStep: &steps, Screenshot: []byte("<script>alert(1)</script>"), Steps: ok(1).Steps},
		"huge screenshot":         {OK: false, DurationMS: 5, FailedStep: &steps, Screenshot: append(append([]byte{}, png...), make([]byte, psynthetic.MaxScreenshot)...), Steps: ok(1).Steps},
	} {
		if err := q.Complete(ctx, "eu", "runner-eu", jobs[0].LeaseID, r); !errors.Is(err, synthetic.ErrBadResult) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The lease survives bad reports: a correct one still works.
	if err := q.Complete(ctx, "eu", "runner-eu", jobs[0].LeaseID, ok(2)); err != nil {
		t.Fatal(err)
	}
}

func TestMissingVariableFailsWithoutReachingARunner(t *testing.T) {
	e := newEnv(t)
	q := e.h.Browser
	id := e.check(t, login, nil)
	e.setVar(t, id, "TEST_EMAIL", "qa@example.org")
	_, _ = q.Schedule(ctx)
	if jobs, err := q.Claim(ctx, "eu", 5); err != nil || len(jobs) != 0 {
		t.Fatalf("handed out a run that cannot work: %d %v", len(jobs), err)
	}
	runs := e.owner.Do("GET", "/v1/synthetic/checks/"+id+"/runs", nil).JSON()["runs"].([]any)
	if len(runs) != 1 || !strings.Contains(fmt.Sprint(runs[0].(map[string]any)["error"]), "TEST_PASSWORD is not set") {
		t.Fatalf("runs: %v", runs)
	}
}

func TestCrashedRunnersAreRetriedThenGivenUp(t *testing.T) {
	e := newEnv(t)
	q := e.h.Browser
	e.check(t, plain, map[string]any{"timeout_s": 10})
	_, _ = q.Schedule(ctx)
	first, _ := q.Claim(ctx, "eu", 1)
	e.h.Clock.Advance(2 * time.Minute) // lease expires
	second, _ := q.Claim(ctx, "eu", 1)
	if len(first) != 1 || len(second) != 1 || first[0].LeaseID == second[0].LeaseID {
		t.Fatalf("retry: %d %d", len(first), len(second))
	}
	if err := q.Complete(ctx, "eu", "r", first[0].LeaseID, ok(2)); !errors.Is(err, synthetic.ErrUnknownLease) {
		t.Fatalf("a stale lease was accepted: %v", err)
	}
	e.h.Clock.Advance(2 * time.Minute)
	if third, _ := q.Claim(ctx, "eu", 1); len(third) != 0 {
		t.Fatal("a run was handed out a third time")
	}
	var dead int
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM synthetic_jobs WHERE status = 'dead'`).Scan(&dead)
	if dead != 1 {
		t.Fatalf("dead runs: %d", dead)
	}
	// The slot frees up for the next interval.
	e.h.Clock.Advance(10 * time.Minute)
	if n, _ := q.Schedule(ctx); n != 1 {
		t.Fatalf("rescheduled: %d", n)
	}
}

func TestPausedAndUnverifiedChecksNeverRun(t *testing.T) {
	e := newEnv(t)
	q := e.h.Browser
	id := e.check(t, plain, nil)
	if r := e.owner.Do("PUT", "/v1/synthetic/checks/"+id, map[string]any{"name": "p", "definition": rawJSON(plain), "paused": true}); r.Code != 200 {
		t.Fatal(r.Body)
	}
	if n, _ := q.Schedule(ctx); n != 0 {
		t.Fatalf("paused check scheduled: %d", n)
	}
	e.owner.Do("PUT", "/v1/synthetic/checks/"+id, map[string]any{"name": "p", "definition": rawJSON(plain), "paused": false})
	if n, _ := q.Schedule(ctx); n != 1 {
		t.Fatalf("resumed check: %d", n)
	}
	// Ownership is lost after the run was queued: it must not be handed out.
	if _, err := e.h.Env.Admin.Exec(ctx, `UPDATE watched_domains SET verified_at = NULL`); err != nil {
		t.Fatal(err)
	}
	if jobs, _ := q.Claim(ctx, "eu", 5); len(jobs) != 0 {
		t.Fatal("a run for an unverified domain was handed out")
	}
	e.h.Clock.Advance(time.Hour)
	if n, _ := q.Schedule(ctx); n != 0 {
		t.Fatalf("scheduled for an unverified domain: %d", n)
	}
}

func TestRunNowIsRateLimitedAndPrunes(t *testing.T) {
	e := newEnv(t)
	q := e.h.Browser
	id := e.check(t, plain, nil)
	_, _ = q.Schedule(ctx) // first scheduling consumes the initial next_run_at
	jobs, _ := q.Claim(ctx, "eu", 1)
	_ = q.Complete(ctx, "eu", "r", jobs[0].LeaseID, fail(2, "boom"))
	if r := e.owner.Do("POST", "/v1/synthetic/checks/"+id+"/run", nil); r.Code != 202 {
		t.Fatalf("run now: %d", r.Code)
	}
	if r := e.owner.Do("POST", "/v1/synthetic/checks/"+id+"/run", nil); r.Code != 429 {
		t.Fatalf("second run now: %d", r.Code)
	}
	if n, _ := q.Schedule(ctx); n != 1 {
		t.Fatalf("run now did not queue a run: %d", n)
	}
	e.h.Clock.Advance(8 * 24 * time.Hour)
	if _, err := q.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	var shots int
	_ = e.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM synthetic_screenshots`).Scan(&shots)
	if shots != 0 {
		t.Fatalf("old screenshots kept: %d", shots)
	}
}
