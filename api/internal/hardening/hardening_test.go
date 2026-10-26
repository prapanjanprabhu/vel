// Package hardening holds regression tests that look at the API as a whole rather than at one feature: every
// route must be classified as public or protected, protected routes must refuse anonymous callers and CSRF-less
// mutations, and nothing may leak internals in an error. A new route that is not classified here fails the build.
package hardening_test

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
)

type route struct{ method, pattern string }

func (r route) String() string { return r.method + " " + r.pattern }

var handleRe = regexp.MustCompile(`mux\.HandleFunc\("([A-Z]+) ([^"]+)"`)

// dynamicRoutes are registered in loops, which a source scan cannot see literally. Keep in step with
// incidents/http.go (one route per transition), heartbeat/heartbeat.go (GET and POST) and httpapi.New.
var dynamicRoutes = []route{
	{"POST", "/v1/incidents/{id}/acknowledge"}, {"POST", "/v1/incidents/{id}/mitigate"}, {"POST", "/v1/incidents/{id}/resolve"},
	{"GET", "/hb/{token}"}, {"POST", "/hb/{token}"}, {"GET", "/hb/{token}/fail"}, {"POST", "/hb/{token}/fail"},
	{"GET", "/healthz"}, {"GET", "/readyz"},
}

// routes finds every route registered anywhere in the API source. The source is the inventory on purpose: nothing
// can be registered without appearing here.
func routes(t *testing.T) []route {
	t.Helper()
	var out []route
	root := ".."
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.Contains(filepath.ToSlash(p), "/apitest/") {
			return nil
		}
		b, err := os.ReadFile(p) // #nosec G304 -- walking our own source tree
		if err != nil {
			return err
		}
		for _, m := range handleRe.FindAllStringSubmatch(string(b), -1) {
			if !strings.HasSuffix(m[2], "/") { // "…/{id}/"+action is registered in a loop; see dynamicRoutes
				out = append(out, route{m[1], m[2]})
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, dynamicRoutes...)
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	if len(out) < 100 {
		t.Fatalf("found only %d routes: the inventory is broken", len(out))
	}
	return out
}

// public lists the routes that anonymous callers may reach, and why. Everything else must demand authentication.
var public = map[string]string{
	"POST /v1/auth/register":                  "sign-up",
	"POST /v1/auth/login":                     "sign-in",
	"POST /v1/auth/login/mfa":                 "second step of sign-in (needs the short-lived MFA token)",
	"POST /v1/auth/password-reset/start":      "request a reset link (always answers 202; limited per address and per client)",
	"POST /v1/auth/password-reset/finish":     "set a new password with the one-time link token",
	"POST /v1/auth/passkey/login/begin":       "passkey sign-in",
	"POST /v1/auth/passkey/login/finish":      "passkey sign-in",
	"GET /v1/public/audit/batches":            "published batch roots for independent verification",
	"GET /v1/public/audit/batches/{hour}/ots": "published OpenTimestamps proofs",
	"POST /v1/billing/webhook/stripe":         "provider webhook (authenticated by signature)",
	"GET /hb/{token}":                         "heartbeat ping (the token is the credential)",
	"POST /hb/{token}":                        "heartbeat ping (the token is the credential)",
	"GET /hb/{token}/fail":                    "heartbeat failure ping (the token is the credential)",
	"POST /hb/{token}/fail":                   "heartbeat failure ping (the token is the credential)",
	"GET /healthz":                            "liveness probe",
	"GET /readyz":                             "readiness probe (no details in its answer)",
	"GET /l/{token}":                          "signed incident link: shows a confirmation page only",
	"POST /l/{token}":                         "signed incident link: acts only with a valid single-use token",
}

// selfAuthenticating routes carry their own credential and answer anonymous callers with 4xx for other reasons
// than a missing session; they are exercised separately.
func isPublic(r route) bool { _, ok := public[r.String()]; return ok }

var paramRe = regexp.MustCompile(`\{[a-z_]+\}`)

func fill(pattern string) string {
	return paramRe.ReplaceAllStringFunc(pattern, func(p string) string {
		switch p {
		case "{seq}":
			return "1"
		case "{hour}":
			return "2026-01-01T00:00:00Z"
		case "{name}":
			return "TEST_VALUE"
		case "{token}":
			return strings.Repeat("a", 43)
		}
		return uuid.NewString()
	})
}

func do(h http.Handler, method, path string, body string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "203.0.113.50:4000"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestEveryRouteIsClassifiedAndProtectedRoutesRefuseAnonymousCallers(t *testing.T) {
	h := apitest.New(t)
	seen := map[string]bool{}
	var notFound []string
	for _, r := range routes(t) {
		seen[r.String()] = true
		body := ""
		hdr := map[string]string{}
		if r.method != "GET" && r.method != "HEAD" {
			body = "{}"
			hdr["Origin"] = apitest.Origin
		}
		rec := do(h.Handler, r.method, fill(r.pattern), body, hdr)
		if isPublic(r) {
			continue
		}
		switch rec.Code {
		case 401, 403:
		case 404:
			notFound = append(notFound, r.String())
		default:
			t.Errorf("%s answered an anonymous caller with %d: either protect it or add it to the public list with a reason", r, rec.Code)
		}
	}
	for p := range public {
		if !seen[p] {
			t.Errorf("the public list names %q, which is not a registered route (remove it)", p)
		}
	}
	// A 404 for an anonymous caller on a protected route would mean the route is not mounted in the test harness or
	// that it hides behind a lookup; both need a human look.
	known404 := map[string]bool{}
	for _, r := range notFound {
		if !known404[r] {
			t.Errorf("%s answered 404 to an anonymous caller (not mounted in apitest, or unauthenticated lookup)", r)
		}
	}
}

func TestMutationsNeedTheCSRFTokenAndTheRightOrigin(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	for _, r := range routes(t) {
		if r.method == "GET" || r.method == "HEAD" || isPublic(r) || strings.HasPrefix(r.pattern, "/v1/auth/") {
			continue
		}
		path := fill(r.pattern)
		cookie := map[string]string{"Cookie": "__Host-vel_sid=" + owner.Cookie, "Origin": apitest.Origin}
		if rec := do(h.Handler, r.method, path, "{}", cookie); rec.Code != 403 {
			t.Errorf("%s with a session but no CSRF token: %d (want 403)", r, rec.Code)
		}
		wrong := map[string]string{"Cookie": "__Host-vel_sid=" + owner.Cookie, "Origin": "https://evil.example", "X-CSRF-Token": owner.CSRF}
		if rec := do(h.Handler, r.method, path, "{}", wrong); rec.Code != 403 {
			t.Errorf("%s from a foreign origin: %d (want 403)", r, rec.Code)
		}
		bad := map[string]string{"Cookie": "__Host-vel_sid=" + owner.Cookie, "Origin": apitest.Origin, "X-CSRF-Token": strings.Repeat("x", len(owner.CSRF))}
		if rec := do(h.Handler, r.method, path, "{}", bad); rec.Code != 403 {
			t.Errorf("%s with a wrong CSRF token: %d (want 403)", r, rec.Code)
		}
	}
}

func TestSecurityHeadersAndNoInformationLeaksOnEveryKindOfResponse(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	cases := []struct {
		name, method, path, body string
		hdr                      map[string]string
	}{
		{"ok", "GET", "/v1/me", "", map[string]string{"Cookie": "__Host-vel_sid=" + owner.Cookie}},
		{"unauthenticated", "GET", "/v1/monitors", "", nil},
		{"not found route", "GET", "/v1/does-not-exist", "", nil},
		{"wrong method", "DELETE", "/v1/me", "", map[string]string{"Origin": apitest.Origin}},
		{"bad json", "POST", "/v1/auth/login", "{not json", map[string]string{"Origin": apitest.Origin}},
		{"bad uuid", "GET", "/v1/monitors/not-a-uuid", "", map[string]string{"Cookie": "__Host-vel_sid=" + owner.Cookie}},
		{"public", "GET", "/v1/public/audit/batches", "", nil},
	}
	for _, c := range cases {
		rec := do(h.Handler, c.method, c.path, c.body, c.hdr)
		hd := rec.Header()
		if hd.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: missing nosniff", c.name)
		}
		if !strings.Contains(hd.Get("Content-Security-Policy"), "default-src 'none'") || !strings.Contains(hd.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Errorf("%s: weak CSP %q", c.name, hd.Get("Content-Security-Policy"))
		}
		if hd.Get("Strict-Transport-Security") == "" || hd.Get("Referrer-Policy") == "" || hd.Get("X-Frame-Options") == "" {
			t.Errorf("%s: missing HSTS/Referrer-Policy/X-Frame-Options: %v", c.name, hd)
		}
		if !strings.Contains(hd.Get("Cache-Control"), "no-store") && c.name != "public" {
			t.Errorf("%s: API response may be cached: %q", c.name, hd.Get("Cache-Control"))
		}
		if hd.Get("Server") != "" || hd.Get("X-Powered-By") != "" {
			t.Errorf("%s: discloses server software: %v", c.name, hd)
		}
		if hd.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: CORS is open: %q", c.name, hd.Get("Access-Control-Allow-Origin"))
		}
	}
}

var leakRe = regexp.MustCompile(`(?i)sqlstate|pgx|pq:|goroutine|\.go:\d|/api/internal|panic|stack trace|runtime error|invalid memory|syntax error at or near|relation "|column "|violates|constraint|vel_(api|system|owner)|postgres`)

func TestHostileInputsNeverLeakInternals(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	hostile := []string{"' OR 1=1 --", "\"; DROP TABLE monitors; --", "../../etc/passwd", "%00", "\x00", "${jndi:ldap://x}", strings.Repeat("A", 5000), "{{7*7}}", "<script>alert(1)</script>", "𝕏\u202e", "0x7f000001", "NaN"}
	for _, r := range routes(t) {
		if isPublic(r) && !strings.HasPrefix(r.pattern, "/v1/auth/") {
			continue
		}
		for _, bad := range hostile {
			path := paramRe.ReplaceAllString(r.pattern, "x")
			hdr := map[string]string{"Cookie": "__Host-vel_sid=" + owner.Cookie, "Origin": apitest.Origin, "X-CSRF-Token": owner.CSRF}
			var body string
			if r.method != "GET" && r.method != "HEAD" {
				esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\x00", `\u0000`).Replace(bad)
				body = fmt.Sprintf(`{"name":"%s","title":"%s","email":"%s","hostname":"%s","target":"%s","slug":"%s","confirm":"%s","value":"%s","plan":"%s","type":"http","kind":"x","definition":null}`, esc, esc, esc, esc, esc, esc, esc, esc, esc)
			}
			q := url.QueryEscape(bad)
			rec := do(h.Handler, r.method, path+"?limit="+q+"&days="+q+"&after="+q, body, hdr)
			if rec.Code >= 500 {
				t.Errorf("%s with %q: server error %d: %.200s", r, bad, rec.Code, rec.Body.String())
			}
			if m := leakRe.FindString(rec.Body.String()); m != "" {
				t.Errorf("%s with %q leaked %q: %.200s", r, bad, m, rec.Body.String())
			}
		}
	}
}

func TestRequestSizeLimitsAndStrictDecoding(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	hdr := map[string]string{"Cookie": "__Host-vel_sid=" + owner.Cookie, "Origin": apitest.Origin, "X-CSRF-Token": owner.CSRF}
	big := `{"name":"` + strings.Repeat("a", 2<<20) + `"}`
	for _, p := range []string{"/v1/monitors", "/v1/status-pages", "/v1/alert-channels", "/v1/incidents", "/v1/security/domains", "/v1/synthetic/checks"} {
		if rec := do(h.Handler, "POST", p, big, hdr); rec.Code != 413 && rec.Code != 400 && rec.Code != 422 {
			t.Errorf("POST %s with a 2 MiB body: %d", p, rec.Code)
		}
	}
	if rec := do(h.Handler, "POST", "/v1/monitors", `{"name":"x","type":"http","target":"https://example.com","admin":true}`, hdr); rec.Code != 400 && rec.Code != 422 {
		t.Errorf("unknown field accepted: %d", rec.Code)
	}
	if rec := do(h.Handler, "POST", "/v1/monitors", `{"name":"x","type":"http","target":"https://example.com"} {"name":"y"}`, hdr); rec.Code != 400 && rec.Code != 422 {
		t.Errorf("trailing JSON accepted: %d", rec.Code)
	}
	// A form or text body must not be interpreted as JSON.
	form := map[string]string{"Cookie": hdr["Cookie"], "Origin": apitest.Origin, "X-CSRF-Token": owner.CSRF, "Content-Type": "application/x-www-form-urlencoded"}
	if rec := do(h.Handler, "POST", "/v1/monitors", "name=x&type=http&target=https://example.com", form); rec.Code == 201 {
		t.Errorf("a form-encoded body created a monitor")
	}
}

func TestSessionCookieAttributesAndSignOut(t *testing.T) {
	h := apitest.New(t)
	raw := `{"email":"cookie@example.test","password":"` + apitest.Password + `","team_name":"Acme"}`
	rec := do(h.Handler, "POST", "/v1/auth/register", raw, map[string]string{"Origin": apitest.Origin})
	if rec.Code != 201 {
		t.Fatalf("register: %d %s", rec.Code, rec.Body)
	}
	var sc string
	for _, c := range rec.Result().Header.Values("Set-Cookie") {
		if strings.HasPrefix(c, "__Host-vel_sid=") {
			sc = c
		}
	}
	for _, want := range []string{"HttpOnly", "Secure", "SameSite=Lax", "Path=/"} {
		if !strings.Contains(sc, want) {
			t.Errorf("session cookie lacks %s: %s", want, sc)
		}
	}
	if strings.Contains(strings.ToLower(sc), "domain=") {
		t.Errorf("a __Host- cookie must not carry a Domain: %s", sc)
	}
	// Signing out ends the session server-side, not just in the browser.
	c := h.NewClient()
	c.Cookie = strings.TrimPrefix(strings.SplitN(sc, ";", 2)[0], "__Host-vel_sid=")
	var csrf struct{ Token string }
	_ = csrf
	me := c.Do("GET", "/v1/me", nil)
	if me.Code != 200 {
		t.Fatalf("me: %d", me.Code)
	}
	c.CSRF = me.Str("csrf_token")
	if out := c.Do("POST", "/v1/auth/logout", nil); out.Code != 204 && out.Code != 200 {
		t.Fatalf("logout: %d", out.Code)
	}
	if after := c.Do("GET", "/v1/me", nil); after.Code != 401 {
		t.Fatalf("the session survived sign-out: %d", after.Code)
	}
}

func TestSignInDoesNotRevealWhichAddressesHaveAccounts(t *testing.T) {
	h := apitest.New(t)
	h.User("real@example.test", "Real")
	bad := func(email string) (int, string) {
		rec := do(h.Handler, "POST", "/v1/auth/login", fmt.Sprintf(`{"email":%q,"password":"wrong password entirely 1"}`, email), map[string]string{"Origin": apitest.Origin})
		return rec.Code, rec.Body.String()
	}
	c1, b1 := bad("real@example.test")
	c2, b2 := bad("nobody-at-all@example.test")
	if c1 != c2 || b1 != b2 {
		t.Fatalf("existing and unknown addresses are distinguishable:\n%d %s\n%d %s", c1, b1, c2, b2)
	}
	// Repeated failures are slowed down.
	limited := false
	for i := 0; i < 40 && !limited; i++ {
		rec := do(h.Handler, "POST", "/v1/auth/login", `{"email":"real@example.test","password":"nope nope nope nope 1"}`, map[string]string{"Origin": apitest.Origin})
		limited = rec.Code == 429
	}
	if !limited {
		t.Fatal("40 wrong passwords in a row were never rate limited")
	}
}
