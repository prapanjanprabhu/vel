package auth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/vel-app/vel/api/internal/auth"
)

// ---- registration and cookies ----------------------------------------------------------------

func TestRegisterCreatesAccountWithHardenedCookie(t *testing.T) {
	h := newHarness(t)
	c, r := h.register("alice@example.test", goodPass, "Acme Inc")
	if r.code != http.StatusCreated {
		t.Fatalf("register: %d %s", r.code, r.body)
	}

	var ck *http.Cookie
	for _, x := range r.cookies {
		if x.Name == "__Host-vel_sid" {
			ck = x
		}
	}
	if ck == nil {
		t.Fatal("no session cookie")
	}
	if !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" || ck.Domain != "" {
		t.Fatalf("cookie not hardened: %+v", ck)
	}
	if r.header.Get("Cache-Control") != "no-store" || r.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("security headers missing on auth response")
	}
	if strings.Contains(string(r.body), ck.Value) {
		t.Fatal("session id must never appear in a response body")
	}

	me := c.do("GET", "/v1/me", nil)
	if me.code != 200 || me.str("profile", "email") != "alice@example.test" || me.str("role") != "owner" {
		t.Fatalf("me: %d %s", me.code, me.body)
	}

	ctx := context.Background()
	var hash string
	var nTenantKey, nAudit int
	if err := h.env.Admin.QueryRow(ctx, `SELECT password_hash FROM users WHERE email = 'alice@example.test'`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") || strings.Contains(hash, goodPass) {
		t.Fatalf("password not stored as Argon2id: %q", hash)
	}
	if err := h.env.Admin.QueryRow(ctx, `SELECT count(*) FROM tenants WHERE dek_wrapped IS NOT NULL`).Scan(&nTenantKey); err != nil || nTenantKey != 1 {
		t.Fatalf("tenant data key not provisioned: %d %v", nTenantKey, err)
	}
	if err := h.env.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_log`).Scan(&nAudit); err != nil || nAudit != 2 {
		t.Fatalf("expected tenant.create + auth.register audit entries, got %d %v", nAudit, err)
	}
	var sessionHash []byte
	if err := h.env.Admin.QueryRow(ctx, `SELECT id_hash FROM sessions`).Scan(&sessionHash); err != nil || len(sessionHash) != 32 {
		t.Fatalf("session must be stored hashed: %v", err)
	}
}

func TestRegisterValidation(t *testing.T) {
	h := newHarness(t)
	h.mustRegister("taken@example.test", "One")

	cases := []struct {
		name       string
		email, pw  string
		team       string
		wantStatus int
		wantCode   string
	}{
		{"duplicate email", "taken@example.test", goodPass, "Two", 409, "email_taken"},
		{"case-insensitive duplicate", "TAKEN@example.test", goodPass, "Two", 409, "email_taken"},
		{"short password", "new1@example.test", "short", "T", 422, "weak_password"},
		{"password from email", "carolina@example.test", "carolina-loves-go", "T", 422, "weak_password"},
		{"bad email", "not-an-email", goodPass, "T", 400, "invalid_input"},
		{"display-name email", "Bob <bob@example.test>", goodPass, "T", 400, "invalid_input"},
		{"empty team", "new2@example.test", goodPass, "  ", 400, "invalid_input"},
		{"huge team", "new3@example.test", goodPass, strings.Repeat("x", 101), 400, "invalid_input"},
	}
	for _, c := range cases {
		_, r := h.register(c.email, c.pw, c.team)
		if r.code != c.wantStatus || r.errCode() != c.wantCode {
			t.Errorf("%s: got %d %q, want %d %q (%s)", c.name, r.code, r.errCode(), c.wantStatus, c.wantCode, r.body)
		}
	}

	cl := h.newClient()
	if r := cl.do("POST", "/v1/auth/register", `{"email":"x@example.test","password":"`+goodPass+`","team_name":"T","admin":true}`, header("Content-Type", "application/json")); r.code != 400 {
		t.Errorf("unknown field accepted: %d", r.code)
	}
	if r := cl.do("POST", "/v1/auth/register", []byte(`{"email":"x@example.test"} {"extra":1}`)); r.code != 400 {
		t.Errorf("trailing JSON accepted: %d", r.code)
	}
	if r := cl.do("POST", "/v1/auth/register", []byte(`email=x`), header("Content-Type", "application/x-www-form-urlencoded")); r.code != 415 {
		t.Errorf("form post accepted: %d", r.code)
	}
	if r := cl.do("POST", "/v1/auth/register", map[string]string{"email": "o@example.test", "password": goodPass, "team_name": "T"}, header("Origin", "https://evil.example")); r.code != 403 || r.errCode() != "bad_origin" {
		t.Errorf("cross-origin registration allowed: %d", r.code)
	}
}

// ---- login uniformity, lockout, rate limits --------------------------------------------------

func TestLoginFailuresAreIndistinguishable(t *testing.T) {
	h := newHarness(t)
	h.mustRegister("real@example.test", "Real")

	unknown := h.newClient().do("POST", "/v1/auth/login", map[string]string{"email": "ghost@example.test", "password": "wrong password here"})
	wrong := h.newClient().do("POST", "/v1/auth/login", map[string]string{"email": "real@example.test", "password": "wrong password here"})
	malformed := h.newClient().do("POST", "/v1/auth/login", map[string]string{"email": "###", "password": "wrong password here"})
	for name, r := range map[string]*resp{"unknown": unknown, "wrong": wrong, "malformed": malformed} {
		if r.code != 401 || r.errCode() != "invalid_credentials" {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if string(unknown.body) != string(wrong.body) {
		t.Errorf("responses differ:\n%s\n%s", unknown.body, wrong.body)
	}
	if len(unknown.cookies) != 0 || len(wrong.cookies) != 0 {
		t.Error("failed login must not set cookies")
	}
}

func TestProgressiveLockout(t *testing.T) {
	h := newHarness(t)
	h.mustRegister("lock@example.test", "Lock")
	ctx := context.Background()
	m := auth.Meta{IP: "198.51.100.1", UserAgent: "test"}

	for i := 0; i < 5; i++ {
		if _, err := h.svc.Login(ctx, "lock@example.test", "wrong password!!", m); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	// Locked: even the correct password is refused (and answers identically).
	if _, err := h.svc.Login(ctx, "lock@example.test", goodPass, m); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("locked account accepted the right password: %v", err)
	}
	h.clock.Advance(30 * time.Second)
	if _, err := h.svc.Login(ctx, "lock@example.test", goodPass, m); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("still locked after 30s: %v", err)
	}
	h.clock.Advance(61 * time.Second)
	res, err := h.svc.Login(ctx, "lock@example.test", goodPass, m)
	if err != nil || res.Session == nil {
		t.Fatalf("lock should have expired: %v", err)
	}
	var failed int
	if err := h.env.Admin.QueryRow(ctx, `SELECT failed_attempts FROM users WHERE email = 'lock@example.test'`).Scan(&failed); err != nil || failed != 0 {
		t.Fatalf("success must reset the counter: %d %v", failed, err)
	}

	// Backoff: 5 failures lock for 1 minute; attempts made while locked are not counted (so an attacker
	// cannot extend a victim's lock indefinitely); the next failure after expiry locks for 2 minutes.
	lockedFor := func() time.Duration {
		var until time.Time
		if err := h.env.Admin.QueryRow(ctx, `SELECT coalesce(locked_until, 'epoch') FROM users WHERE email = 'lock@example.test'`).Scan(&until); err != nil {
			t.Fatal(err)
		}
		return until.Sub(h.clock.Now())
	}
	for i := 0; i < 6; i++ {
		_, _ = h.svc.Login(ctx, "lock@example.test", "wrong password!!", m)
	}
	if d := lockedFor(); d < 50*time.Second || d > 61*time.Second {
		t.Fatalf("5 failures should lock for ~1 minute (extra attempts while locked ignored), got %v", d)
	}
	h.clock.Advance(61 * time.Second)
	_, _ = h.svc.Login(ctx, "lock@example.test", "wrong password!!", m)
	if d := lockedFor(); d < 110*time.Second || d > 121*time.Second {
		t.Fatalf("6th counted failure should lock for ~2 minutes, got %v", d)
	}
}

func TestLoginRateLimitPerAccountAndPerIP(t *testing.T) {
	h := newHarness(t)
	h.mustRegister("rl@example.test", "RL")

	// Per account: 5 burst, then 429 with Retry-After, even from different IPs.
	var last *resp
	for i := 0; i < 7; i++ {
		last = h.newClient().do("POST", "/v1/auth/login", map[string]string{"email": "rl@example.test", "password": "wrong password here"})
	}
	if last.code != 429 || last.header.Get("Retry-After") == "" || last.errCode() != "rate_limited" {
		t.Fatalf("account limiter not applied: %d %s", last.code, last.body)
	}

	// Per IP: a flood of unknown e-mails from one address is cut off; another address is unaffected.
	flood := h.newClient()
	var got429 bool
	for i := 0; i < 40 && !got429; i++ {
		r := flood.do("POST", "/v1/auth/login", map[string]string{"email": strings.Repeat("a", i+1) + "@example.test", "password": "wrong password here"})
		got429 = r.code == 429
	}
	if !got429 {
		t.Fatal("per-IP limiter never triggered")
	}
	if r := h.newClient().do("POST", "/v1/auth/login", map[string]string{"email": "other@example.test", "password": "wrong password here"}); r.code != 401 {
		t.Fatalf("another IP must not be limited: %d", r.code)
	}
}

func TestClientIPTrustsForwardedHeaderOnlyFromProxies(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	mk := func(remote, xff string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return r
	}
	cases := []struct{ remote, xff, want string }{
		{"203.0.113.9:1", "1.2.3.4", "203.0.113.9"},              // untrusted peer: header ignored (spoofing)
		{"10.0.0.5:1", "198.51.100.7", "198.51.100.7"},           // trusted proxy: use header
		{"10.0.0.5:1", "6.6.6.6, 198.51.100.7", "198.51.100.7"},  // attacker-prepended entry ignored
		{"10.0.0.5:1", "198.51.100.7, 10.0.0.9", "198.51.100.7"}, // chain of trusted proxies
		{"10.0.0.5:1", "", "10.0.0.5"},                           // no header
		{"10.0.0.5:1", "not-an-ip", "10.0.0.5"},                  // garbage ignored
		{"[::ffff:203.0.113.9]:1", "1.2.3.4", "203.0.113.9"},     // IPv4-mapped normalised
		{"[2001:db8::1]:1", "1.2.3.4", "2001:db8::1"},            // IPv6 untrusted
	}
	for _, c := range cases {
		if got := auth.ClientIP(mk(c.remote, c.xff), trusted); got != c.want {
			t.Errorf("ClientIP(%s, %q) = %s, want %s", c.remote, c.xff, got, c.want)
		}
	}
}

// ---- sessions, CSRF, rotation ----------------------------------------------------------------

func TestCSRFAndOriginProtection(t *testing.T) {
	h := newHarness(t)
	c := h.mustRegister("csrf@example.test", "CSRF")

	if r := c.do("POST", "/v1/auth/logout-all", nil, noHeader("X-CSRF-Token")); r.code != 403 || r.errCode() != "bad_csrf" {
		t.Fatalf("missing CSRF token accepted: %d", r.code)
	}
	if r := c.do("POST", "/v1/auth/logout-all", nil, header("X-CSRF-Token", "AAAA")); r.code != 403 || r.errCode() != "bad_csrf" {
		t.Fatalf("wrong CSRF token accepted: %d", r.code)
	}
	if r := c.do("POST", "/v1/auth/logout-all", nil, header("Origin", "https://evil.example")); r.code != 403 || r.errCode() != "bad_origin" {
		t.Fatalf("cross-origin request accepted: %d", r.code)
	}
	if r := c.do("POST", "/v1/auth/logout-all", nil, header("Origin", "null")); r.code != 403 {
		t.Fatalf("opaque origin accepted: %d", r.code)
	}
	if r := c.do("POST", "/v1/auth/logout-all", nil, noHeader("Origin"), header("Sec-Fetch-Site", "cross-site")); r.code != 403 {
		t.Fatalf("cross-site fetch accepted: %d", r.code)
	}
	// Another session's CSRF token is useless.
	other := h.mustRegister("csrf2@example.test", "CSRF2")
	if r := c.do("POST", "/v1/auth/logout-all", nil, header("X-CSRF-Token", other.csrf)); r.code != 403 {
		t.Fatalf("CSRF token of a different session accepted: %d", r.code)
	}
	// Safe methods need no token.
	if r := c.do("GET", "/v1/me", nil); r.code != 200 {
		t.Fatalf("GET with cookie only: %d", r.code)
	}
	// The CSRF token survives a page reload via /v1/me.
	if tok := c.do("GET", "/v1/me", nil).str("csrf_token"); tok != c.csrf {
		t.Fatalf("csrf_token from /me differs from login token")
	}
	if r := c.do("POST", "/v1/auth/logout-all", nil); r.code != 204 {
		t.Fatalf("valid request refused: %d %s", r.code, r.body)
	}
}

func TestLogoutAndLogoutEverywhere(t *testing.T) {
	h := newHarness(t)
	a := h.mustRegister("out@example.test", "Out")

	// Second login = second session.
	b := h.newClient()
	r := b.do("POST", "/v1/auth/login", map[string]string{"email": "out@example.test", "password": goodPass})
	if r.code != 200 {
		t.Fatalf("login: %d %s", r.code, r.body)
	}
	b.adopt(r)

	oldA := a.cookie
	if r := a.do("POST", "/v1/auth/logout", nil); r.code != 204 {
		t.Fatalf("logout: %d", r.code)
	}
	a.cookie = oldA // replay the stolen/old cookie
	if r := a.do("GET", "/v1/me", nil); r.code != 401 {
		t.Fatalf("logged-out session still valid: %d", r.code)
	}
	if r := b.do("GET", "/v1/me", nil); r.code != 200 {
		t.Fatalf("other session must survive single logout: %d", r.code)
	}
	if r := b.do("POST", "/v1/auth/logout-all", nil); r.code != 204 {
		t.Fatalf("logout-all: %d", r.code)
	}
	if r := b.do("GET", "/v1/me", nil); r.code != 401 {
		t.Fatalf("session survived logout-all: %d", r.code)
	}
}

func TestSessionExpiry(t *testing.T) {
	h := newHarness(t)
	c := h.mustRegister("exp@example.test", "Exp")

	h.clock.Advance(6 * 24 * time.Hour)
	if r := c.do("GET", "/v1/me", nil); r.code != 200 { // slides the idle timer
		t.Fatalf("session should be valid on day 6: %d", r.code)
	}
	h.clock.Advance(6 * 24 * time.Hour)
	if r := c.do("GET", "/v1/me", nil); r.code != 200 {
		t.Fatalf("idle timer should have slid: %d", r.code)
	}
	h.clock.Advance(8 * 24 * time.Hour) // idle > 7 days
	if r := c.do("GET", "/v1/me", nil); r.code != 401 {
		t.Fatalf("idle session accepted: %d", r.code)
	}

	c2 := h.newClient()
	r := c2.do("POST", "/v1/auth/login", map[string]string{"email": "exp@example.test", "password": goodPass})
	c2.adopt(r)
	for i := 0; i < 5; i++ { // stay active, but hit the 30-day absolute limit
		h.clock.Advance(6 * 24 * time.Hour)
		if code := c2.do("GET", "/v1/me", nil).code; i < 4 && code != 200 {
			t.Fatalf("day %d: %d", (i+1)*6, code)
		}
	}
	h.clock.Advance(24 * time.Hour)
	if r := c2.do("GET", "/v1/me", nil); r.code != 401 {
		t.Fatalf("absolute lifetime not enforced: %d", r.code)
	}
}

func TestMalformedAndForgedSessionCookies(t *testing.T) {
	h := newHarness(t)
	c := h.newClient()
	for _, v := range []string{"", "x", strings.Repeat("A", 43), strings.Repeat("A", 44), "' OR 1=1 --", strings.Repeat("%", 43)} {
		c.cookie = v
		if r := c.do("GET", "/v1/me", nil); r.code != 401 {
			t.Errorf("cookie %q -> %d", v, r.code)
		}
	}
}

func TestTenantSwitchRotatesSessionAndChecksMembership(t *testing.T) {
	h := newHarness(t)
	a := h.mustRegister("a@example.test", "Team A")
	b := h.mustRegister("b@example.test", "Team B")
	idsA, idsB := a.ids(), b.ids()

	// A is not a member of B's tenant.
	if r := a.do("POST", "/v1/auth/switch-tenant", map[string]string{"tenant_id": idsB.tenant.String()}); r.code != 403 {
		t.Fatalf("switched into a foreign tenant: %d %s", r.code, r.body)
	}
	// Make A a viewer of B, then switch.
	if _, err := h.env.Admin.Exec(context.Background(), `INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1, $2, 'viewer')`, idsB.tenant, idsA.user); err != nil {
		t.Fatal(err)
	}
	old := a.cookie
	r := a.do("POST", "/v1/auth/switch-tenant", map[string]string{"tenant_id": idsB.tenant.String()})
	if r.code != 200 {
		t.Fatalf("switch: %d %s", r.code, r.body)
	}
	a.adopt(r)
	if a.cookie == old {
		t.Fatal("session id must change on tenant switch")
	}
	stale := h.newClient()
	stale.cookie = old
	if r := stale.do("GET", "/v1/me", nil); r.code != 401 {
		t.Fatalf("pre-rotation session still valid: %d", r.code)
	}
	me := a.do("GET", "/v1/me", nil)
	if me.str("tenant_id") != idsB.tenant.String() || me.str("role") != "viewer" {
		t.Fatalf("after switch: %s", me.body)
	}
}

func TestDisabledUserIsLockedOutEverywhere(t *testing.T) {
	h := newHarness(t)
	c := h.mustRegister("dis@example.test", "Dis")
	if _, err := h.env.Admin.Exec(context.Background(), `UPDATE users SET disabled_at = now() WHERE email = 'dis@example.test'`); err != nil {
		t.Fatal(err)
	}
	if r := c.do("GET", "/v1/me", nil); r.code != 401 {
		t.Fatalf("disabled user kept their session: %d", r.code)
	}
	if r := h.newClient().do("POST", "/v1/auth/login", map[string]string{"email": "dis@example.test", "password": goodPass}); r.code != 401 {
		t.Fatalf("disabled user could log in: %d", r.code)
	}
}

func TestSuspendedTenantLosesPermissions(t *testing.T) {
	h := newHarness(t)
	c := h.mustRegister("susp@example.test", "Susp")
	if r := c.do("GET", "/v1/members", nil); r.code != 200 {
		t.Fatalf("members: %d", r.code)
	}
	if _, err := h.env.Admin.Exec(context.Background(), `UPDATE tenants SET status = 'suspended'`); err != nil {
		t.Fatal(err)
	}
	if r := c.do("GET", "/v1/members", nil); r.code != 403 {
		t.Fatalf("suspended tenant still served: %d", r.code)
	}
}

// ---- TOTP and recovery codes -----------------------------------------------------------------

func TestTOTPEnrollmentLoginReplayAndRecovery(t *testing.T) {
	h := newHarness(t)
	c := h.mustRegister("mfa@example.test", "MFA")
	oldCookie := c.cookie

	en := c.do("POST", "/v1/auth/totp/enroll", nil)
	if en.code != 200 {
		t.Fatalf("enroll: %d %s", en.code, en.body)
	}
	secret := decodeSecret(t, en.str("secret"))
	h.sensitive(en.str("secret"))
	if !strings.HasPrefix(en.str("uri"), "otpauth://totp/Vel:mfa@example.test?") {
		t.Fatalf("uri: %s", en.str("uri"))
	}

	// Wrong code first; MFA must not be active yet.
	if r := c.do("POST", "/v1/auth/totp/confirm", map[string]string{"code": "000000"}); r.code != 401 {
		t.Fatalf("bad confirm code: %d", r.code)
	}
	good := auth.GenerateTOTPCode(secret, h.clock.Now())
	cf := c.do("POST", "/v1/auth/totp/confirm", map[string]string{"code": good})
	if cf.code != 200 {
		t.Fatalf("confirm: %d %s", cf.code, cf.body)
	}
	codes, _ := cf.json()["recovery_codes"].([]any)
	if len(codes) != 10 {
		t.Fatalf("want 10 recovery codes, got %d", len(codes))
	}
	recovery := make([]string, len(codes))
	for i, x := range codes {
		recovery[i] = x.(string)
		h.sensitive(recovery[i])
	}
	c.adopt(cf)
	if c.cookie == oldCookie {
		t.Fatal("session must rotate when MFA is enabled")
	}

	// Secrets at rest: encrypted TOTP seed, hashed recovery codes.
	ctx := context.Background()
	var enc []byte
	var hash string
	if err := h.env.Admin.QueryRow(ctx, `SELECT secret_enc FROM totp_credentials`).Scan(&enc); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(enc), string(secret)) || len(enc) < 40 {
		t.Fatal("TOTP secret is not encrypted at rest")
	}
	if err := h.env.Admin.QueryRow(ctx, `SELECT code_hash FROM recovery_codes LIMIT 1`).Scan(&hash); err != nil || !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("recovery code not hashed: %q %v", hash, err)
	}

	// Password login now requires a second factor.
	login := func() (*client, *resp) {
		cl := h.newClient()
		return cl, cl.do("POST", "/v1/auth/login", map[string]string{"email": "mfa@example.test", "password": goodPass})
	}
	cl, r := login()
	if r.code != 200 || r.str("status") != "mfa_required" || len(r.cookies) != 0 {
		t.Fatalf("expected mfa_required without a cookie: %d %s", r.code, r.body)
	}
	tok := r.str("mfa_token")
	h.sensitive(tok)

	// Replay protection: the step used at confirmation cannot be reused.
	if r := cl.do("POST", "/v1/auth/login/mfa", map[string]string{"mfa_token": tok, "code": good}); r.code != 401 {
		t.Fatalf("TOTP code replay accepted: %d", r.code)
	}
	h.clock.Advance(30 * time.Second)
	next := auth.GenerateTOTPCode(secret, h.clock.Now())
	r = cl.do("POST", "/v1/auth/login/mfa", map[string]string{"mfa_token": tok, "code": next})
	if r.code != 200 {
		t.Fatalf("valid TOTP rejected: %d %s", r.code, r.body)
	}
	cl.adopt(r)
	if cl.do("GET", "/v1/me", nil).code != 200 {
		t.Fatal("session from MFA login unusable")
	}
	// The MFA token is single use.
	if r := cl.do("POST", "/v1/auth/login/mfa", map[string]string{"mfa_token": tok, "code": next}); r.code != 401 {
		t.Fatalf("MFA token reused: %d", r.code)
	}

	// Recovery code: works once, loosely typed, then is burned.
	cl2, r := login()
	tok2 := r.str("mfa_token")
	h.sensitive(tok2)
	loose := strings.ToLower(strings.ReplaceAll(recovery[0], "-", " "))
	if r := cl2.do("POST", "/v1/auth/login/mfa", map[string]string{"mfa_token": tok2, "code": loose}); r.code != 200 {
		t.Fatalf("recovery code rejected: %d %s", r.code, r.body)
	}
	cl3, r := login()
	if r := cl3.do("POST", "/v1/auth/login/mfa", map[string]string{"mfa_token": r.str("mfa_token"), "code": recovery[0]}); r.code != 401 {
		t.Fatalf("recovery code reused: %d", r.code)
	}
}

func TestMFAAttemptsAreLimitedPerChallenge(t *testing.T) {
	h := newHarness(t)
	c := h.mustRegister("brute@example.test", "Brute")
	en := c.do("POST", "/v1/auth/totp/enroll", nil)
	secret := decodeSecret(t, en.str("secret"))
	if r := c.do("POST", "/v1/auth/totp/confirm", map[string]string{"code": auth.GenerateTOTPCode(secret, h.clock.Now())}); r.code != 200 {
		t.Fatalf("confirm: %d", r.code)
	}
	h.clock.Advance(31 * time.Second)

	ctx := context.Background()
	res, err := h.svc.Login(ctx, "brute@example.test", goodPass, auth.Meta{IP: "198.51.100.2"})
	if err != nil || res.MFAToken == "" {
		t.Fatalf("login: %v", err)
	}
	for i := 0; i < 5; i++ {
		if _, err := h.svc.LoginMFA(ctx, res.MFAToken, "000000", auth.Meta{}); !errors.Is(err, auth.ErrInvalidCode) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	// Challenge is exhausted: even the right code no longer works.
	if _, err := h.svc.LoginMFA(ctx, res.MFAToken, auth.GenerateTOTPCode(secret, h.clock.Now()), auth.Meta{}); !errors.Is(err, auth.ErrInvalidCode) {
		t.Fatalf("exhausted challenge accepted a valid code: %v", err)
	}
	// Challenges expire.
	res2, _ := h.svc.Login(ctx, "brute@example.test", goodPass, auth.Meta{})
	h.clock.Advance(6 * time.Minute)
	if _, err := h.svc.LoginMFA(ctx, res2.MFAToken, auth.GenerateTOTPCode(secret, h.clock.Now()), auth.Meta{}); !errors.Is(err, auth.ErrInvalidCode) {
		t.Fatalf("expired challenge accepted: %v", err)
	}
}

func TestSensitiveActionsRequireFreshSession(t *testing.T) {
	h := newHarness(t)
	c := h.mustRegister("fresh@example.test", "Fresh")
	en := c.do("POST", "/v1/auth/totp/enroll", nil)
	secret := decodeSecret(t, en.str("secret"))
	cf := c.do("POST", "/v1/auth/totp/confirm", map[string]string{"code": auth.GenerateTOTPCode(secret, h.clock.Now())})
	c.adopt(cf)

	h.clock.Advance(20 * time.Minute)
	for _, p := range []string{"/v1/auth/totp/disable", "/v1/auth/recovery-codes"} {
		if r := c.do("POST", p, nil); r.code != 403 || r.errCode() != "reauth_required" {
			t.Errorf("%s with a stale session: %d %s", p, r.code, r.body)
		}
	}
	if r := c.do("POST", "/v1/api-keys", map[string]any{"name": "k", "role": "viewer"}); r.code != 403 || r.errCode() != "reauth_required" {
		t.Errorf("api key creation with a stale session: %d %s", r.code, r.body)
	}
	// Re-authenticate (password + TOTP), then it works.
	c2 := h.newClient()
	lr := c2.do("POST", "/v1/auth/login", map[string]string{"email": "fresh@example.test", "password": goodPass})
	mr := c2.do("POST", "/v1/auth/login/mfa", map[string]string{"mfa_token": lr.str("mfa_token"), "code": auth.GenerateTOTPCode(secret, h.clock.Now())})
	c2.adopt(mr)
	if r := c2.do("POST", "/v1/auth/recovery-codes", nil); r.code != 200 {
		t.Fatalf("fresh session refused: %d %s", r.code, r.body)
	}
	if r := c2.do("POST", "/v1/auth/totp/disable", nil); r.code != 204 {
		t.Fatalf("disable: %d %s", r.code, r.body)
	}
	if r := h.newClient().do("POST", "/v1/auth/login", map[string]string{"email": "fresh@example.test", "password": goodPass}); r.str("status") != "ok" {
		t.Fatalf("login after disabling MFA should be single-step: %s", r.body)
	}
}

// ---- API keys and RBAC -----------------------------------------------------------------------

func bearer(token string) opt { return header("Authorization", "Bearer "+token) }

func (h *harness) apiClient(token string) *client {
	c := h.newClient()
	c.cookie, c.csrf = "", ""
	h.sensitive(token)
	return c
}

func TestAPIKeyLifecycle(t *testing.T) {
	h := newHarness(t)
	owner := h.mustRegister("owner@example.test", "Keys")
	other := h.mustRegister("other@example.test", "Other")

	cr := owner.do("POST", "/v1/api-keys", map[string]any{"name": "ci", "role": "member"})
	if cr.code != 201 {
		t.Fatalf("create: %d %s", cr.code, cr.body)
	}
	token := cr.str("token")
	h.sensitive(token)
	if !strings.HasPrefix(token, "velk_") || len(token) != 5+12+1+43 {
		t.Fatalf("token format: %q", token)
	}
	keyID := cr.str("key", "id")

	// Stored only as a hash.
	var hash []byte
	if err := h.env.Admin.QueryRow(context.Background(), `SELECT key_hash FROM api_keys`).Scan(&hash); err != nil || len(hash) != 32 {
		t.Fatalf("key_hash: %v", err)
	}
	if strings.Contains(string(hash), token[18:]) {
		t.Fatal("secret stored in clear")
	}

	api := h.apiClient(token)
	if r := api.do("GET", "/v1/members", nil, bearer(token)); r.code != 200 {
		t.Fatalf("key auth: %d %s", r.code, r.body)
	}
	if r := api.do("GET", "/v1/me", nil, bearer(token)); r.code != 200 || r.str("kind") != "apikey" || r.str("role") != "member" {
		t.Fatalf("me via key: %d %s", r.code, r.body)
	}
	// A member-role key cannot manage keys, cannot be used with cookies' CSRF rules, and sees only its tenant.
	if r := api.do("POST", "/v1/api-keys", map[string]any{"name": "x", "role": "viewer"}, bearer(token)); r.code != 403 {
		t.Fatalf("member key created a key: %d", r.code)
	}
	if r := api.do("POST", "/v1/auth/logout-all", nil, bearer(token)); r.code != 403 {
		t.Fatalf("API key reached a session-only endpoint: %d", r.code)
	}
	members := api.do("GET", "/v1/members", nil, bearer(token)).json()["members"].([]any)
	if len(members) != 1 {
		t.Fatalf("key sees %d members, want only its tenant's 1", len(members))
	}

	// Tampered tokens fail identically.
	for _, bad := range []string{
		token[:len(token)-1] + "x", "velk_" + strings.Repeat("a", 12) + "_" + strings.Repeat("b", 43),
		"velk_", "Bearer", token + "extra", strings.ToUpper(token),
	} {
		if r := api.do("GET", "/v1/members", nil, bearer(bad)); r.code != 401 {
			t.Errorf("bad token %.12q accepted: %d", bad, r.code)
		}
	}
	if r := api.do("GET", "/v1/members", nil, header("Authorization", "Basic abc")); r.code != 401 {
		t.Errorf("non-bearer scheme accepted: %d", r.code)
	}

	// Another tenant's admin cannot list or revoke this key.
	if r := other.do("GET", "/v1/api-keys", nil); r.code != 200 || len(r.json()["keys"].([]any)) != 0 {
		t.Fatalf("other tenant sees keys: %s", r.body)
	}
	if r := other.do("DELETE", "/v1/api-keys/"+keyID, nil); r.code != 404 {
		t.Fatalf("revoking another tenant's key: %d", r.code)
	}

	// Revocation is immediate; double revoke is a 404.
	if r := owner.do("DELETE", "/v1/api-keys/"+keyID, nil); r.code != 204 {
		t.Fatalf("revoke: %d", r.code)
	}
	if r := api.do("GET", "/v1/members", nil, bearer(token)); r.code != 401 {
		t.Fatalf("revoked key still works: %d", r.code)
	}
	if r := owner.do("DELETE", "/v1/api-keys/"+keyID, nil); r.code != 404 {
		t.Fatalf("second revoke: %d", r.code)
	}
}

func TestAPIKeyExpiryScopesAndPrivilegeCeiling(t *testing.T) {
	h := newHarness(t)
	owner := h.mustRegister("ceil@example.test", "Ceil")

	// Cannot mint owners or unknown roles/scopes.
	for _, body := range []map[string]any{
		{"name": "x", "role": "owner"}, {"name": "x", "role": "root"}, {"name": "x", "role": ""},
		{"name": "x", "role": "viewer", "scopes": []string{"billing:manage"}}, // outside role
		{"name": "x", "role": "viewer", "scopes": []string{"made:up"}},        // unknown permission
		{"name": "", "role": "viewer"}, {"name": "x", "role": "viewer", "ttl_seconds": 99999999999},
	} {
		if r := owner.do("POST", "/v1/api-keys", body); r.code != 403 && r.code != 400 {
			t.Errorf("%v accepted: %d %s", body, r.code, r.body)
		}
	}

	// Scoped key: viewer role narrowed to member:read only.
	cr := owner.do("POST", "/v1/api-keys", map[string]any{"name": "ro", "role": "viewer", "scopes": []string{"member:read"}, "ttl_seconds": 3600})
	if cr.code != 201 {
		t.Fatalf("create scoped: %d %s", cr.code, cr.body)
	}
	token := cr.str("token")
	h.sensitive(token)
	api := h.apiClient(token)
	if r := api.do("GET", "/v1/members", nil, bearer(token)); r.code != 200 {
		t.Fatalf("scoped read: %d", r.code)
	}
	// Expiry.
	h.clock.Advance(2 * time.Hour)
	if r := api.do("GET", "/v1/members", nil, bearer(token)); r.code != 401 {
		t.Fatalf("expired key accepted: %d", r.code)
	}
}

func TestRBACThroughHTTP(t *testing.T) {
	h := newHarness(t)
	owner := h.mustRegister("rbac-owner@example.test", "RBAC")
	tenantID := owner.ids().tenant

	mk := func(email, role string) *client {
		c := h.mustRegister(email, strings.ToUpper(role)+" team")
		u := c.ids().user
		if _, err := h.env.Admin.Exec(context.Background(), `INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1, $2, $3)`, tenantID, u, role); err != nil {
			t.Fatal(err)
		}
		r := c.do("POST", "/v1/auth/switch-tenant", map[string]string{"tenant_id": tenantID.String()})
		if r.code != 200 {
			t.Fatalf("switch %s: %d %s", role, r.code, r.body)
		}
		c.adopt(r)
		return c
	}
	viewer, member, admin := mk("v@example.test", "viewer"), mk("m@example.test", "member"), mk("ad@example.test", "admin")

	for name, c := range map[string]*client{"viewer": viewer, "member": member, "admin": admin, "owner": owner} {
		if r := c.do("GET", "/v1/members", nil); r.code != 200 {
			t.Errorf("%s cannot list members: %d", name, r.code)
		}
		want := 403
		if name == "admin" || name == "owner" {
			want = 201
		}
		if r := c.do("POST", "/v1/api-keys", map[string]any{"name": name, "role": "viewer"}); r.code != want {
			t.Errorf("%s POST /v1/api-keys = %d, want %d (%s)", name, r.code, want, r.body)
		}
		if r := c.do("GET", "/v1/api-keys", nil); (r.code == 200) != (want == 201) {
			t.Errorf("%s GET /v1/api-keys = %d", name, r.code)
		}
	}
	// Admin cannot create an owner-level key; and a viewer sees the whole member list but only inside the tenant.
	if r := admin.do("POST", "/v1/api-keys", map[string]any{"name": "x", "role": "owner"}); r.code != 403 {
		t.Errorf("admin minted an owner key: %d", r.code)
	}
	if n := len(viewer.do("GET", "/v1/members", nil).json()["members"].([]any)); n != 4 {
		t.Errorf("tenant has 4 members, viewer sees %d", n)
	}
	// Unauthenticated access is refused everywhere.
	anon := h.newClient()
	for _, p := range []string{"/v1/me", "/v1/members", "/v1/api-keys", "/v1/auth/passkeys"} {
		if r := anon.do("GET", p, nil); r.code != 401 {
			t.Errorf("anonymous GET %s = %d", p, r.code)
		}
	}
}

// ---- passkeys --------------------------------------------------------------------------------

func TestPasskeyRegistrationAndUsernamelessLogin(t *testing.T) {
	h := newHarness(t)
	c := h.mustRegister("pk@example.test", "PK")
	va := newVirtualAuthenticator(t, testRPID, testOrigin)

	var opts creationOptions
	begin := c.do("POST", "/v1/auth/passkey/register/begin", nil)
	if begin.code != 200 {
		t.Fatalf("begin: %d %s", begin.code, begin.body)
	}
	mustUnmarshal(t, begin.body, &opts)
	if opts.Options.PublicKey.AuthenticatorSelection.UserVerification != "required" || opts.Options.PublicKey.AuthenticatorSelection.ResidentKey != "required" {
		t.Fatalf("passkeys must require UV and discoverable credentials: %+v", opts.Options.PublicKey.AuthenticatorSelection)
	}

	body := va.register(t, opts)
	// Single-use ceremonies and ceremony/user binding.
	other := h.mustRegister("pk-other@example.test", "Other")
	if r := other.do("POST", "/v1/auth/passkey/register/finish?cid="+opts.CeremonyID, body); r.code != 401 {
		t.Fatalf("another user finished my ceremony: %d", r.code)
	}
	// (That attempt consumed the ceremony, which is the safe failure mode.)
	begin = c.do("POST", "/v1/auth/passkey/register/begin", nil)
	mustUnmarshal(t, begin.body, &opts)
	body = va.register(t, opts)
	if r := c.do("POST", "/v1/auth/passkey/register/finish?cid="+opts.CeremonyID+"&name=Laptop", body); r.code != 204 {
		t.Fatalf("finish: %d %s", r.code, r.body)
	}
	if r := c.do("POST", "/v1/auth/passkey/register/finish?cid="+opts.CeremonyID+"&name=Laptop", body); r.code != 401 {
		t.Fatalf("ceremony replay accepted: %d", r.code)
	}
	list := c.do("GET", "/v1/auth/passkeys", nil).json()["passkeys"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["name"] != "Laptop" {
		t.Fatalf("passkey list: %v", list)
	}

	// Usernameless sign-in.
	login := func(mutate func(a, cd []byte) ([]byte, []byte)) (*client, *resp) {
		cl := h.newClient()
		var ro requestOptions
		b := cl.do("POST", "/v1/auth/passkey/login/begin", nil)
		if b.code != 200 {
			t.Fatalf("login begin: %d %s", b.code, b.body)
		}
		mustUnmarshal(t, b.body, &ro)
		if ro.Options.PublicKey.UserVerification != "required" {
			t.Fatalf("login must require UV: %+v", ro)
		}
		return cl, cl.do("POST", "/v1/auth/passkey/login/finish?cid="+ro.CeremonyID, va.assertWith(t, ro, mutate))
	}
	cl, r := login(nil)
	if r.code != 200 {
		t.Fatalf("passkey login: %d %s", r.code, r.body)
	}
	cl.adopt(r)
	if me := cl.do("GET", "/v1/me", nil); me.str("profile", "email") != "pk@example.test" {
		t.Fatalf("signed in as the wrong user: %s", me.body)
	}

	// Tampered assertions are rejected.
	if _, r := login(func(a, cd []byte) ([]byte, []byte) { a[len(a)-1] ^= 1; return a, cd }); r.code != 401 {
		t.Fatalf("modified authenticator data accepted: %d", r.code)
	}
	if _, r := login(func(a, cd []byte) ([]byte, []byte) {
		return a, []byte(strings.Replace(string(cd), testOrigin, "https://evil.example", 1))
	}); r.code != 401 {
		t.Fatalf("assertion for a different origin accepted: %d", r.code)
	}
	// Cloned authenticator: counter goes backwards.
	va.signCount = 0
	if _, r := login(nil); r.code != 401 {
		t.Fatalf("clone warning must refuse sign-in: %d", r.code)
	}
	// Unknown authenticator.
	stranger := newVirtualAuthenticator(t, testRPID, testOrigin)
	stranger.userHandle = va.userHandle
	cl2 := h.newClient()
	var ro requestOptions
	mustUnmarshal(t, cl2.do("POST", "/v1/auth/passkey/login/begin", nil).body, &ro)
	if r := cl2.do("POST", "/v1/auth/passkey/login/finish?cid="+ro.CeremonyID, stranger.assert(t, ro)); r.code != 401 {
		t.Fatalf("unregistered authenticator accepted: %d", r.code)
	}
	// Garbage ceremony ids.
	if r := h.newClient().do("POST", "/v1/auth/passkey/login/finish?cid=nope", []byte(`{}`)); r.code != 401 {
		t.Fatalf("bogus ceremony: %d", r.code)
	}
}

func TestPasskeyDeletionRules(t *testing.T) {
	h := newHarness(t)
	c := h.mustRegister("pkdel@example.test", "PKDel")
	va := newVirtualAuthenticator(t, testRPID, testOrigin)
	var opts creationOptions
	mustUnmarshal(t, c.do("POST", "/v1/auth/passkey/register/begin", nil).body, &opts)
	if r := c.do("POST", "/v1/auth/passkey/register/finish?cid="+opts.CeremonyID, va.register(t, opts)); r.code != 204 {
		t.Fatalf("register: %d %s", r.code, r.body)
	}
	id := c.do("GET", "/v1/auth/passkeys", nil).json()["passkeys"].([]any)[0].(map[string]any)["id"].(string)

	// Another user cannot delete it.
	other := h.mustRegister("pkdel2@example.test", "PKDel2")
	if r := other.do("DELETE", "/v1/auth/passkeys/"+id, nil); r.code != 404 {
		t.Fatalf("deleting someone else's passkey: %d", r.code)
	}
	// Password still exists, so the last passkey may go; but not with a stale session.
	h.clock.Advance(20 * time.Minute)
	if r := c.do("DELETE", "/v1/auth/passkeys/"+id, nil); r.code != 403 || r.errCode() != "reauth_required" {
		t.Fatalf("stale session deleted a passkey: %d", r.code)
	}
	c2 := h.newClient()
	lr := c2.do("POST", "/v1/auth/login", map[string]string{"email": "pkdel@example.test", "password": goodPass})
	c2.adopt(lr)
	if r := c2.do("DELETE", "/v1/auth/passkeys/"+id, nil); r.code != 204 {
		t.Fatalf("delete: %d %s", r.code, r.body)
	}

	// A passwordless account cannot remove its only passkey (new account: its session is fresh).
	solo := h.mustRegister("pkdel3@example.test", "PKDel3")
	if _, err := h.env.Admin.Exec(context.Background(), `UPDATE users SET password_hash = NULL WHERE email = 'pkdel3@example.test'`); err != nil {
		t.Fatal(err)
	}
	va2 := newVirtualAuthenticator(t, testRPID, testOrigin)
	mustUnmarshal(t, solo.do("POST", "/v1/auth/passkey/register/begin", nil).body, &opts)
	if r := solo.do("POST", "/v1/auth/passkey/register/finish?cid="+opts.CeremonyID, va2.register(t, opts)); r.code != 204 {
		t.Fatalf("register 2: %d %s", r.code, r.body)
	}
	pid := solo.do("GET", "/v1/auth/passkeys", nil).json()["passkeys"].([]any)[0].(map[string]any)["id"].(string)
	if r := solo.do("DELETE", "/v1/auth/passkeys/"+pid, nil); r.code != 409 || r.errCode() != "last_auth_method" {
		t.Fatalf("removed the last sign-in method: %d %s", r.code, r.body)
	}
	if r := h.newClient().do("POST", "/v1/auth/login", map[string]string{"email": "pkdel3@example.test", "password": goodPass}); r.code != 401 {
		t.Fatalf("passwordless account accepted a password: %d", r.code)
	}
}

// ---- cross-cutting ---------------------------------------------------------------------------

func TestTenantDataNeverCrossesViaAPI(t *testing.T) {
	h := newHarness(t)
	a := h.mustRegister("iso-a@example.test", "Iso A")
	b := h.mustRegister("iso-b@example.test", "Iso B")

	ka := a.do("POST", "/v1/api-keys", map[string]any{"name": "a-key", "role": "admin"})
	kb := b.do("POST", "/v1/api-keys", map[string]any{"name": "b-key", "role": "admin"})
	h.sensitive(ka.str("token"), kb.str("token"))

	listA := a.do("GET", "/v1/api-keys", nil).json()["keys"].([]any)
	listB := b.do("GET", "/v1/api-keys", nil).json()["keys"].([]any)
	if len(listA) != 1 || len(listB) != 1 || listA[0].(map[string]any)["name"] != "a-key" || listB[0].(map[string]any)["name"] != "b-key" {
		t.Fatalf("keys leaked across tenants: %v / %v", listA, listB)
	}
	// A's key, used as a bearer, only ever resolves to A.
	api := h.apiClient(ka.str("token"))
	members := api.do("GET", "/v1/members", nil, bearer(ka.str("token"))).json()["members"].([]any)
	if len(members) != 1 || members[0].(map[string]any)["email"] != "iso-a@example.test" {
		t.Fatalf("A's key sees %v", members)
	}
	// Audit entries exist per tenant and are readable only by that tenant's role.
	var n int
	if err := h.env.Admin.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE action = 'apikey.create'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("audit apikey.create = %d %v", n, err)
	}
}

func TestAuthEndpointsNeverLogSecrets(t *testing.T) {
	// The harness cleanup asserts that no registered secret appears in logs; this test drives every
	// secret-bearing flow so the assertion has teeth, and checks the log is non-empty JSON.
	h := newHarness(t)
	c := h.mustRegister("logs@example.test", "Logs")
	en := c.do("POST", "/v1/auth/totp/enroll", nil)
	secret := decodeSecret(t, en.str("secret"))
	h.sensitive(en.str("secret"), en.str("uri"))
	cf := c.do("POST", "/v1/auth/totp/confirm", map[string]string{"code": auth.GenerateTOTPCode(secret, h.clock.Now())})
	for _, rc := range cf.json()["recovery_codes"].([]any) {
		h.sensitive(rc.(string))
	}
	c.adopt(cf)
	kr := c.do("POST", "/v1/api-keys", map[string]any{"name": "k", "role": "viewer"})
	h.sensitive(kr.str("token"))
	h.newClient().do("POST", "/v1/auth/login", map[string]string{"email": "logs@example.test", "password": "definitely wrong 123"})
	h.sensitive("definitely wrong 123")
	h.apiClient("x").do("GET", "/v1/me", nil, bearer(kr.str("token")))
}
