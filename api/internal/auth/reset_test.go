package auth_test

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vel-app/vel/api/internal/auth"
)

type sentMail struct{ to, subject, body string }

// mailbox is a Mailer that records messages instead of sending them.
type mailbox struct {
	mu   sync.Mutex
	msgs []sentMail
}

func (m *mailbox) SendText(_ context.Context, to, subject, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.msgs = append(m.msgs, sentMail{to, subject, body})
	return nil
}

func (m *mailbox) all() []sentMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]sentMail(nil), m.msgs...)
}

// waitFor returns the first message with the subject after skipping `skip` earlier ones; mail is sent in the background.
func (m *mailbox) waitFor(t *testing.T, subject string, skip int) sentMail {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		n := 0
		for _, x := range m.all() {
			if x.subject == subject {
				if n == skip {
					return x
				}
				n++
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %q mail arrived", subject)
	return sentMail{}
}

func (m *mailbox) count(subject string) int {
	n := 0
	for _, x := range m.all() {
		if x.subject == subject {
			n++
		}
	}
	return n
}

const (
	resetSubject   = "Reset your Vel password"
	changedSubject = "Your Vel password was changed"
	newPass        = "a brand new passphrase 482"
)

func tokenFrom(t *testing.T, body string) string {
	t.Helper()
	const marker = testOrigin + "/reset-password#token="
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatalf("reset link missing from mail:\n%s", body)
	}
	rest := body[i+len(marker):]
	if j := strings.IndexAny(rest, " \r\n"); j >= 0 {
		rest = rest[:j]
	}
	tok, err := url.QueryUnescape(rest)
	if err != nil || tok == "" {
		t.Fatalf("bad token in link: %q", rest)
	}
	return tok
}

func (h *harness) withMailbox() *mailbox {
	mb := &mailbox{}
	h.svc.SetMailer(mb)
	return mb
}

func (c *client) startReset(email string) *resp {
	return c.do("POST", "/v1/auth/password-reset/start", map[string]string{"email": email})
}

func (c *client) finishReset(token, password string) *resp {
	return c.do("POST", "/v1/auth/password-reset/finish", map[string]string{"token": token, "password": password})
}

func TestPasswordResetHappyPathSignsOutEverywhereAndNotifies(t *testing.T) {
	h := newHarness(t)
	mb := h.withMailbox()
	owner := h.mustRegister("reset@example.test", "Reset Co")
	stale := h.newClient()
	stale.cookie, stale.csrf = owner.cookie, owner.csrf

	anon := h.newClient()
	if r := anon.startReset("reset@example.test"); r.code != 202 {
		t.Fatalf("start: %d %s", r.code, r.body)
	}
	mail := mb.waitFor(t, resetSubject, 0)
	if mail.to != "reset@example.test" {
		t.Fatalf("mail went to %q", mail.to)
	}
	tok := tokenFrom(t, mail.body)
	h.sensitive(tok, newPass)

	if r := anon.finishReset(tok, newPass); r.code != 204 {
		t.Fatalf("finish: %d %s", r.code, r.body)
	}
	// Everything signed in before is gone; the old password no longer works; the new one does.
	if r := stale.do("GET", "/v1/me", nil); r.code != 401 {
		t.Fatalf("an old session survived the reset: %d", r.code)
	}
	if r := h.newClient().do("POST", "/v1/auth/login", map[string]string{"email": "reset@example.test", "password": goodPass}); r.code != 401 {
		t.Fatalf("old password still works: %d", r.code)
	}
	if r := h.newClient().do("POST", "/v1/auth/login", map[string]string{"email": "reset@example.test", "password": newPass}); r.code != 200 {
		t.Fatalf("new password rejected: %d %s", r.code, r.body)
	}
	mb.waitFor(t, changedSubject, 0)
	// The link works once.
	if r := anon.finishReset(tok, "yet another passphrase 77"); r.code != 401 || r.errCode() != "invalid_code" {
		t.Fatalf("token reuse: %d %s", r.code, r.body)
	}
	// Audit trail.
	var n int
	if err := h.env.Admin.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE action = 'auth.password_reset'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit entries for the reset: %d %v", n, err)
	}
}

func TestPasswordResetDoesNotRevealWhoHasAnAccount(t *testing.T) {
	h := newHarness(t)
	mb := h.withMailbox()
	h.mustRegister("known@example.test", "Known")
	c := h.newClient()
	known := c.startReset("known@example.test")
	unknown := c.startReset("nobody@example.test")
	garbage := c.startReset("not an address")
	for name, r := range map[string]*resp{"known": known, "unknown": unknown, "garbage": garbage} {
		if r.code != 202 || string(r.body) != string(known.body) {
			t.Fatalf("%s answered %d %s (known: %s)", name, r.code, r.body, known.body)
		}
	}
	mb.waitFor(t, resetSubject, 0)
	time.Sleep(100 * time.Millisecond)
	if n := mb.count(resetSubject); n != 1 {
		t.Fatalf("exactly one mail expected (for the real account), got %d", n)
	}
}

func TestPasswordResetRejectedPasswordKeepsTheLinkAlive(t *testing.T) {
	h := newHarness(t)
	mb := h.withMailbox()
	h.mustRegister("weak@example.test", "Weak")
	c := h.newClient()
	c.startReset("weak@example.test")
	tok := tokenFrom(t, mb.waitFor(t, resetSubject, 0).body)
	h.sensitive(tok)

	if r := c.finishReset(tok, "short"); r.code != 422 || r.errCode() != "weak_password" {
		t.Fatalf("weak password: %d %s", r.code, r.body)
	}
	if r := c.finishReset(tok, "weak password containing weak"); r.code != 422 {
		t.Fatalf("password built from the address: %d", r.code)
	}
	if r := c.finishReset(tok, newPass); r.code != 204 {
		t.Fatalf("the link should still work after rejected passwords: %d %s", r.code, r.body)
	}
}

func TestPasswordResetLinkExpiresAndRejectsForgeries(t *testing.T) {
	h := newHarness(t)
	mb := h.withMailbox()
	h.mustRegister("late@example.test", "Late")
	c := h.newClient()
	c.startReset("late@example.test")
	tok := tokenFrom(t, mb.waitFor(t, resetSubject, 0).body)

	for name, bad := range map[string]string{"empty": "", "short": "abc", "random": strings.Repeat("A", 43), "huge": strings.Repeat("A", 5000)} {
		if r := c.finishReset(bad, newPass); r.code != 401 {
			t.Fatalf("%s token: %d", name, r.code)
		}
	}
	h.clock.Advance(31 * time.Minute)
	if r := c.finishReset(tok, newPass); r.code != 401 {
		t.Fatalf("expired link accepted: %d", r.code)
	}
	if r := h.newClient().do("POST", "/v1/auth/login", map[string]string{"email": "late@example.test", "password": goodPass}); r.code != 200 {
		t.Fatalf("an expired link must not change the password: %d", r.code)
	}
}

func TestPasswordResetLinkDiesWhenThePasswordChangesAnotherWay(t *testing.T) {
	h := newHarness(t)
	mb := h.withMailbox()
	h.mustRegister("twice@example.test", "Twice")
	c := h.newClient()
	c.startReset("twice@example.test")
	c.startReset("twice@example.test")
	first := tokenFrom(t, mb.waitFor(t, resetSubject, 0).body)
	second := tokenFrom(t, mb.waitFor(t, resetSubject, 1).body)
	if first == second {
		t.Fatal("two requests produced the same token")
	}
	if r := c.finishReset(first, newPass); r.code != 204 {
		t.Fatalf("first: %d", r.code)
	}
	// Finishing one reset invalidates every other outstanding link of the account.
	if r := c.finishReset(second, "another long passphrase 913"); r.code != 401 {
		t.Fatalf("a second link survived: %d", r.code)
	}
}

func TestPasswordResetDoesNotSwitchOffTwoFactor(t *testing.T) {
	h := newHarness(t)
	mb := h.withMailbox()
	c := h.mustRegister("mfa-reset@example.test", "MFA Reset")
	en := c.do("POST", "/v1/auth/totp/enroll", nil)
	secret := decodeSecret(t, en.str("secret"))
	if cf := c.do("POST", "/v1/auth/totp/confirm", map[string]string{"code": auth.GenerateTOTPCode(secret, h.clock.Now())}); cf.code != 200 {
		t.Fatalf("confirm: %d", cf.code)
	}

	anon := h.newClient()
	anon.startReset("mfa-reset@example.test")
	tok := tokenFrom(t, mb.waitFor(t, resetSubject, 0).body)
	if r := anon.finishReset(tok, newPass); r.code != 204 {
		t.Fatalf("finish: %d %s", r.code, r.body)
	}
	r := h.newClient().do("POST", "/v1/auth/login", map[string]string{"email": "mfa-reset@example.test", "password": newPass})
	if r.code != 200 || r.str("status") != "mfa_required" || len(r.cookies) != 0 {
		t.Fatalf("a password reset must still require the second factor: %d %s", r.code, r.body)
	}
}

func TestPasswordResetClearsLockoutAndIsLimitedPerAccount(t *testing.T) {
	h := newHarness(t)
	mb := h.withMailbox()
	h.mustRegister("locked@example.test", "Locked")
	// Lock the account directly (six real failed logins would also exhaust the separate per-account login limiter).
	if _, err := h.env.Admin.Exec(context.Background(), `UPDATE users SET failed_attempts = 6, locked_until = now() + interval '1 hour' WHERE email = 'locked@example.test'`); err != nil {
		t.Fatal(err)
	}
	c := h.newClient()
	for i := 0; i < 6; i++ {
		if r := c.startReset("locked@example.test"); r.code != 202 {
			t.Fatalf("request %d: %d (limits must not change the answer)", i, r.code)
		}
	}
	mb.waitFor(t, resetSubject, 0)
	time.Sleep(150 * time.Millisecond)
	if n := mb.count(resetSubject); n < 1 || n > 3 {
		t.Fatalf("at most 3 reset mails per account, got %d", n)
	}
	tok := tokenFrom(t, mb.waitFor(t, resetSubject, 0).body)
	if r := c.finishReset(tok, newPass); r.code != 204 {
		t.Fatalf("finish: %d", r.code)
	}
	if r := h.newClient().do("POST", "/v1/auth/login", map[string]string{"email": "locked@example.test", "password": newPass}); r.code != 200 {
		t.Fatalf("lockout should be cleared by the reset: %d %s", r.code, r.body)
	}
}

func TestPasswordResetIgnoresDisabledAccountsAndWorksWithoutMail(t *testing.T) {
	h := newHarness(t)
	mb := h.withMailbox()
	h.mustRegister("off@example.test", "Off")
	if _, err := h.env.Admin.Exec(context.Background(), `UPDATE users SET disabled_at = now() WHERE email = 'off@example.test'`); err != nil {
		t.Fatal(err)
	}
	c := h.newClient()
	if r := c.startReset("off@example.test"); r.code != 202 {
		t.Fatalf("disabled: %d", r.code)
	}
	time.Sleep(150 * time.Millisecond)
	if len(mb.all()) != 0 {
		t.Fatal("a disabled account must not receive reset mail")
	}
	// No mailer configured: still 202, nothing breaks.
	h.svc.SetMailer(nil)
	h.mustRegister("nomail@example.test", "NoMail")
	if r := c.startReset("nomail@example.test"); r.code != 202 {
		t.Fatalf("no mailer: %d", r.code)
	}
}

func TestPasswordResetEndpointsAreOriginCheckedAndTheTokenStaysOutOfLogs(t *testing.T) {
	h := newHarness(t)
	mb := h.withMailbox()
	h.mustRegister("origin@example.test", "Origin")
	c := h.newClient()
	if r := c.do("POST", "/v1/auth/password-reset/start", map[string]string{"email": "origin@example.test"}, header("Origin", "https://evil.example")); r.code != 403 {
		t.Fatalf("cross-origin start: %d", r.code)
	}
	if r := c.do("POST", "/v1/auth/password-reset/finish", map[string]string{"token": strings.Repeat("A", 43), "password": newPass}, header("Origin", "https://evil.example")); r.code != 403 {
		t.Fatalf("cross-origin finish: %d", r.code)
	}
	c.startReset("origin@example.test")
	tok := tokenFrom(t, mb.waitFor(t, resetSubject, 0).body)
	h.sensitive(tok, newPass)
	c.finishReset(tok, newPass) // the harness fails the test if the token or password reached the logs
}
