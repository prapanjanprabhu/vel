package alerting_test

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
)

var ctx = context.Background()

const (
	slackURL    = "https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXXXXXX"
	botToken    = "123456789:AAH-abcdefghijklmnopqrstuvwxyz012345"
	webhookURL  = "https://hooks.example.test/vel/ingest?key=s3cr3t-path-token"
	otherSecret = "0123456789abcdef0123"
)

func slack(t *testing.T, c *apitest.Client, name string) string {
	t.Helper()
	r := c.Do("POST", "/v1/alert-channels", map[string]any{"name": name, "kind": "slack", "config": map[string]any{"webhook_url": slackURL}})
	if r.Code != 201 {
		t.Fatalf("slack channel: %d %s", r.Code, r.Body)
	}
	return r.Str("id")
}

func TestCreateChannelsOfEveryKindAndNeverReturnSecrets(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")

	tg := c.Do("POST", "/v1/alert-channels", map[string]any{"name": "ops telegram", "kind": "telegram", "config": map[string]any{"bot_token": botToken, "chat_id": "-100123"}})
	sl := c.Do("POST", "/v1/alert-channels", map[string]any{"name": "ops slack", "kind": "slack", "config": map[string]any{"webhook_url": slackURL}})
	wh := c.Do("POST", "/v1/alert-channels", map[string]any{"name": "pager", "kind": "webhook", "config": map[string]any{"url": webhookURL, "secret": otherSecret}})
	whGen := c.Do("POST", "/v1/alert-channels", map[string]any{"name": "pager2", "kind": "webhook", "config": map[string]any{"url": "https://hooks.example.test/two"}})
	em := c.Do("POST", "/v1/alert-channels", map[string]any{"name": "mail", "kind": "email", "config": map[string]any{"to": "Oncall@Example.com"}})
	for name, r := range map[string]*apitest.Resp{"telegram": tg, "slack": sl, "webhook": wh, "webhook-generated": whGen, "email": em} {
		if r.Code != 201 {
			t.Fatalf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	if tg.Str("summary") != "chat -100123" || sl.Str("summary") != "hooks.slack.com" || wh.Str("summary") != "hooks.example.test" || em.Str("summary") != "oncall@example.com" {
		t.Fatalf("summaries: %s %s %s %s", tg.Str("summary"), sl.Str("summary"), wh.Str("summary"), em.Str("summary"))
	}
	if tg.JSON()["verified"] != true || em.JSON()["verified"] != false {
		t.Fatalf("verification state: tg=%v email=%v", tg.JSON()["verified"], em.JSON()["verified"])
	}
	if wh.Str("signing_secret") != otherSecret || !strings.HasPrefix(whGen.Str("signing_secret"), "whsec_") {
		t.Fatalf("signing secrets: %q %q", wh.Str("signing_secret"), whGen.Str("signing_secret"))
	}

	// No endpoint ever returns a secret again.
	all := string(c.Do("GET", "/v1/alert-channels", nil).Body) + string(c.Do("GET", "/v1/alert-channels/"+wh.Str("id"), nil).Body)
	for _, secret := range []string{botToken, "XXXXXXXXXXXXXXXXXXXX", "s3cr3t-path-token", otherSecret, whGen.Str("signing_secret"), "hooks.slack.com/services"} {
		if strings.Contains(all, secret) {
			t.Errorf("a secret leaked through the API: %q", secret)
		}
	}

	// Secrets are encrypted at rest.
	rows, err := h.Env.Admin.Query(ctx, `SELECT config_enc, key_id FROM alert_channels`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var blob []byte
		var keyID string
		if err := rows.Scan(&blob, &keyID); err != nil {
			t.Fatal(err)
		}
		n++
		for _, secret := range []string{botToken, "XXXXXXXXXXXXXXXXXXXX", "s3cr3t-path-token", otherSecret, "oncall@example.com", "hooks.example.test"} {
			if bytes.Contains(blob, []byte(secret)) {
				t.Errorf("plaintext %q found in config_enc", secret)
			}
		}
		if keyID != "k1" || len(blob) < 40 {
			t.Errorf("key_id=%q len=%d", keyID, len(blob))
		}
	}
	if n != 5 {
		t.Fatalf("rows: %d", n)
	}
}

func TestCiphertextIsBoundToItsRow(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	a := slack(t, c, "a")
	r := c.Do("POST", "/v1/alert-channels", map[string]any{"name": "b", "kind": "telegram", "config": map[string]any{"bot_token": botToken, "chat_id": "42"}})
	b := r.Str("id")
	if _, err := h.Env.Admin.Exec(ctx, `UPDATE alert_channels SET config_enc = (SELECT config_enc FROM alert_channels WHERE id = $1) WHERE id = $2`, a, b); err != nil {
		t.Fatal(err)
	}
	if s := c.Do("GET", "/v1/alert-channels/"+b, nil).Str("summary"); s != "" {
		t.Fatalf("ciphertext copied from another channel still decrypts (summary %q): the AAD binding is broken", s)
	}
	if s := c.Do("GET", "/v1/alert-channels/"+a, nil).Str("summary"); s != "hooks.slack.com" {
		t.Fatalf("original channel: %q", s)
	}
}

func TestChannelValidationAndLimits(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	bad := []map[string]any{
		{"name": "x", "kind": "slack", "config": map[string]any{"webhook_url": "https://evil.example/services/T/B/X"}},
		{"name": "x", "kind": "webhook", "config": map[string]any{"url": "http://169.254.169.254/latest"}},
		{"name": "x", "kind": "webhook", "config": map[string]any{"url": "http://localhost:8080/"}},
		{"name": "x", "kind": "telegram", "config": map[string]any{"bot_token": "bad", "chat_id": "1"}},
		{"name": "x", "kind": "email", "config": map[string]any{"to": "a@example.com\r\nBcc: x@example.com"}},
		{"name": "x", "kind": "email", "config": map[string]any{"to": "a@example.com", "cc": "b@example.com"}},
		{"name": "x", "kind": "pigeon", "config": map[string]any{}},
		{"name": " ", "kind": "slack", "config": map[string]any{"webhook_url": slackURL}},
		{"name": strings.Repeat("n", 101), "kind": "slack", "config": map[string]any{"webhook_url": slackURL}},
		{"name": "bad\x00name", "kind": "slack", "config": map[string]any{"webhook_url": slackURL}},
	}
	for i, b := range bad {
		if r := c.Do("POST", "/v1/alert-channels", b); r.Code != 422 {
			t.Errorf("case %d accepted: %d %s", i, r.Code, r.Body)
		}
	}
	if r := c.Do("POST", "/v1/alert-channels", map[string]any{"name": "x", "kind": "slack", "config": map[string]any{"webhook_url": slackURL}, "tenant_id": uuid.NewString()}); r.Code != 400 {
		t.Errorf("unknown field: %d", r.Code)
	}
	for i := 0; i < 25; i++ {
		slack(t, c, fmt.Sprintf("s%02d", i))
	}
	if r := c.Do("POST", "/v1/alert-channels", map[string]any{"name": "26th", "kind": "slack", "config": map[string]any{"webhook_url": slackURL}}); r.Code != 422 {
		t.Errorf("channel limit not enforced: %d", r.Code)
	}
}

func deliverAll(t *testing.T, h *apitest.Harness) {
	t.Helper()
	if _, _, _, err := h.Dispatch.Deliver(ctx); err != nil {
		t.Fatal(err)
	}
}

func lastCode(t *testing.T, h *apitest.Harness) string {
	t.Helper()
	deliverAll(t, h)
	sent := h.Sender.Sent()
	for i := len(sent) - 1; i >= 0; i-- {
		if sent[i].Msg.Kind == "verification" {
			return sent[i].Msg.Code
		}
	}
	t.Fatal("no verification message was sent")
	return ""
}

func TestEmailVerificationFlow(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	r := c.Do("POST", "/v1/alert-channels", map[string]any{"name": "mail", "kind": "email", "config": map[string]any{"to": "new@example.com"}})
	id := r.Str("id")

	code := lastCode(t, h)
	if len(code) != 6 {
		t.Fatalf("code: %q", code)
	}
	sent := h.Sender.Sent()
	if sent[0].Kind != "email" || !strings.Contains(string(sent[0].Config), "new@example.com") {
		t.Fatalf("verification went to the wrong place: %+v", sent[0])
	}

	// Unverified channels cannot be tested.
	if r := c.Do("POST", "/v1/alert-channels/"+id+"/test", nil); r.Code != 409 {
		t.Fatalf("test before verification: %d", r.Code)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	if r := c.Do("POST", "/v1/alert-channels/"+id+"/verify", map[string]any{"code": wrong}); r.Code != 401 {
		t.Fatalf("wrong code: %d", r.Code)
	}
	v := c.Do("POST", "/v1/alert-channels/"+id+"/verify", map[string]any{"code": code})
	if v.Code != 200 || v.JSON()["verified"] != true {
		t.Fatalf("verify: %d %s", v.Code, v.Body)
	}
	if r := c.Do("POST", "/v1/alert-channels/"+id+"/verify", map[string]any{"code": code}); r.Code != 401 {
		t.Fatalf("a code must work once: %d", r.Code)
	}
	var left int
	if err := h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM channel_verifications`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("verification row not cleaned up: %d %v", left, err)
	}
	if r := c.Do("POST", "/v1/alert-channels/"+id+"/test", nil); r.Code != 202 {
		t.Fatalf("test after verification: %d", r.Code)
	}
}

func TestVerificationAttemptLimitHoldsEvenUnderParallelGuessing(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	r := c.Do("POST", "/v1/alert-channels", map[string]any{"name": "mail", "kind": "email", "config": map[string]any{"to": "new@example.com"}})
	id := r.Str("id")
	code := lastCode(t, h)

	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		wg.Add(1)
		cl := &apitest.Client{H: h, IP: fmt.Sprintf("198.51.100.%d:1", i+1), Cookie: c.Cookie, CSRF: c.CSRF}
		go func() {
			defer wg.Done()
			if r := cl.Do("POST", "/v1/alert-channels/"+id+"/verify", map[string]any{"code": wrong}); r.Code != 401 && r.Code != 429 {
				t.Errorf("guess: %d", r.Code)
			}
		}()
	}
	wg.Wait()
	// The burst used up the attempts: even the right code is now refused.
	if r := c.Do("POST", "/v1/alert-channels/"+id+"/verify", map[string]any{"code": code}); r.Code != 401 {
		t.Fatalf("the correct code was accepted after the attempt limit: %d", r.Code)
	}
	var attempts int
	if err := h.Env.Admin.QueryRow(ctx, `SELECT attempts FROM channel_verifications WHERE channel_id = $1`, id).Scan(&attempts); err != nil || attempts < 5 {
		t.Fatalf("attempt counter: %d %v", attempts, err)
	}
	// A fresh code (after the cooldown) resets the counter and works.
	h.Clock.Advance(2 * time.Minute)
	if r := c.Do("POST", "/v1/alert-channels/"+id+"/verify/resend", nil); r.Code != 202 {
		t.Fatalf("resend: %d %s", r.Code, r.Body)
	}
	fresh := lastCode(t, h)
	if r := c.Do("POST", "/v1/alert-channels/"+id+"/verify", map[string]any{"code": fresh}); r.Code != 200 {
		t.Fatalf("fresh code: %d %s", r.Code, r.Body)
	}
}

func TestVerificationExpiryAndResendCooldown(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	r := c.Do("POST", "/v1/alert-channels", map[string]any{"name": "mail", "kind": "email", "config": map[string]any{"to": "new@example.com"}})
	id := r.Str("id")
	old := lastCode(t, h)

	if r := c.Do("POST", "/v1/alert-channels/"+id+"/verify/resend", nil); r.Code != 429 {
		t.Fatalf("immediate resend must be rate limited: %d", r.Code)
	}
	h.Clock.Advance(31 * time.Minute)
	if r := c.Do("POST", "/v1/alert-channels/"+id+"/verify", map[string]any{"code": old}); r.Code != 401 {
		t.Fatalf("expired code accepted: %d", r.Code)
	}
	// Resending replaces the code: the old one stays dead, the new one works.
	h.Sender.Reset()
	if r := c.Do("POST", "/v1/alert-channels/"+id+"/verify/resend", nil); r.Code != 202 {
		t.Fatalf("resend after cooldown: %d", r.Code)
	}
	fresh := lastCode(t, h)
	if fresh != old {
		if r := c.Do("POST", "/v1/alert-channels/"+id+"/verify", map[string]any{"code": old}); r.Code != 401 {
			t.Fatalf("old code still valid after resend: %d", r.Code)
		}
	}
	if r := c.Do("POST", "/v1/alert-channels/"+id+"/verify", map[string]any{"code": fresh}); r.Code != 200 {
		t.Fatalf("fresh code: %d", r.Code)
	}
	if r := c.Do("POST", "/v1/alert-channels/"+id+"/verify/resend", nil); r.Code != 422 {
		t.Fatalf("resend on a verified channel: %d", r.Code)
	}
	// Non-email channels have nothing to verify.
	s := slack(t, c, "s")
	if r := c.Do("POST", "/v1/alert-channels/"+s+"/verify/resend", nil); r.Code != 422 {
		t.Fatalf("resend for slack: %d", r.Code)
	}
}

func TestTestNotificationsAreRateLimited(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	id := slack(t, c, "s")
	for i := 0; i < 5; i++ {
		if r := c.Do("POST", "/v1/alert-channels/"+id+"/test", nil); r.Code != 202 {
			t.Fatalf("test %d: %d %s", i, r.Code, r.Body)
		}
	}
	if r := c.Do("POST", "/v1/alert-channels/"+id+"/test", nil); r.Code != 429 {
		t.Fatalf("6th test within the hour: %d", r.Code)
	}
	deliverAll(t, h)
	n := 0
	for _, s := range h.Sender.Sent() {
		if s.Msg.Kind == "test" && s.Kind == "slack" {
			n++
		}
	}
	if n != 5 {
		t.Fatalf("test messages delivered: %d", n)
	}
	h.Clock.Advance(61 * time.Minute)
	if r := c.Do("POST", "/v1/alert-channels/"+id+"/test", nil); r.Code != 202 {
		t.Fatalf("after the window: %d", r.Code)
	}
}

func TestRoutes(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	ch := slack(t, c, "s")
	mon := c.Do("POST", "/v1/monitors", map[string]any{"name": "web", "type": "http", "target": "https://example.com"}).Str("id")

	r1 := c.Do("POST", "/v1/alert-routes", map[string]any{"channel_id": ch})
	r2 := c.Do("POST", "/v1/alert-routes", map[string]any{"channel_id": ch, "monitor_id": mon, "min_severity": "critical"})
	if r1.Code != 201 || r1.Str("min_severity") != "minor" || r2.Code != 201 || r2.Str("min_severity") != "critical" {
		t.Fatalf("create: %d %s / %d %s", r1.Code, r1.Body, r2.Code, r2.Body)
	}
	if n := len(c.Do("GET", "/v1/alert-routes", nil).JSON()["routes"].([]any)); n != 2 {
		t.Fatalf("list: %d", n)
	}
	other := h.User("other@example.test", "Other")
	foreignCh := slack(t, other, "theirs")
	foreignMon := other.Do("POST", "/v1/monitors", map[string]any{"name": "w", "type": "http", "target": "https://example.org"}).Str("id")
	for name, body := range map[string]map[string]any{
		"duplicate":       {"channel_id": ch},
		"foreign channel": {"channel_id": foreignCh},
		"foreign monitor": {"channel_id": ch, "monitor_id": foreignMon},
		"unknown channel": {"channel_id": uuid.NewString()},
		"bad severity":    {"channel_id": ch, "monitor_id": mon, "min_severity": "apocalypse"},
	} {
		if r := c.Do("POST", "/v1/alert-routes", body); r.Code != 422 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	if d := c.Do("DELETE", "/v1/alert-routes/"+r1.Str("id"), nil); d.Code != 204 {
		t.Fatalf("delete: %d", d.Code)
	}
	if d := other.Do("DELETE", "/v1/alert-routes/"+r2.Str("id"), nil); d.Code != 404 {
		t.Fatalf("cross-tenant delete: %d", d.Code)
	}
	// Deleting a channel removes its routes.
	if d := c.Do("DELETE", "/v1/alert-channels/"+ch, nil); d.Code != 204 {
		t.Fatalf("delete channel: %d", d.Code)
	}
	if n := len(c.Do("GET", "/v1/alert-routes", nil).JSON()["routes"].([]any)); n != 0 {
		t.Fatalf("routes survived their channel: %d", n)
	}
}

func TestRBACAndIsolation(t *testing.T) {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	other := h.User("other@example.test", "Other")
	id := slack(t, owner, "s")
	viewer, member := h.APIKey(owner, "viewer"), h.APIKey(owner, "member")

	if r := viewer.Do("GET", "/v1/alert-channels", nil); r.Code != 200 {
		t.Errorf("viewer list: %d", r.Code)
	}
	for name, req := range map[string]func() *apitest.Resp{
		"create": func() *apitest.Resp {
			return viewer.Do("POST", "/v1/alert-channels", map[string]any{"name": "x", "kind": "slack", "config": map[string]any{"webhook_url": slackURL}})
		},
		"delete": func() *apitest.Resp { return viewer.Do("DELETE", "/v1/alert-channels/"+id, nil) },
		"test":   func() *apitest.Resp { return viewer.Do("POST", "/v1/alert-channels/"+id+"/test", nil) },
		"route":  func() *apitest.Resp { return viewer.Do("POST", "/v1/alert-routes", map[string]any{"channel_id": id}) },
		"rename": func() *apitest.Resp { return viewer.Do("PATCH", "/v1/alert-channels/"+id, map[string]any{"name": "y"}) },
	} {
		if r := req(); r.Code != 403 {
			t.Errorf("viewer %s: %d", name, r.Code)
		}
	}
	if r := member.Do("PATCH", "/v1/alert-channels/"+id, map[string]any{"name": "renamed"}); r.Code != 200 || r.Str("name") != "renamed" {
		t.Errorf("member rename: %d %s", r.Code, r.Body)
	}

	for name, r := range map[string]*apitest.Resp{
		"get":    other.Do("GET", "/v1/alert-channels/"+id, nil),
		"delete": other.Do("DELETE", "/v1/alert-channels/"+id, nil),
		"test":   other.Do("POST", "/v1/alert-channels/"+id+"/test", nil),
		"verify": other.Do("POST", "/v1/alert-channels/"+id+"/verify", map[string]any{"code": "123456"}),
		"rename": other.Do("PATCH", "/v1/alert-channels/"+id, map[string]any{"name": "pwn"}),
	} {
		if r.Code != 404 && r.Code != 401 {
			t.Errorf("cross-tenant %s: %d %s", name, r.Code, r.Body)
		}
	}
	if n := len(other.Do("GET", "/v1/alert-channels", nil).JSON()["channels"].([]any)); n != 0 {
		t.Errorf("other tenant lists %d channels", n)
	}
	if r := h.NewClient().Do("GET", "/v1/alert-channels", nil); r.Code != 401 {
		t.Errorf("anonymous: %d", r.Code)
	}
}

func TestDeliveryLogFiltersAndPagination(t *testing.T) {
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	a, b := slack(t, c, "a"), slack(t, c, "b")
	for i := 0; i < 3; i++ {
		c.Do("POST", "/v1/alert-channels/"+a+"/test", nil)
	}
	c.Do("POST", "/v1/alert-channels/"+b+"/test", nil)
	deliverAll(t, h)

	list := func(q string) map[string]any { return c.Do("GET", "/v1/notification-deliveries"+q, nil).JSON() }
	if n := len(list("")["deliveries"].([]any)); n != 4 {
		t.Fatalf("all: %d", n)
	}
	if n := len(list("?channel_id=" + a)["deliveries"].([]any)); n != 3 {
		t.Fatalf("by channel: %d", n)
	}
	if n := len(list("?status=sent")["deliveries"].([]any)); n != 4 {
		t.Fatalf("sent: %d", n)
	}
	if n := len(list("?status=failed")["deliveries"].([]any)); n != 0 {
		t.Fatalf("failed: %d", n)
	}
	first := list("?limit=3")
	if len(first["deliveries"].([]any)) != 3 || first["next_cursor"] == nil {
		t.Fatalf("page 1: %v", first)
	}
	second := list("?limit=3&after=" + first["next_cursor"].(string))
	if len(second["deliveries"].([]any)) != 1 || second["next_cursor"] != nil {
		t.Fatalf("page 2: %v", second)
	}
	d := first["deliveries"].([]any)[0].(map[string]any)
	if d["status"] != "sent" || d["kind"] != "test" || d["attempts"] != float64(1) || d["sent_at"] == nil || d["last_error"] != nil {
		t.Fatalf("delivery: %v", d)
	}
	for _, bad := range []string{"?status=bogus", "?limit=0", "?channel_id=nope", "?after=nope"} {
		if r := c.Do("GET", "/v1/notification-deliveries"+bad, nil); r.Code != 400 && r.Code != 422 {
			t.Errorf("%s: %d", bad, r.Code)
		}
	}
	other := h.User("other@example.test", "Other")
	if n := len(other.Do("GET", "/v1/notification-deliveries", nil).JSON()["deliveries"].([]any)); n != 0 {
		t.Errorf("other tenant sees %d deliveries", n)
	}
}
