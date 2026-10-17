package alerting_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/alerting/send"
	"github.com/vel-app/vel/api/internal/apitest"
)

type env struct {
	h      *apitest.Harness
	owner  *apitest.Client
	tenant uuid.UUID
}

func newEnv(t *testing.T) *env {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	_, tenant := owner.IDs()
	return &env{h: h, owner: owner, tenant: tenant}
}

func (e *env) monitor(t *testing.T, name string) uuid.UUID {
	t.Helper()
	r := e.owner.Do("POST", "/v1/monitors", map[string]any{"name": name, "type": "http", "target": "https://example.com"})
	if r.Code != 201 {
		t.Fatalf("monitor: %d %s", r.Code, r.Body)
	}
	return uuid.MustParse(r.Str("id"))
}

func (e *env) route(t *testing.T, channel string, monitor *uuid.UUID, min string) {
	t.Helper()
	body := map[string]any{"channel_id": channel}
	if monitor != nil {
		body["monitor_id"] = monitor.String()
	}
	if min != "" {
		body["min_severity"] = min
	}
	if r := e.owner.Do("POST", "/v1/alert-routes", body); r.Code != 201 {
		t.Fatalf("route: %d %s", r.Code, r.Body)
	}
}

func (e *env) incident(t *testing.T, title, severity string, monitor *uuid.UUID) string {
	t.Helper()
	body := map[string]any{"title": title, "severity": severity}
	if monitor != nil {
		body["monitor_id"] = monitor.String()
	}
	r := e.owner.Do("POST", "/v1/incidents", body)
	if r.Code != 201 {
		t.Fatalf("incident: %d %s", r.Code, r.Body)
	}
	return r.Str("id")
}

func (e *env) fanout(t *testing.T) int {
	t.Helper()
	n, err := e.h.Dispatch.Fanout(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *env) deliver(t *testing.T) (sent, failed, retried int) {
	t.Helper()
	s, f, r, err := e.h.Dispatch.Deliver(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return s, f, r
}

func (e *env) deliveryRows(t *testing.T, where string, args ...any) []string {
	t.Helper()
	rows, err := e.h.Env.Admin.Query(ctx, `SELECT kind || '/' || status || '/' || attempts || '/' || coalesce(last_error, '') FROM notification_deliveries WHERE `+where+` ORDER BY created_at, id`, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

func TestFanoutRoutesBySeverityAndMonitorAndDeduplicates(t *testing.T) {
	e := newEnv(t)
	web, api := e.monitor(t, "web"), e.monitor(t, "api")
	all, webOnly, critical := slack(t, e.owner, "all"), slack(t, e.owner, "web-only"), slack(t, e.owner, "critical-only")
	e.route(t, all, nil, "")
	e.route(t, webOnly, &web, "")
	e.route(t, critical, nil, "critical")

	// A major incident on web: all + web-only, not critical-only.
	id := e.incident(t, "web down", "major", &web)
	if n := e.fanout(t); n != 2 {
		t.Fatalf("fan-out for a major incident on web: %d", n)
	}
	// Running again creates nothing (the event is claimed).
	if n := e.fanout(t); n != 0 {
		t.Fatalf("second fan-out: %d", n)
	}
	// A critical incident on api: all + critical-only, not web-only.
	e.incident(t, "api down", "critical", &api)
	if n := e.fanout(t); n != 2 {
		t.Fatalf("fan-out for a critical incident on api: %d", n)
	}
	// Notes and edits do not notify; state changes do.
	e.owner.Do("POST", "/v1/incidents/"+id+"/notes", map[string]any{"body": "looking"})
	e.owner.Do("PATCH", "/v1/incidents/"+id, map[string]any{"title": "renamed"})
	if n := e.fanout(t); n != 0 {
		t.Fatalf("notes/edits must not notify: %d", n)
	}
	e.owner.Do("POST", "/v1/incidents/"+id+"/acknowledge", nil)
	if n := e.fanout(t); n != 2 {
		t.Fatalf("acknowledge: %d", n)
	}
	e.owner.Do("POST", "/v1/incidents/"+id+"/resolve", nil)
	if n := e.fanout(t); n != 2 {
		t.Fatalf("resolve: %d", n)
	}
	kinds := e.deliveryRows(t, `incident_id = $1`, uuid.MustParse(id))
	want := []string{"opened/pending/0/", "opened/pending/0/", "acknowledged/pending/0/", "acknowledged/pending/0/", "resolved/pending/0/", "resolved/pending/0/"}
	if strings.Join(kinds, ",") != strings.Join(want, ",") {
		t.Fatalf("deliveries for the incident: %v", kinds)
	}
}

func TestEventsOlderThanADayAreNotAnnounced(t *testing.T) {
	e := newEnv(t)
	ch := slack(t, e.owner, "all")
	e.route(t, ch, nil, "")
	e.incident(t, "ancient", "major", nil)
	e.h.Clock.Advance(25 * time.Hour)
	// keep the session alive is irrelevant: fan-out uses the system role
	if n := e.fanout(t); n != 0 {
		t.Fatalf("a day-old event produced %d deliveries", n)
	}
}

func TestUnverifiedChannelsAndHourlyCapsSuppress(t *testing.T) {
	e := newEnv(t)
	mail := e.owner.Do("POST", "/v1/alert-channels", map[string]any{"name": "mail", "kind": "email", "config": map[string]any{"to": "a@example.com"}}).Str("id")
	good := slack(t, e.owner, "good")
	e.route(t, mail, nil, "")
	e.route(t, good, nil, "")
	e.incident(t, "down", "major", nil)
	if n := e.fanout(t); n != 2 {
		t.Fatalf("fan-out: %d", n)
	}
	rows := e.deliveryRows(t, `channel_id = $1 AND kind = 'opened'`, uuid.MustParse(mail))
	if len(rows) != 1 || rows[0] != "opened/suppressed/0/channel not verified" {
		t.Fatalf("unverified channel: %v", rows)
	}
	sent, _, _ := e.deliver(t)
	if sent != 2 { // the slack delivery plus the verification mail
		t.Fatalf("sent: %d", sent)
	}
	for _, s := range e.h.Sender.Sent() {
		if s.Msg.Kind == "opened" && s.Kind == "email" {
			t.Fatal("an incident notification was sent to an unverified e-mail address")
		}
	}

	// The per-channel hourly cap: 60 recent deliveries make further ones suppressed.
	for i := 0; i < 60; i++ {
		if _, err := e.h.Env.Admin.Exec(ctx, `INSERT INTO notification_deliveries (tenant_id, channel_id, kind, dedup_key, status, created_at) VALUES ($1, $2, 'test', $3, 'sent', $4)`,
			e.tenant, uuid.MustParse(good), fmt.Sprintf("filler-%d", i), e.h.Clock.Now()); err != nil {
			t.Fatal(err)
		}
	}
	e.incident(t, "down again", "major", nil)
	e.fanout(t)
	rows = e.deliveryRows(t, `channel_id = $1 AND kind = 'opened' AND status = 'suppressed'`, uuid.MustParse(good))
	if len(rows) != 1 || rows[0] != "opened/suppressed/0/hourly notification limit reached" {
		t.Fatalf("hourly cap: %v", rows)
	}
}

func TestDeliveryContentAndDecryptedConfig(t *testing.T) {
	e := newEnv(t)
	mon := e.monitor(t, "checkout")
	ch := e.owner.Do("POST", "/v1/alert-channels", map[string]any{"name": "pager", "kind": "webhook", "config": map[string]any{"url": webhookURL, "secret": otherSecret}}).Str("id")
	e.route(t, ch, nil, "")
	id := e.incident(t, "Checkout is down", "critical", &mon)
	e.fanout(t)
	if s, f, r := e.deliver(t); s != 1 || f != 0 || r != 0 {
		t.Fatalf("deliver: %d %d %d", s, f, r)
	}
	sent := e.h.Sender.Sent()
	if len(sent) != 1 {
		t.Fatalf("sent: %d", len(sent))
	}
	m := sent[0]
	if m.Kind != "webhook" || m.Msg.Kind != "opened" || m.Msg.Title != "Checkout is down" || m.Msg.Severity != "critical" || m.Msg.State != "open" ||
		m.Msg.MonitorName != "checkout" || m.Msg.IncidentID.String() != id || m.Msg.Link != "https://app.example.test/incidents/"+id || m.Msg.DeliveryID == uuid.Nil {
		t.Fatalf("message: %+v", m.Msg)
	}
	var cfg struct{ URL, Secret string }
	if err := json.Unmarshal(m.Config, &cfg); err != nil || cfg.Secret != otherSecret || !strings.HasPrefix(cfg.URL, "https://hooks.example.test/vel/ingest") {
		t.Fatalf("decrypted config: %s %v", m.Config, err)
	}
	if rows := e.deliveryRows(t, `incident_id = $1`, uuid.MustParse(id)); len(rows) != 1 || rows[0] != "opened/sent/1/" {
		t.Fatalf("delivery row: %v", rows)
	}
	var sentAt *time.Time
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT sent_at FROM notification_deliveries WHERE incident_id = $1`, id).Scan(&sentAt); err != nil || sentAt == nil {
		t.Fatalf("sent_at: %v %v", sentAt, err)
	}
	// Nothing left to do.
	if s, f, r := e.deliver(t); s+f+r != 0 {
		t.Fatalf("second pass: %d %d %d", s, f, r)
	}
}

func TestRetriesWithBackoffThenSuccess(t *testing.T) {
	e := newEnv(t)
	ch := slack(t, e.owner, "s")
	e.route(t, ch, nil, "")
	e.incident(t, "down", "major", nil)
	e.fanout(t)

	failures := 2
	e.h.Sender.Script = func(string, json.RawMessage, send.Message) error {
		if failures > 0 {
			failures--
			return &send.Error{Class: "http_503", Retryable: true}
		}
		return nil
	}
	if s, f, r := e.deliver(t); s != 0 || f != 0 || r != 1 {
		t.Fatalf("1st: %d %d %d", s, f, r)
	}
	if rows := e.deliveryRows(t, `kind = 'opened'`); rows[0] != "opened/pending/1/http_503" {
		t.Fatalf("after first failure: %v", rows)
	}
	// Not due yet.
	if s, f, r := e.deliver(t); s+f+r != 0 {
		t.Fatalf("retried too early: %d %d %d", s, f, r)
	}
	e.h.Clock.Advance(40 * time.Second) // first backoff is ~30 s
	if _, _, r := e.deliver(t); r != 1 {
		t.Fatalf("2nd attempt: retried=%d", r)
	}
	e.h.Clock.Advance(3 * time.Minute) // second backoff is ~2 min
	if s, _, _ := e.deliver(t); s != 1 {
		t.Fatalf("3rd attempt must succeed: sent=%d", s)
	}
	if rows := e.deliveryRows(t, `kind = 'opened'`); rows[0] != "opened/sent/3/" {
		t.Fatalf("final row: %v", rows)
	}
	if n := len(e.h.Sender.Sent()); n != 3 {
		t.Fatalf("attempts at the sender: %d", n)
	}
}

func TestGivesUpAfterMaxAttemptsAndOnPermanentErrors(t *testing.T) {
	e := newEnv(t)
	ch := slack(t, e.owner, "s")
	e.route(t, ch, nil, "")
	e.incident(t, "down", "major", nil)
	e.fanout(t)

	e.h.Sender.Script = func(string, json.RawMessage, send.Message) error {
		return &send.Error{Class: "timeout", Retryable: true}
	}
	// Each wait is just past the scheduled backoff (about 30 s, 2 min, 10 min, 30 min with jitter).
	for attempt, wait := range []time.Duration{40 * time.Second, 3 * time.Minute, 12 * time.Minute, 40 * time.Minute} {
		if _, _, r := e.deliver(t); r != 1 {
			t.Fatalf("attempt %d: retried=%d", attempt+1, r)
		}
		e.h.Clock.Advance(wait)
	}
	// The 5th failed attempt is final.
	if _, f, _ := e.deliver(t); f != 1 {
		t.Fatalf("5th attempt: failed=%d", f)
	}
	if rows := e.deliveryRows(t, `kind = 'opened'`); rows[0] != "opened/failed/5/timeout" {
		t.Fatalf("exhausted: %v", rows)
	}
	e.h.Clock.Advance(24 * time.Hour)
	if s, f, r := e.deliver(t); s+f+r != 0 {
		t.Fatalf("a failed delivery must not be retried: %d %d %d", s, f, r)
	}

	// A permanent error (e.g. 404 from the receiver) fails at once.
	e.incident(t, "second", "major", nil)
	e.fanout(t)
	e.h.Sender.Script = func(string, json.RawMessage, send.Message) error { return &send.Error{Class: "http_404"} }
	if _, f, r := e.deliver(t); f != 1 || r != 0 {
		t.Fatalf("permanent error: failed=%d retried=%d", f, r)
	}
}

func TestUnexpectedErrorsAreScrubbed(t *testing.T) {
	e := newEnv(t)
	ch := e.owner.Do("POST", "/v1/alert-channels", map[string]any{"name": "tg", "kind": "telegram", "config": map[string]any{"bot_token": botToken, "chat_id": "1"}}).Str("id")
	e.route(t, ch, nil, "")
	e.incident(t, "down", "major", nil)
	e.fanout(t)
	e.h.Sender.Script = func(string, json.RawMessage, send.Message) error {
		return errors.New("Post https://api.telegram.org/bot" + botToken + "/sendMessage: dial tcp: refused")
	}
	if _, f, _ := e.deliver(t); f != 1 {
		t.Fatalf("failed=%d", f)
	}
	var lastErr string
	if err := e.h.Env.Admin.QueryRow(ctx, `SELECT last_error FROM notification_deliveries WHERE kind = 'opened'`).Scan(&lastErr); err != nil {
		t.Fatal(err)
	}
	if lastErr != "internal" || strings.Contains(lastErr, botToken) {
		t.Fatalf("last_error = %q", lastErr)
	}
}

func TestClaimedButUnreportedDeliveriesAreRetriedAfterTheLease(t *testing.T) {
	e := newEnv(t)
	ch := slack(t, e.owner, "s")
	e.route(t, ch, nil, "")
	e.incident(t, "down", "major", nil)
	e.fanout(t)
	// Simulate an instance that claimed the delivery and crashed before reporting.
	if _, err := e.h.Env.Admin.Exec(ctx, `UPDATE notification_deliveries SET attempts = 1, next_attempt_at = $1 WHERE kind = 'opened'`, e.h.Clock.Now().Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if s, f, r := e.deliver(t); s+f+r != 0 {
		t.Fatalf("delivery is leased: %d %d %d", s, f, r)
	}
	e.h.Clock.Advance(6 * time.Minute)
	if s, _, _ := e.deliver(t); s != 1 {
		t.Fatalf("after the lease expired the delivery must be retried: sent=%d", s)
	}
	if rows := e.deliveryRows(t, `kind = 'opened'`); rows[0] != "opened/sent/2/" {
		t.Fatalf("row: %v", rows)
	}
}

func TestStaleNotificationsExpireInsteadOfFiringLate(t *testing.T) {
	e := newEnv(t)
	ch := slack(t, e.owner, "s")
	e.route(t, ch, nil, "")
	e.incident(t, "down", "major", nil)
	e.fanout(t)
	e.h.Clock.Advance(3 * time.Hour)
	if s, f, r := e.deliver(t); s+f+r != 0 {
		t.Fatalf("a 3-hour-old alert was sent: %d %d %d", s, f, r)
	}
	if rows := e.deliveryRows(t, `kind = 'opened'`); rows[0] != "opened/failed/0/expired" {
		t.Fatalf("row: %v", rows)
	}
	if n := len(e.h.Sender.Sent()); n != 0 {
		t.Fatalf("sender called %d times", n)
	}
}

func TestTamperedCiphertextFailsPermanentlyWithoutSending(t *testing.T) {
	e := newEnv(t)
	a := slack(t, e.owner, "a")
	b := e.owner.Do("POST", "/v1/alert-channels", map[string]any{"name": "b", "kind": "telegram", "config": map[string]any{"bot_token": botToken, "chat_id": "9"}}).Str("id")
	e.route(t, b, nil, "")
	e.incident(t, "down", "major", nil)
	e.fanout(t)
	if _, err := e.h.Env.Admin.Exec(ctx, `UPDATE alert_channels SET config_enc = (SELECT config_enc FROM alert_channels WHERE id = $1) WHERE id = $2`, a, b); err != nil {
		t.Fatal(err)
	}
	if _, f, _ := e.deliver(t); f != 1 {
		t.Fatalf("failed=%d", f)
	}
	if n := len(e.h.Sender.Sent()); n != 0 {
		t.Fatalf("a delivery with undecryptable configuration reached the sender (%d)", n)
	}
	if rows := e.deliveryRows(t, `kind = 'opened'`); rows[0] != "opened/failed/1/bad_config" {
		t.Fatalf("row: %v", rows)
	}
}

func TestConcurrentDispatchersDeliverEachNotificationOnce(t *testing.T) {
	e := newEnv(t)
	ch := slack(t, e.owner, "s")
	e.route(t, ch, nil, "")
	for i := 0; i < 30; i++ {
		e.incident(t, fmt.Sprintf("incident %02d", i), "major", nil)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	total := 0
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := e.h.Dispatch.Fanout(ctx)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			total += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	if total != 30 {
		t.Fatalf("fan-out across 4 instances created %d deliveries, want 30", total)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 3; j++ {
				if _, _, _, err := e.h.Dispatch.Deliver(ctx); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	seen := map[uuid.UUID]int{}
	for _, s := range e.h.Sender.Sent() {
		seen[s.Msg.DeliveryID]++
	}
	if len(seen) != 30 {
		t.Fatalf("distinct deliveries sent: %d", len(seen))
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("delivery %s sent %d times", id, n)
		}
	}
}

func TestFullPathFromOutageToNotification(t *testing.T) {
	e := newEnv(t)
	mon := e.monitor(t, "checkout")
	ch := slack(t, e.owner, "ops")
	e.route(t, ch, &mon, "major")

	// The quorum evaluator confirmed an outage.
	now := e.h.Clock.Now()
	if _, err := e.h.Env.Admin.Exec(ctx, `INSERT INTO monitor_state (monitor_id, tenant_id, status, since) VALUES ($1, $2, 'down', $3)`, mon, e.tenant, now); err != nil {
		t.Fatal(err)
	}
	if _, err := e.h.Env.Admin.Exec(ctx, `INSERT INTO monitor_events (tenant_id, monitor_id, from_status, to_status, at, region_results) VALUES ($1, $2, 'up', 'down', $3, '{"eu":{"ok":false,"class":"timeout"},"us":{"ok":false,"class":"timeout"}}')`, e.tenant, mon, now); err != nil {
		t.Fatal(err)
	}
	if _, err := e.h.Processor.Run(ctx); err != nil {
		t.Fatal(err)
	}
	e.fanout(t)
	e.deliver(t)
	sent := e.h.Sender.Sent()
	if len(sent) != 1 || sent[0].Msg.Kind != "opened" || sent[0].Msg.Title != "checkout is down" || !strings.Contains(sent[0].Msg.Detail, "eu (timeout), us (timeout)") {
		t.Fatalf("outage notification: %+v", sent)
	}

	// Recovery resolves the incident automatically and notifies once more.
	e.h.Clock.Advance(time.Minute)
	if _, err := e.h.Env.Admin.Exec(ctx, `INSERT INTO monitor_events (tenant_id, monitor_id, from_status, to_status, at, region_results) VALUES ($1, $2, 'down', 'up', $3, '{}')`, e.tenant, mon, e.h.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.h.Processor.Run(ctx); err != nil {
		t.Fatal(err)
	}
	e.fanout(t)
	e.deliver(t)
	sent = e.h.Sender.Sent()
	if len(sent) != 2 || sent[1].Msg.Kind != "resolved" || sent[1].Msg.State != "resolved" {
		t.Fatalf("recovery notification: %+v", sent)
	}
}
