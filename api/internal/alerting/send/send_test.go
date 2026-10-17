package send_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/alerting/send"
	"github.com/vel-app/vel/api/internal/pki"
	"github.com/vel-app/vel/pkg/safenet"
)

var now = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

const (
	goodToken = "123456789:AAH-abcdefghijklmnopqrstuvwxyz012345"
	slackURL  = "https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXXXXXX"
)

// ---- validation ------------------------------------------------------------------------------

func TestValidateAcceptsAndNormalises(t *testing.T) {
	cases := []struct {
		kind, cfg, summary string
	}{
		{send.Email, `{"to":" Alice@Example.COM "}`, "alice@example.com"},
		{send.Telegram, `{"bot_token":"` + goodToken + `","chat_id":"-100123456"}`, "chat -100123456"},
		{send.Telegram, `{"bot_token":"` + goodToken + `","chat_id":"@my_channel"}`, "chat @my_channel"},
		{send.Slack, `{"webhook_url":"` + slackURL + `"}`, "hooks.slack.com"},
		{send.Webhook, `{"url":"HTTPS://Hooks.Example.COM/vel?x=1"}`, "hooks.example.com"},
		{send.Webhook, `{"url":"https://hooks.example.com/vel","secret":"0123456789abcdef0123"}`, "hooks.example.com"},
	}
	for _, c := range cases {
		d, err := send.Validate(c.kind, json.RawMessage(c.cfg))
		if err != nil || d.Summary != c.summary {
			t.Errorf("%s %s: %+v %v", c.kind, c.cfg, d, err)
		}
	}
	// Webhook secrets are generated when absent and stable when given.
	d, _ := send.Validate(send.Webhook, json.RawMessage(`{"url":"https://hooks.example.com/vel"}`))
	var c struct{ Secret string }
	_ = json.Unmarshal(d.Config, &c)
	if !strings.HasPrefix(c.Secret, "whsec_") || len(c.Secret) != 49 {
		t.Fatalf("generated secret: %q", c.Secret)
	}
	if send.Summarize(send.Slack, d.Config) != "" {
		t.Error("summaries must not be produced for mismatched kinds")
	}
}

func TestValidateRejectsBadConfigurations(t *testing.T) {
	bad := []struct{ kind, cfg string }{
		{send.Email, `{}`}, {send.Email, `{"to":"not-an-address"}`}, {send.Email, `{"to":"A <a@example.com>"}`},
		{send.Email, `{"to":"a@example.com,b@example.com"}`}, {send.Email, `{"to":"a@example.com\r\nBcc: evil@example.com"}`},
		{send.Email, `{"to":"a@example.com","cc":"b@example.com"}`}, {send.Email, `[]`},
		{send.Telegram, `{"bot_token":"nope","chat_id":"1"}`}, {send.Telegram, `{"bot_token":"` + goodToken + `","chat_id":"not a chat"}`},
		{send.Telegram, `{"bot_token":"` + goodToken + `"}`}, {send.Telegram, `{"bot_token":"` + goodToken + `/../x","chat_id":"1"}`},
		{send.Slack, `{"webhook_url":"https://example.com/services/T/B/X"}`}, {send.Slack, `{"webhook_url":"http://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXX"}`},
		{send.Slack, `{"webhook_url":"https://hooks.slack.com.evil.example/services/T0000/B0000/XXXXXXXXXXXX"}`},
		{send.Slack, `{"webhook_url":"https://hooks.slack.com/services/short"}`},
		{send.Webhook, `{"url":"http://127.0.0.1/hook"}`}, {send.Webhook, `{"url":"http://169.254.169.254/latest"}`},
		{send.Webhook, `{"url":"https://localhost/hook"}`}, {send.Webhook, `{"url":"https://user:pw@hooks.example.com/"}`},
		{send.Webhook, `{"url":"ftp://hooks.example.com/"}`}, {send.Webhook, `{"url":"https://hooks.example.com/","secret":"short"}`},
		{send.Webhook, `{"url":"https://hooks.example.com:22/"}`}, {send.Webhook, `{}`},
		{"carrier-pigeon", `{}`}, {"", `{}`},
	}
	for _, c := range bad {
		if _, err := send.Validate(c.kind, json.RawMessage(c.cfg)); !errors.Is(err, send.ErrInvalidConfig) {
			t.Errorf("accepted %s %s (err=%v)", c.kind, c.cfg, err)
		}
	}
}

// ---- HTTP senders ----------------------------------------------------------------------------

type recorded struct {
	Path    string
	Header  http.Header
	Body    []byte
	Request *http.Request
}

type fixture struct {
	sender *send.HTTPSender
	mu     sync.Mutex
	reqs   []recorded
	status atomicInt
	delay  time.Duration
}

type atomicInt struct {
	mu sync.Mutex
	v  int
}

func (a *atomicInt) set(v int) { a.mu.Lock(); a.v = v; a.mu.Unlock() }
func (a *atomicInt) get() int  { a.mu.Lock(); defer a.mu.Unlock(); return a.v }

func (f *fixture) last(t *testing.T) recorded {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) == 0 {
		t.Fatal("no request recorded")
	}
	return f.reqs[len(f.reqs)-1]
}

func (f *fixture) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.reqs) }

// newFixture runs a TLS server whose certificate covers the real service host names; the sender's client is
// pointed at it, so URLs (and their validation) stay exactly as in production.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	ca, err := pki.NewCA("test CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	iss, err := ca.IssueServer([]string{"hooks.slack.com", "api.telegram.org", "hooks.example.test"}, nil, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(iss.CertPEM, iss.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{}
	f.status.set(200)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.reqs = append(f.reqs, recorded{Path: r.URL.RequestURI(), Header: r.Header.Clone(), Body: body, Request: r})
		f.mu.Unlock()
		if f.delay > 0 {
			time.Sleep(f.delay)
		}
		w.WriteHeader(f.status.get())
		_, _ = w.Write([]byte("response body that must be ignored"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	f.sender = &send.HTTPSender{
		Timeout: 2 * time.Second,
		Client: &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
				},
				TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12},
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	return f
}

func msg() send.Message {
	return send.Message{Kind: send.Opened, DeliveryID: uuid.New(), IncidentID: uuid.New(), Title: "API is down", Severity: "major", State: "open",
		MonitorName: "api", Detail: "Confirmed down by quorum. Failing regions: eu (timeout).", At: now, Link: "https://app.example.test/incidents/abc"}
}

func class(err error) (string, bool) {
	var e *send.Error
	if errors.As(err, &e) {
		return e.Class, e.Retryable
	}
	return "", false
}

func TestSlack(t *testing.T) {
	f := newFixture(t)
	cfg := json.RawMessage(`{"webhook_url":"` + slackURL + `"}`)
	m := msg()
	m.Title = "<!channel> *bold* & <http://evil.example|click>"
	m.MonitorName = "<@U123>"
	if err := f.sender.SendSlack(context.Background(), cfg, m); err != nil {
		t.Fatal(err)
	}
	r := f.last(t)
	if r.Path != "/services/T0000/B0000/XXXXXXXXXXXXXXXXXXXX" || r.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("request: %s %v", r.Path, r.Header)
	}
	var body struct{ Text string }
	if err := json.Unmarshal(r.Body, &body); err != nil {
		t.Fatal(err)
	}
	for _, injected := range []string{"<!channel>", "<@U123>", "<http://evil.example|click>"} {
		if strings.Contains(body.Text, injected) {
			t.Errorf("unescaped Slack markup %q in %q", injected, body.Text)
		}
	}
	if !strings.Contains(body.Text, "&lt;!channel&gt;") || !strings.Contains(body.Text, "<https://app.example.test/incidents/abc|Open in Vel>") {
		t.Fatalf("text: %q", body.Text)
	}
}

func TestTelegram(t *testing.T) {
	f := newFixture(t)
	cfg := json.RawMessage(`{"bot_token":"` + goodToken + `","chat_id":"-100123"}`)
	m := msg()
	m.Detail = strings.Repeat("d", 5000)
	if err := f.sender.SendTelegram(context.Background(), cfg, m); err != nil {
		t.Fatal(err)
	}
	r := f.last(t)
	if r.Path != "/bot"+goodToken+"/sendMessage" {
		t.Fatalf("path: %s", r.Path)
	}
	var body struct {
		ChatID string `json:"chat_id"`
		Text   string `json:"text"`
		Parse  string `json:"parse_mode"`
	}
	if err := json.Unmarshal(r.Body, &body); err != nil {
		t.Fatal(err)
	}
	if body.ChatID != "-100123" || body.Parse != "" || len([]rune(body.Text)) > 4096 || !strings.HasPrefix(body.Text, "Incident opened: API is down") {
		t.Fatalf("telegram body: chat=%s parse=%q len=%d", body.ChatID, body.Parse, len([]rune(body.Text)))
	}
}

func TestWebhookPayloadAndSignature(t *testing.T) {
	f := newFixture(t)
	cfg := json.RawMessage(`{"url":"https://hooks.example.test/vel?src=vel","secret":"0123456789abcdef0123"}`)
	m := msg()
	if err := f.sender.SendWebhook(context.Background(), cfg, m, now); err != nil {
		t.Fatal(err)
	}
	r := f.last(t)
	if r.Path != "/vel?src=vel" {
		t.Fatalf("path: %s", r.Path)
	}
	ts := r.Header.Get("X-Vel-Timestamp")
	n, _ := strconv.ParseInt(ts, 10, 64)
	want := "v1=" + send.Sign("0123456789abcdef0123", n, r.Body)
	if r.Header.Get("X-Vel-Signature") != want || n != now.Unix() {
		t.Fatalf("signature header %q, want %q", r.Header.Get("X-Vel-Signature"), want)
	}
	if send.Sign("another-secret-value", n, r.Body) == strings.TrimPrefix(want, "v1=") {
		t.Fatal("signature must depend on the secret")
	}
	if send.Sign("0123456789abcdef0123", n+1, r.Body) == strings.TrimPrefix(want, "v1=") {
		t.Fatal("signature must cover the timestamp (replay protection)")
	}
	if r.Header.Get("X-Vel-Delivery") != m.DeliveryID.String() || r.Header.Get("X-Vel-Event") != "incident.opened" {
		t.Fatalf("headers: %v", r.Header)
	}
	var p send.WebhookPayload
	if err := json.Unmarshal(r.Body, &p); err != nil {
		t.Fatal(err)
	}
	if p.ID != m.DeliveryID || p.Type != "incident.opened" || p.Incident == nil || p.Incident.Title != "API is down" || p.Monitor == nil || p.Monitor.Name != "api" {
		t.Fatalf("payload: %+v", p)
	}
	// Test messages carry no incident.
	tm := send.Message{Kind: send.Test, DeliveryID: uuid.New(), At: now}
	if err := f.sender.SendWebhook(context.Background(), cfg, tm, now); err != nil {
		t.Fatal(err)
	}
	if r := f.last(t); r.Header.Get("X-Vel-Event") != "test" || strings.Contains(string(r.Body), `"incident"`) {
		t.Fatalf("test event: %v %s", r.Header, r.Body)
	}
}

func TestFailureClassificationAndRetryHints(t *testing.T) {
	f := newFixture(t)
	cfg := json.RawMessage(`{"url":"https://hooks.example.test/vel"}`)
	cases := []struct {
		status    int
		class     string
		retryable bool
	}{
		{500, "http_500", true}, {502, "http_502", true}, {503, "http_503", true}, {429, "http_429", true}, {408, "http_408", true},
		{400, "http_400", false}, {401, "http_401", false}, {403, "http_403", false}, {404, "http_404", false}, {410, "http_410", false},
		{301, "redirect", false}, {302, "redirect", false},
	}
	for _, c := range cases {
		f.status.set(c.status)
		err := f.sender.SendWebhook(context.Background(), cfg, msg(), now)
		cl, retry := class(err)
		if cl != c.class || retry != c.retryable {
			t.Errorf("status %d: class=%q retryable=%v err=%v", c.status, cl, retry, err)
		}
	}
	f.status.set(204)
	if err := f.sender.SendWebhook(context.Background(), cfg, msg(), now); err != nil {
		t.Errorf("204 must succeed: %v", err)
	}

	// Slow receivers time out (retryable).
	f.status.set(200)
	f.delay = 500 * time.Millisecond
	f.sender.Timeout = 100 * time.Millisecond
	if cl, retry := class(f.sender.SendWebhook(context.Background(), cfg, msg(), now)); cl != "timeout" || !retry {
		t.Errorf("timeout: %q %v", cl, retry)
	}
}

func TestErrorsNeverLeakSecrets(t *testing.T) {
	f := newFixture(t)
	f.status.set(500)
	tg := json.RawMessage(`{"bot_token":"` + goodToken + `","chat_id":"1"}`)
	err := f.sender.SendTelegram(context.Background(), tg, msg())
	if err == nil || strings.Contains(err.Error(), goodToken) || strings.Contains(err.Error(), "bot") {
		t.Fatalf("Telegram error leaks the token: %v", err)
	}
	// A dead server produces a connection error whose raw text would contain the full URL.
	dead := &send.HTTPSender{Timeout: time.Second, Client: &http.Client{Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("dial " + goodToken) },
	}}}
	err = dead.SendTelegram(context.Background(), tg, msg())
	if cl, retry := class(err); cl != "connect" || !retry || strings.Contains(err.Error(), goodToken) {
		t.Fatalf("connection failure: %q %v %v", cl, retry, err)
	}
	slackErr := dead.SendSlack(context.Background(), json.RawMessage(`{"webhook_url":"`+slackURL+`"}`), msg())
	if strings.Contains(slackErr.Error(), "XXXXXXXX") {
		t.Fatalf("Slack error leaks the webhook secret: %v", slackErr)
	}
}

func TestSendersRefuseBlockedDestinationsEvenIfStoredConfigIsTampered(t *testing.T) {
	f := newFixture(t)
	for _, target := range []string{"http://127.0.0.1/hook", "http://169.254.169.254/latest/meta-data/", "http://[::1]/", "https://localhost/", "http://10.0.0.1:8080/"} {
		cfg, _ := json.Marshal(map[string]string{"url": target})
		cl, retry := class(f.sender.SendWebhook(context.Background(), cfg, msg(), now))
		if cl != "blocked" || retry {
			t.Errorf("%s: class=%q retryable=%v", target, cl, retry)
		}
	}
	if f.count() != 0 {
		t.Fatalf("%d requests reached the server", f.count())
	}
	// Garbage configuration is a permanent failure, not a crash.
	if cl, retry := class(f.sender.SendSlack(context.Background(), json.RawMessage(`{"webhook_url":"https://evil.example/x"}`), msg())); cl != "bad_config" || retry {
		t.Errorf("slack bad config: %q %v", cl, retry)
	}
	if cl, _ := class(f.sender.SendTelegram(context.Background(), json.RawMessage(`{`), msg())); cl != "bad_config" {
		t.Errorf("telegram bad config: %q", cl)
	}
}

func TestProductionHTTPSenderUsesTheSSRFSafeDialer(t *testing.T) {
	s := send.NewHTTPSender(safenet.NewDialer())
	cfg := json.RawMessage(`{"url":"https://hooks.example.test/x"}`)
	// With the production dialer a name that does not resolve fails as a (retryable) DNS problem, never a crash.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.SendWebhook(ctx, cfg, msg(), now); err == nil {
		t.Fatal("unresolvable host unexpectedly succeeded")
	}
}
