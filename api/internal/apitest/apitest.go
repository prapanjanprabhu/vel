// Package apitest builds the complete API (auth, monitors, incidents, maintenance, heartbeats) on a throwaway
// database with an injectable clock, for end-to-end tests. It is imported only from _test.go files.
package apitest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/alerting"
	"github.com/vel-app/vel/api/internal/alerting/send"
	"github.com/vel-app/vel/api/internal/audit"
	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/billing"
	"github.com/vel-app/vel/api/internal/envelope"
	"github.com/vel-app/vel/api/internal/escalation"
	"github.com/vel-app/vel/api/internal/heartbeat"
	"github.com/vel-app/vel/api/internal/httpapi"
	"github.com/vel-app/vel/api/internal/incidents"
	"github.com/vel-app/vel/api/internal/insights"
	"github.com/vel-app/vel/api/internal/jobs"
	"github.com/vel-app/vel/api/internal/links"
	"github.com/vel-app/vel/api/internal/maintenance"
	"github.com/vel-app/vel/api/internal/monitors"
	"github.com/vel-app/vel/api/internal/oncall"
	"github.com/vel-app/vel/api/internal/postmortem"
	"github.com/vel-app/vel/api/internal/security"
	"github.com/vel-app/vel/api/internal/statuspages"
	"github.com/vel-app/vel/api/internal/synthetic"
	"github.com/vel-app/vel/api/internal/tenantlife"
	"github.com/vel-app/vel/migrations/dbtest"
)

// Origin is the configured browser origin.
const Origin = "https://app.example.test"

// Password satisfies the password policy.
const Password = "a perfectly fine passphrase 7"

// Clock is a manually advanced clock shared by all services.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// Now implements the time source.
func (c *Clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

// Advance moves time forward.
func (c *Clock) Advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// Harness is a running API plus handles to its internals.
type Harness struct {
	T         *testing.T
	Env       *dbtest.Env
	Handler   http.Handler
	Clock     *Clock
	Heartbeat *heartbeat.Store
	Processor *incidents.Processor
	Incidents *incidents.Service // system-capable service used by tests that act without a user
	Jobs      *jobs.Store
	Maint     *maintenance.Service
	Alerting  *alerting.Service
	Dispatch  *alerting.Dispatcher
	Sender    *FakeSender
	Engine    *escalation.Engine
	Links     *links.Service
	Ring      *envelope.Keyring
	Keys      map[string][]byte // the raw key material behind Ring (tests of key rotation only)
	DNS       *FakeResolver
	Batcher   *audit.Batcher // hourly audit batches (system role), no calendar by default
	Security  *security.Service
	Scanner   *security.Scanner
	Digester  *security.Digester
	Prober    *FakeProber
	Browser   *synthetic.Queue
	Billing   *billing.Processor
	Purger    *tenantlife.Purger
	Sessions  *FakeSessions
	n         atomic.Int32
}

// FakeResolver answers TXT lookups from a table, so tests can publish and remove DNS proofs.
type FakeResolver struct {
	mu      sync.Mutex
	records map[string][]string
	Err     error // returned for every lookup when set (simulates a DNS outage)
}

// Set publishes TXT values for a name; no values removes the name (NXDOMAIN).
func (f *FakeResolver) Set(name string, values ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.records == nil {
		f.records = map[string][]string{}
	}
	if len(values) == 0 {
		delete(f.records, name)
		return
	}
	f.records[name] = values
}

// LookupTXT implements statuspages.TXTResolver.
func (f *FakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Err != nil {
		return nil, f.Err
	}
	if v, ok := f.records[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// SentMessage is one call to the fake sender.
type SentMessage struct {
	Kind   string
	Config json.RawMessage
	Msg    send.Message
}

// FakeSender records deliveries instead of sending them and can be scripted to fail.
type FakeSender struct {
	mu     sync.Mutex
	sent   []SentMessage
	Script func(kind string, cfg json.RawMessage, m send.Message) error
}

// Send implements send.Deliverer.
func (f *FakeSender) Send(_ context.Context, kind string, cfg json.RawMessage, m send.Message) error {
	f.mu.Lock()
	f.sent = append(f.sent, SentMessage{Kind: kind, Config: cfg, Msg: m})
	script := f.Script
	f.mu.Unlock()
	if script != nil {
		return script(kind, cfg, m)
	}
	return nil
}

// Sent returns a copy of everything sent so far.
func (f *FakeSender) Sent() []SentMessage {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]SentMessage(nil), f.sent...)
}

// Reset forgets recorded messages.
func (f *FakeSender) Reset() { f.mu.Lock(); f.sent = nil; f.mu.Unlock() }

// New creates the harness.
func New(t *testing.T) *Harness {
	t.Helper()
	env := dbtest.New(t)
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	ring, err := envelope.NewKeyring("k1", map[string][]byte{"k1": k})
	if err != nil {
		t.Fatal(err)
	}
	csrf := make([]byte, 32)
	_, _ = rand.Read(csrf)
	clock := &Clock{t: time.Now().UTC().Truncate(time.Second)}

	cfg := auth.DefaultConfig()
	cfg.BaseOrigin, cfg.RPID, cfg.CSRFKey = Origin, "app.example.test", csrf
	cfg.Argon = auth.Params{MemoryKiB: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}
	cfg.RecoveryArgon = cfg.Argon
	cfg.Now = clock.Now
	log := slog.New(slog.DiscardHandler)
	svc, err := auth.NewService(cfg, env.API, ring, log)
	if err != nil {
		t.Fatal(err)
	}
	srv := auth.NewServer(svc, log)

	hb := heartbeat.NewStore(env.System)
	hb.SetClock(clock.Now)
	proc := incidents.NewProcessor(env.System, log)
	proc.SetClock(clock.Now)
	incSvc := incidents.NewService(env.API)
	incSvc.SetClock(clock.Now)
	maint := maintenance.NewService(env.API)
	maint.SetClock(clock.Now)
	js := jobs.NewStore(env.System)
	js.SetClock(clock.Now)
	alertSvc := alerting.NewService(env.API, ring, true)
	alertSvc.SetClock(clock.Now)
	fake := &FakeSender{}
	disp := alerting.NewDispatcher(env.System, ring, fake, Origin, log)
	disp.SetClock(clock.Now)

	sysIncidents := incidents.NewService(env.System)
	sysIncidents.SetClock(clock.Now)
	linkKey := make([]byte, 32)
	_, _ = rand.Read(linkKey)
	signer, err := links.NewSigner(linkKey)
	if err != nil {
		t.Fatal(err)
	}
	linkSvc := links.NewService(env.System, signer, sysIncidents)
	linkSvc.SetClock(clock.Now)
	disp.SetLinks(linkSvc)
	engine := escalation.NewEngine(env.System, log)
	engine.SetClock(clock.Now)
	oncallSvc := oncall.NewService(env.API)
	oncallSvc.SetClock(clock.Now)
	pmSvc := postmortem.NewService(env.API)
	pmSvc.SetClock(clock.Now)

	dns := &FakeResolver{}
	spSvc := statuspages.NewService(env.API)
	spSvc.SetClock(clock.Now)
	spSvc.SetResolver(dns)
	spSvc.SetReservedHosts("app.example.test", "status.example.test")

	mux := http.NewServeMux()
	srv.Routes(mux)
	monitors.NewHandler(monitors.NewService(env.API, nil), srv).Routes(mux)
	incidents.NewHandler(incSvc, srv).Routes(mux)
	maintenance.NewHandler(maint, srv).Routes(mux)
	heartbeat.NewHandler(hb, nil, log).Routes(mux)
	alerting.NewHandler(alertSvc, srv).Routes(mux)
	oncall.NewHandler(oncallSvc, srv).Routes(mux)
	escalation.NewHandler(escalation.NewService(env.API), srv).Routes(mux)
	postmortem.NewHandler(pmSvc, srv).Routes(mux)
	links.NewHandler(linkSvc, nil, log).Routes(mux)
	statuspages.NewHandler(spSvc, srv).Routes(mux)
	prober := &FakeProber{}
	secSvc := security.NewService(env.API, prober)
	secSvc.SetClock(clock.Now)
	secSvc.SetReservedHosts("example.test")
	security.NewHandler(secSvc, srv).Routes(mux)
	synSvc := synthetic.NewService(env.API, ring)
	synSvc.SetClock(clock.Now)
	synthetic.NewHandler(synSvc, srv).Routes(mux)
	browser := synthetic.NewQueue(env.System, ring)
	browser.SetClock(clock.Now)
	insSvc := insights.NewService(env.API)
	insSvc.SetClock(clock.Now)
	insights.NewHandler(insSvc, srv).Routes(mux)
	lifeSvc := tenantlife.NewService(env.API, svc.Fresh)
	lifeSvc.SetClock(clock.Now)
	tenantlife.NewHandler(lifeSvc, srv).Routes(mux)
	purger := tenantlife.NewPurger(env.System, log)
	purger.SetClock(clock.Now)
	sessions := &FakeSessions{}
	billSvc := billing.NewService(env.API, sessions, Prices, Origin)
	billSvc.SetClock(clock.Now)
	billing.NewHandler(billSvc, srv).Routes(mux)
	billProc := billing.NewProcessor(env.System, []string{WebhookSecret}, Prices, log)
	billProc.SetClock(clock.Now)
	billing.NewWebhookHandler(billProc, nil, log).Routes(mux)
	scanner := security.NewScanner(env.System, prober, log)
	scanner.SetClock(clock.Now)
	digester := security.NewDigester(env.System, log)
	digester.SetClock(clock.Now)
	batcher := audit.NewBatcher(env.System, log)
	batcher.SetClock(clock.Now)
	audit.NewHandler(audit.NewService(env.API), srv, env.API, nil).Routes(mux)

	return &Harness{T: t, Env: env, Handler: httpapi.Wrap(mux), Clock: clock, Heartbeat: hb, Processor: proc, Incidents: incSvc, Jobs: js, Maint: maint, Alerting: alertSvc, Dispatch: disp, Sender: fake, Engine: engine, Links: linkSvc, Ring: ring, Keys: map[string][]byte{"k1": k}, DNS: dns, Batcher: batcher, Security: secSvc, Scanner: scanner, Digester: digester, Prober: prober, Browser: browser, Billing: billProc, Purger: purger, Sessions: sessions}
}

// Client is an HTTP client bound to one identity.
type Client struct {
	H      *Harness
	IP     string
	Cookie string
	CSRF   string
	Bearer string
}

// Resp is a recorded response.
type Resp struct {
	Code   int
	Body   []byte
	Header http.Header
}

// JSON decodes the body into a map.
func (r *Resp) JSON() map[string]any {
	var m map[string]any
	_ = json.Unmarshal(r.Body, &m)
	return m
}

// Str digs a string out of the JSON body.
func (r *Resp) Str(path ...string) string {
	var cur any = r.JSON()
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[p]
	}
	s, _ := cur.(string)
	return s
}

// ErrCode returns error.code.
func (r *Resp) ErrCode() string { return r.Str("error", "code") }

// NewClient returns an anonymous client with its own source address.
func (h *Harness) NewClient() *Client {
	return &Client{H: h, IP: fmt.Sprintf("192.0.2.%d:1000", h.n.Add(1)%250+1)}
}

// Do performs a request. body may be nil, a string/[]byte (sent verbatim) or any JSON-marshalable value.
func (c *Client) Do(method, path string, body any) *Resp {
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	case []byte:
		rd = bytes.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rd)
	req.RemoteAddr = c.IP
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Origin", Origin)
	}
	switch {
	case c.Bearer != "":
		req.Header.Set("Authorization", "Bearer "+c.Bearer)
	case c.Cookie != "":
		req.AddCookie(&http.Cookie{Name: "__Host-vel_sid", Value: c.Cookie})
		if method != http.MethodGet && method != http.MethodHead {
			req.Header.Set("X-CSRF-Token", c.CSRF)
		}
	}
	rec := httptest.NewRecorder()
	c.H.Handler.ServeHTTP(rec, req)
	return &Resp{Code: rec.Code, Body: rec.Body.Bytes(), Header: rec.Header()}
}

// User registers a new account (a new team) and returns a signed-in client.
func (h *Harness) User(email, team string) *Client {
	h.T.Helper()
	c := h.NewClient()
	raw, _ := json.Marshal(map[string]string{"email": email, "password": Password, "team_name": team})
	req := httptest.NewRequest("POST", "/v1/auth/register", bytes.NewReader(raw))
	req.RemoteAddr = c.IP
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", Origin)
	rec := httptest.NewRecorder()
	h.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		h.T.Fatalf("register %s: %d %s", email, rec.Code, rec.Body)
	}
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "__Host-vel_sid" {
			c.Cookie = ck.Value
		}
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	c.CSRF, _ = body["csrf_token"].(string)
	return c
}

// IDs returns the user and active tenant of a signed-in client.
func (c *Client) IDs() (user, tenant uuid.UUID) {
	c.H.T.Helper()
	m := c.Do("GET", "/v1/me", nil).JSON()
	user, _ = uuid.Parse(fmt.Sprint(m["user_id"]))
	tenant, _ = uuid.Parse(fmt.Sprint(m["tenant_id"]))
	return user, tenant
}

// APIKey mints a key with the given role through the API and returns a client that uses it.
func (h *Harness) APIKey(owner *Client, role string) *Client {
	h.T.Helper()
	r := owner.Do("POST", "/v1/api-keys", map[string]any{"name": role + "-key", "role": role})
	if r.Code != http.StatusCreated {
		h.T.Fatalf("api key %s: %d %s", role, r.Code, r.Body)
	}
	return &Client{H: h, IP: fmt.Sprintf("198.51.100.%d:1000", h.n.Add(1)%250+1), Bearer: r.Str("token")}
}

// Member adds a new user to owner's team with the given role and returns their session client (switched into
// the team).
func (h *Harness) Member(owner *Client, email, role string) *Client {
	h.T.Helper()
	_, tenantID := owner.IDs()
	c := h.User(email, "Personal "+email)
	userID, _ := c.IDs()
	if _, err := h.Env.Admin.Exec(context.Background(), `INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1, $2, $3)`, tenantID, userID, role); err != nil {
		h.T.Fatal(err)
	}
	r := c.Do("POST", "/v1/auth/switch-tenant", map[string]string{"tenant_id": tenantID.String()})
	if r.Code != http.StatusOK {
		h.T.Fatalf("switch tenant: %d %s", r.Code, r.Body)
	}
	for _, ck := range (&http.Response{Header: r.Header}).Cookies() {
		if ck.Name == "__Host-vel_sid" {
			c.Cookie = ck.Value
		}
	}
	c.CSRF = r.Str("csrf_token")
	return c
}

// Login signs an existing user in again (password login) and returns a client with a brand-new, fresh session.
func (h *Harness) Login(email string) *Client {
	h.T.Helper()
	c := h.NewClient()
	raw, _ := json.Marshal(map[string]string{"email": email, "password": Password})
	req := httptest.NewRequest("POST", "/v1/auth/login", bytes.NewReader(raw))
	req.RemoteAddr = c.IP
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", Origin)
	rec := httptest.NewRecorder()
	h.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		h.T.Fatalf("login %s: %d %s", email, rec.Code, rec.Body)
	}
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "__Host-vel_sid" {
			c.Cookie = ck.Value
		}
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	c.CSRF, _ = body["csrf_token"].(string)
	return c
}
