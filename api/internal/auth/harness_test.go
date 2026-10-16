package auth_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/dbtest"
	"github.com/vel-app/vel/api/internal/envelope"
)

const (
	testOrigin = "https://app.example.test"
	testRPID   = "app.example.test"
	goodPass   = "correct horse battery 91"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type harness struct {
	t         *testing.T
	env       *dbtest.Env
	svc       *auth.Service
	srv       *auth.Server
	handler   http.Handler
	clock     *fakeClock
	logs      *syncBuf
	secrets   []string
	ipCounter atomic.Int32
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	env := dbtest.New(t)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	ring, err := envelope.NewKeyring("k1", map[string][]byte{"k1": key})
	if err != nil {
		t.Fatal(err)
	}
	csrfKey := make([]byte, 32)
	_, _ = rand.Read(csrfKey)

	// Start slightly in the past of "real" time so DB-side now() defaults never look newer than the fake clock.
	clock := &fakeClock{t: time.Now().UTC().Truncate(time.Second)}
	cfg := auth.DefaultConfig()
	cfg.BaseOrigin, cfg.RPID, cfg.CSRFKey = testOrigin, testRPID, csrfKey
	cfg.Argon = auth.Params{MemoryKiB: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}
	cfg.RecoveryArgon = cfg.Argon
	cfg.Now = clock.Now

	logs := &syncBuf{}
	log := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	svc, err := auth.NewService(cfg, env.API, ring, log)
	if err != nil {
		t.Fatal(err)
	}
	srv := auth.NewServer(svc, log)
	h := &harness{t: t, env: env, svc: svc, srv: srv, handler: srv.Handler(), clock: clock, logs: logs}
	t.Cleanup(func() {
		out := logs.String()
		for _, s := range h.secrets {
			if s != "" && strings.Contains(out, s) {
				t.Errorf("a secret value leaked into logs: %.6s…", s)
			}
		}
	})
	return h
}

// sensitive registers values that must never appear in logs.
func (h *harness) sensitive(vals ...string) { h.secrets = append(h.secrets, vals...) }

type client struct {
	h      *harness
	ip     string
	cookie string
	csrf   string
}

func (h *harness) newClient() *client {
	return &client{h: h, ip: fmt.Sprintf("192.0.2.%d:40000", h.ipCounter.Add(1)%250+1)}
}

type resp struct {
	code    int
	body    []byte
	header  http.Header
	cookies []*http.Cookie
}

func (r *resp) json() map[string]any {
	var m map[string]any
	_ = json.Unmarshal(r.body, &m)
	return m
}

func (r *resp) str(path ...string) string {
	var cur any = r.json()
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

func (r *resp) errCode() string { return r.str("error", "code") }

type opt func(*http.Request)

func header(k, v string) opt { return func(r *http.Request) { r.Header.Set(k, v) } }
func noHeader(k string) opt  { return func(r *http.Request) { r.Header.Del(k) } }

func (c *client) do(method, path string, body any, opts ...opt) *resp {
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case []byte:
		rd = bytes.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rd)
	req.RemoteAddr = c.ip
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", testOrigin)
	}
	if c.cookie != "" {
		req.AddCookie(&http.Cookie{Name: "__Host-vel_sid", Value: c.cookie})
	}
	if c.csrf != "" && method != http.MethodGet {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	for _, o := range opts {
		o(req)
	}
	rec := httptest.NewRecorder()
	c.h.handler.ServeHTTP(rec, req)
	res := rec.Result()
	defer func() { _ = res.Body.Close() }()
	out := &resp{code: res.StatusCode, header: res.Header, cookies: res.Cookies()}
	out.body = rec.Body.Bytes()
	return out
}

// adopt stores the session cookie and CSRF token from a login-style response.
func (c *client) adopt(r *resp) {
	c.h.t.Helper()
	for _, ck := range r.cookies {
		if ck.Name == "__Host-vel_sid" {
			c.cookie = ck.Value
			if ck.MaxAge < 0 {
				c.cookie = ""
			}
		}
	}
	if tok := r.str("csrf_token"); tok != "" {
		c.csrf = tok
	}
	c.h.sensitive(c.cookie, c.csrf)
}

func (h *harness) register(email, password, team string) (*client, *resp) {
	h.t.Helper()
	c := h.newClient()
	h.sensitive(password)
	r := c.do("POST", "/v1/auth/register", map[string]string{"email": email, "password": password, "team_name": team})
	if r.code == http.StatusCreated {
		c.adopt(r)
	}
	return c, r
}

func (h *harness) mustRegister(email, team string) *client {
	h.t.Helper()
	c, r := h.register(email, goodPass, team)
	if r.code != http.StatusCreated {
		h.t.Fatalf("register %s: %d %s", email, r.code, r.body)
	}
	return c
}

type ids struct{ user, tenant uuid.UUID }

func (c *client) ids() ids {
	c.h.t.Helper()
	r := c.do("GET", "/v1/me", nil)
	if r.code != 200 {
		c.h.t.Fatalf("me: %d %s", r.code, r.body)
	}
	m := r.json()
	u, _ := uuid.Parse(fmt.Sprint(m["user_id"]))
	tn, _ := uuid.Parse(fmt.Sprint(m["tenant_id"]))
	return ids{u, tn}
}

func decodeSecret(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(s))
	if err != nil {
		t.Fatalf("bad TOTP secret %q: %v", s, err)
	}
	return b
}

func mustUnmarshal(t *testing.T, b []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
}
