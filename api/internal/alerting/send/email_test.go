package send_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/alerting/send"
)

// fakeSMTP is a tiny SMTP server for tests (plaintext, optional AUTH PLAIN, optional STARTTLS advertisement).
type fakeSMTP struct {
	ln          net.Listener
	mu          sync.Mutex
	from, rcpt  []string
	data        []string
	authUser    string
	authPass    string
	advertiseTL bool
	rejectRcpt  bool
}

func newFakeSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSMTP{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *fakeSMTP) addr() string { return s.ln.Addr().String() }

func (s *fakeSMTP) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	w := func(line string) { _, _ = io.WriteString(c, line+"\r\n") }
	w("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			w("250-fake")
			if s.advertiseTL {
				w("250-STARTTLS")
			}
			if s.authUser != "" {
				w("250-AUTH PLAIN")
			}
			w("250 8BITMIME")
		case strings.HasPrefix(cmd, "AUTH PLAIN"):
			parts := strings.Fields(strings.TrimSpace(line))
			raw, _ := base64.StdEncoding.DecodeString(parts[len(parts)-1])
			if string(raw) == "\x00"+s.authUser+"\x00"+s.authPass {
				w("235 ok")
			} else {
				w("535 authentication failed")
			}
		case strings.HasPrefix(cmd, "MAIL FROM"):
			s.mu.Lock()
			s.from = append(s.from, strings.TrimSpace(line))
			s.mu.Unlock()
			w("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO"):
			if s.rejectRcpt {
				w("550 no such user")
				continue
			}
			s.mu.Lock()
			s.rcpt = append(s.rcpt, strings.TrimSpace(line))
			s.mu.Unlock()
			w("250 ok")
		case cmd == "DATA":
			w("354 go ahead")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.mu.Lock()
			s.data = append(s.data, b.String())
			s.mu.Unlock()
			w("250 queued")
		case cmd == "QUIT":
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

func (s *fakeSMTP) messages() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.data...)
}

func emailSender(t *testing.T, s *fakeSMTP, user, pass string) *send.EmailSender {
	t.Helper()
	e, err := send.NewEmailSender(send.SMTPConfig{Addr: s.addr(), From: "Vel Alerts <alerts@vel.example.test>", TLS: "none", Username: user, Password: pass})
	if err != nil {
		t.Fatal(err)
	}
	e.Now = func() time.Time { return now }
	return e
}

func TestSMTPConfigValidation(t *testing.T) {
	ok := []send.SMTPConfig{
		{Addr: "smtp.example.com:587", From: "a@example.com"},
		{Addr: "smtp.example.com:465", From: "A <a@example.com>", TLS: "tls", Username: "u", Password: "p"},
		{Addr: "127.0.0.1:1025", From: "a@example.com", TLS: "none"},
		{Addr: "localhost:1025", From: "a@example.com", TLS: "none"},
	}
	for _, c := range ok {
		if _, err := send.NewEmailSender(c); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	bad := []send.SMTPConfig{
		{Addr: "smtp.example.com", From: "a@example.com"},
		{Addr: ":25", From: "a@example.com"},
		{Addr: "smtp.example.com:587", From: "not an address"},
		{Addr: "smtp.example.com:587", From: "a@example.com", TLS: "none"},   // plaintext to a remote host
		{Addr: "10.0.0.5:25", From: "a@example.com", TLS: "none"},            // private is not loopback
		{Addr: "smtp.example.com:587", From: "a@example.com", TLS: "ssl"},    // unknown mode
		{Addr: "smtp.example.com:587", From: "a@example.com", Username: "u"}, // half credentials
		{Addr: "smtp.example.com:587", From: "a@example.com", Password: "p"},
	}
	for _, c := range bad {
		if _, err := send.NewEmailSender(c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

func TestEmailDeliveryContentAndEncoding(t *testing.T) {
	srv := newFakeSMTP(t)
	e := emailSender(t, srv, "", "")
	m := msg()
	m.Title = "Checkout — ünïcode ✓ down"
	if err := e.SendEmail(context.Background(), json.RawMessage(`{"to":"oncall@example.com"}`), m); err != nil {
		t.Fatal(err)
	}
	msgs := srv.messages()
	if len(msgs) != 1 {
		t.Fatalf("messages: %d", len(msgs))
	}
	if len(srv.from) != 1 || !strings.Contains(srv.from[0], "<alerts@vel.example.test>") || len(srv.rcpt) != 1 || !strings.Contains(srv.rcpt[0], "<oncall@example.com>") {
		t.Fatalf("envelope: %v %v", srv.from, srv.rcpt)
	}
	parsed, err := mail.ReadMessage(strings.NewReader(msgs[0]))
	if err != nil {
		t.Fatalf("not a valid RFC 5322 message: %v", err)
	}
	dec := new(mime.WordDecoder)
	subject, err := dec.DecodeHeader(parsed.Header.Get("Subject"))
	if err != nil || subject != "[Vel] Incident opened: Checkout — ünïcode ✓ down" {
		t.Fatalf("subject: %q %v", subject, err)
	}
	for k, v := range map[string]string{
		"To": "oncall@example.com", "Auto-Submitted": "auto-generated", "X-Vel-Delivery": m.DeliveryID.String(),
		"Message-Id": "<" + m.DeliveryID.String() + "@vel.example.test>", "Mime-Version": "1.0", "Content-Transfer-Encoding": "quoted-printable",
	} {
		if parsed.Header.Get(k) != v {
			t.Errorf("header %s = %q, want %q", k, parsed.Header.Get(k), v)
		}
	}
	body, _ := io.ReadAll(quotedprintable.NewReader(parsed.Body))
	for _, want := range []string{"Incident opened: Checkout — ünïcode ✓ down", "Monitor: api", "Severity: major", "https://app.example.test/incidents/abc"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
}

func TestEmailHeaderInjectionIsImpossible(t *testing.T) {
	srv := newFakeSMTP(t)
	e := emailSender(t, srv, "", "")
	m := msg()
	m.Title = "down\r\nBcc: evil@example.com\r\nX-Injected: yes"
	m.MonitorName = "api\nSubject: pwned"
	if err := e.SendEmail(context.Background(), json.RawMessage(`{"to":"oncall@example.com"}`), m); err != nil {
		t.Fatal(err)
	}
	parsed, err := mail.ReadMessage(strings.NewReader(srv.messages()[0]))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"Bcc", "X-Injected", "Cc"} {
		if parsed.Header.Get(h) != "" {
			t.Errorf("injected header %s present", h)
		}
	}
	if got := len(parsed.Header["Subject"]); got != 1 {
		t.Errorf("%d Subject headers", got)
	}
	if len(srv.rcpt) != 1 {
		t.Errorf("injected recipient accepted: %v", srv.rcpt)
	}
	// A tampered stored recipient is refused before any network I/O.
	if cl, retry := class(e.SendEmail(context.Background(), json.RawMessage(`{"to":"a@example.com\r\nRCPT TO:<x@example.com>"}`), msg())); cl != "bad_config" || retry {
		t.Errorf("tampered recipient: %q %v", cl, retry)
	}
	if len(srv.messages()) != 1 {
		t.Error("tampered recipient produced a message")
	}
}

func TestEmailVerificationMessage(t *testing.T) {
	srv := newFakeSMTP(t)
	e := emailSender(t, srv, "", "")
	m := send.Message{Kind: send.Verification, DeliveryID: uuid.New(), Code: "482913", At: now}
	if err := e.SendEmail(context.Background(), json.RawMessage(`{"to":"new@example.com"}`), m); err != nil {
		t.Fatal(err)
	}
	parsed, _ := mail.ReadMessage(strings.NewReader(srv.messages()[0]))
	body, _ := io.ReadAll(quotedprintable.NewReader(parsed.Body))
	if !strings.Contains(string(body), "482913") || !strings.Contains(parsed.Header.Get("Subject"), "verification") {
		t.Fatalf("verification mail: %s / %s", parsed.Header.Get("Subject"), body)
	}
}

func TestEmailFailureModes(t *testing.T) {
	// Authentication succeeds and fails.
	srv := newFakeSMTP(t)
	srv.authUser, srv.authPass = "user", "s3cret"
	if err := emailSender(t, srv, "user", "s3cret").SendEmail(context.Background(), json.RawMessage(`{"to":"a@example.com"}`), msg()); err != nil {
		t.Fatalf("valid auth: %v", err)
	}
	if cl, retry := class(emailSender(t, srv, "user", "wrong").SendEmail(context.Background(), json.RawMessage(`{"to":"a@example.com"}`), msg())); cl != "smtp_auth" || retry {
		t.Errorf("bad auth: %q %v", cl, retry)
	}
	// Recipient rejected: permanent.
	rej := newFakeSMTP(t)
	rej.rejectRcpt = true
	if cl, retry := class(emailSender(t, rej, "", "").SendEmail(context.Background(), json.RawMessage(`{"to":"a@example.com"}`), msg())); cl != "smtp_recipient_rejected" || retry {
		t.Errorf("rejected recipient: %q %v", cl, retry)
	}
	// STARTTLS required but not offered: refuse instead of falling back to plaintext.
	plain := newFakeSMTP(t)
	e, _ := send.NewEmailSender(send.SMTPConfig{Addr: plain.addr(), From: "a@example.com", TLS: "starttls"})
	if cl, retry := class(e.SendEmail(context.Background(), json.RawMessage(`{"to":"a@example.com"}`), msg())); cl != "smtp_no_starttls" || retry {
		t.Errorf("no STARTTLS: %q %v", cl, retry)
	}
	if len(plain.messages()) != 0 {
		t.Error("a message was sent without TLS")
	}
	// Server down: retryable.
	down, _ := send.NewEmailSender(send.SMTPConfig{Addr: "127.0.0.1:1", From: "a@example.com", TLS: "none"})
	if cl, retry := class(down.SendEmail(context.Background(), json.RawMessage(`{"to":"a@example.com"}`), msg())); cl != "connect" || !retry {
		t.Errorf("connection refused: %q %v", cl, retry)
	}
}

func TestDispatchRoutesByKindAndHandlesUnconfiguredEmail(t *testing.T) {
	d := &send.Dispatch{HTTP: send.NewHTTPSender(nil), Now: func() time.Time { return now }}
	if cl, retry := class(d.Send(context.Background(), send.Email, json.RawMessage(`{"to":"a@example.com"}`), msg())); cl != "email_not_configured" || retry {
		t.Errorf("unconfigured email: %q %v", cl, retry)
	}
	if cl, retry := class(d.Send(context.Background(), "pigeon", json.RawMessage(`{}`), msg())); !strings.HasPrefix(cl, "unknown_kind") || retry {
		t.Errorf("unknown kind: %q %v", cl, retry)
	}
	_ = fmt.Sprint
}
