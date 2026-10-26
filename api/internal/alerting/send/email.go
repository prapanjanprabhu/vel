package send

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"

	"github.com/google/uuid"
)

// SMTPConfig is the operator's mail server configuration (never tenant-controlled).
type SMTPConfig struct {
	Addr     string // host:port
	From     string // e.g. "Vel Alerts <alerts@example.com>"
	Username string
	Password string
	// TLS is "starttls" (default, port 587), "tls" (implicit TLS, port 465) or "none". "none" is accepted only for
	// loopback hosts (local development with Mailpit).
	TLS string
	// Domain is used for Message-ID; defaults to the From address' domain.
	Domain string
}

// Validate normalises the operator configuration.
func (c *SMTPConfig) Validate() error {
	host, port, err := net.SplitHostPort(c.Addr)
	if err != nil || host == "" || port == "" {
		return errors.New("smtp: address must be host:port")
	}
	from, err := mail.ParseAddress(c.From)
	if err != nil {
		return errors.New("smtp: from is not a valid address")
	}
	if c.Domain == "" {
		c.Domain = from.Address[strings.LastIndexByte(from.Address, '@')+1:]
	}
	switch c.TLS {
	case "":
		c.TLS = "starttls"
	case "starttls", "tls", "none":
	default:
		return errors.New("smtp: tls must be starttls, tls or none")
	}
	if c.TLS == "none" {
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return errors.New("smtp: tls=none is only allowed for loopback hosts")
		}
	}
	if (c.Username == "") != (c.Password == "") {
		return errors.New("smtp: set both username and password or neither")
	}
	return nil
}

// EmailSender sends through the configured SMTP server.
type EmailSender struct {
	Config  SMTPConfig
	Timeout time.Duration
	Now     func() time.Time
}

// NewEmailSender validates cfg and returns a sender.
func NewEmailSender(cfg SMTPConfig) (*EmailSender, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &EmailSender{Config: cfg, Timeout: 20 * time.Second, Now: time.Now}, nil
}

func subjectFor(m Message) string {
	switch m.Kind {
	case Verification:
		return "Vel: your verification code"
	case Test:
		return "Vel: test notification"
	}
	return "[Vel] " + headline(m) + ": " + clean(m.Title, 150)
}

// Build renders the full RFC 5322 message. Exposed for tests.
func (e *EmailSender) Build(to string, m Message) []byte {
	from, _ := mail.ParseAddress(e.Config.From)
	var b bytes.Buffer
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	h("From", from.String())
	h("To", to)
	h("Subject", mime.QEncoding.Encode("utf-8", subjectFor(m)))
	h("Date", e.Now().UTC().Format(time.RFC1123Z))
	h("Message-ID", "<"+m.DeliveryID.String()+"@"+e.Config.Domain+">")
	h("MIME-Version", "1.0")
	h("Content-Type", `text/plain; charset="utf-8"`)
	h("Content-Transfer-Encoding", "quoted-printable")
	h("Auto-Submitted", "auto-generated")
	h("X-Auto-Response-Suppress", "All")
	h("X-Vel-Delivery", m.DeliveryID.String())
	b.WriteString("\r\n")
	w := quotedprintable.NewWriter(&b)
	_, _ = w.Write([]byte(plainText(m)))
	_ = w.Close()
	return b.Bytes()
}

// SendEmail delivers one message to the (already validated) recipient in raw.
func (e *EmailSender) SendEmail(ctx context.Context, raw json.RawMessage, m Message) error {
	var c emailConfig
	if err := json.Unmarshal(raw, &c); err != nil {
		return fail("bad_config", false)
	}
	addr, err := mail.ParseAddress(c.To)
	if err != nil || addr.Name != "" || strings.ContainsAny(addr.Address, "\r\n") {
		return fail("bad_config", false)
	}
	return e.deliver(ctx, addr.Address, e.Build(addr.Address, m))
}

// SendText sends a plain transactional message (for example a password-reset link) to one validated address.
// The subject and body are used as given, so callers must never put secrets in the subject.
func (e *EmailSender) SendText(ctx context.Context, to, subject, body string) error {
	addr, err := mail.ParseAddress(to)
	if err != nil || addr.Name != "" || strings.ContainsAny(addr.Address, "\r\n") || strings.ContainsAny(subject, "\r\n") {
		return fail("bad_config", false)
	}
	return e.deliver(ctx, addr.Address, e.buildText(addr.Address, subject, body))
}

// buildText renders a plain text message with a random Message-ID.
func (e *EmailSender) buildText(to, subject, body string) []byte {
	from, _ := mail.ParseAddress(e.Config.From)
	var b bytes.Buffer
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	h("From", from.String())
	h("To", to)
	h("Subject", mime.QEncoding.Encode("utf-8", subject))
	h("Date", e.Now().UTC().Format(time.RFC1123Z))
	h("Message-ID", "<"+uuid.NewString()+"@"+e.Config.Domain+">")
	h("MIME-Version", "1.0")
	h("Content-Type", `text/plain; charset="utf-8"`)
	h("Content-Transfer-Encoding", "quoted-printable")
	h("Auto-Submitted", "auto-generated")
	h("X-Auto-Response-Suppress", "All")
	b.WriteString("\r\n")
	w := quotedprintable.NewWriter(&b)
	_, _ = w.Write([]byte(body))
	_ = w.Close()
	return b.Bytes()
}

// deliver sends one prepared message over SMTP (TLS rules as configured; never falls back to plaintext).
func (e *EmailSender) deliver(ctx context.Context, rcpt string, msg []byte) error {
	host, _, _ := net.SplitHostPort(e.Config.Addr)
	ctx, cancel := context.WithTimeout(ctx, e.Timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", e.Config.Addr)
	if err != nil {
		return fail("connect", true)
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if e.Config.TLS == "tls" {
		conn = tls.Client(conn, tlsCfg)
	}
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		return fail("smtp_handshake", true)
	}
	defer func() { _ = cl.Close() }()
	if e.Config.TLS == "starttls" {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return fail("smtp_no_starttls", false) // never fall back to plaintext
		}
		if err := cl.StartTLS(tlsCfg); err != nil {
			return fail("tls", true)
		}
	}
	if e.Config.Username != "" {
		if err := cl.Auth(smtp.PlainAuth("", e.Config.Username, e.Config.Password, host)); err != nil {
			return fail("smtp_auth", false)
		}
	}
	from, _ := mail.ParseAddress(e.Config.From)
	if err := cl.Mail(from.Address); err != nil {
		return fail("smtp_sender_rejected", false)
	}
	if err := cl.Rcpt(rcpt); err != nil {
		return fail("smtp_recipient_rejected", false)
	}
	w, err := cl.Data()
	if err != nil {
		return fail("smtp_data", true)
	}
	if _, err := w.Write(msg); err != nil {
		return fail("smtp_data", true)
	}
	if err := w.Close(); err != nil {
		return fail("smtp_data", true)
	}
	_ = cl.Quit()
	return nil
}

// Dispatch routes a message to the sender for kind.
type Dispatch struct {
	HTTP  *HTTPSender
	Email *EmailSender // nil when e-mail is not configured
	Now   func() time.Time
}

// ErrEmailNotConfigured is returned when an e-mail channel is used on a server without SMTP settings.
var ErrEmailNotConfigured = errors.New("e-mail delivery is not configured on this server")

// Send implements Sender for all kinds.
func (d *Dispatch) Send(ctx context.Context, kind string, cfg json.RawMessage, m Message) error {
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	switch kind {
	case Email:
		if d.Email == nil {
			return fail("email_not_configured", false)
		}
		return d.Email.SendEmail(ctx, cfg, m)
	case Telegram:
		return d.HTTP.SendTelegram(ctx, cfg, m)
	case Slack:
		return d.HTTP.SendSlack(ctx, cfg, m)
	case Webhook:
		return d.HTTP.SendWebhook(ctx, cfg, m, now())
	}
	return fail(fmt.Sprintf("unknown_kind_%s", kind), false)
}
