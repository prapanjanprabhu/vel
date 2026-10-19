// Package send delivers notifications to the four channel kinds: email (SMTP), Telegram, Slack and
// generic webhooks. It owns channel configuration validation, message rendering and the HTTP/SMTP clients.
//
// Security properties:
//   - Every HTTP request to a tenant-controlled destination goes through pkg/safenet (SSRF protection, no
//     redirects, size and time caps).
//   - Errors are reduced to a short class and a retry hint. Raw errors are never propagated because Go's
//     net/http errors embed the request URL, which for Telegram contains the bot token and for Slack the
//     secret webhook path.
//   - All user-influenced text is sanitised for the target format (control characters stripped, Slack
//     metacharacters escaped, email headers encoded) so incident titles cannot inject headers or markup.
package send

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/vel-app/vel/pkg/safenet"
)

// Kinds.
const (
	Email    = "email"
	Telegram = "telegram"
	Slack    = "slack"
	Webhook  = "webhook"
)

// Message kinds.
const (
	Opened       = "opened"
	Acknowledged = "acknowledged"
	Mitigated    = "mitigated"
	Resolved     = "resolved"
	Verification = "verification"
	Test         = "test"

	// SecurityFinding and SecurityDigest are security-watch notifications (not incidents).
	SecurityFinding = "security_finding"
	SecurityDigest  = "security_digest"
)

// Message is what a channel is asked to deliver.
type Message struct {
	Kind        string
	DeliveryID  uuid.UUID
	IncidentID  uuid.UUID
	Title       string
	Severity    string
	State       string
	MonitorName string
	Domain      string // watched domain (security notifications)
	Detail      string
	At          time.Time
	Link        string // dashboard URL for the incident
	AckLink     string // signed single-use acknowledge link (opened notifications)
	ResolveLink string // signed single-use resolve link
	Code        string // verification code (Kind == Verification)
}

// Error is a delivery failure with a stable class and a retry hint.
type Error struct {
	Class     string
	Retryable bool
}

func (e *Error) Error() string { return "delivery failed: " + e.Class }

func fail(class string, retryable bool) error { return &Error{Class: class, Retryable: retryable} }

// Deliverer sends one message to a channel of the given kind using its (decrypted) configuration. Dispatch is
// the production implementation; tests substitute fakes.
type Deliverer interface {
	Send(ctx context.Context, kind string, cfg json.RawMessage, m Message) error
}

// ---- configuration validation ----------------------------------------------------------------

// ErrInvalidConfig marks channel configuration problems that are safe to show to users.
var ErrInvalidConfig = errors.New("invalid channel configuration")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidConfig, fmt.Sprintf(format, a...))
}

type emailConfig struct {
	To string `json:"to"`
}
type telegramConfig struct {
	BotToken string `json:"bot_token"`
	ChatID   string `json:"chat_id"`
}
type slackConfig struct {
	WebhookURL string `json:"webhook_url"`
}
type webhookConfig struct {
	URL    string `json:"url"`
	Secret string `json:"secret,omitempty"`
}

var (
	telegramTokenRe = regexp.MustCompile(`^[0-9]{5,12}:[A-Za-z0-9_-]{30,50}$`)
	telegramChatRe  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)
	slackURLRe      = regexp.MustCompile(`^https://hooks\.slack\.com/(services|workflows)/[A-Za-z0-9/_-]{10,200}$`)
)

func strictDecode(raw json.RawMessage, dst any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return invalid("configuration has missing or unknown fields")
	}
	return nil
}

// Described is the validated, normalised configuration plus a human-readable, non-secret summary.
type Described struct {
	Config  json.RawMessage
	Summary string // e.g. "alice@example.com", "chat 12345", "hooks.slack.com", "hooks.example.com"
}

// Validate checks and normalises a channel configuration. Webhook secrets are generated when absent.
func Validate(kind string, raw json.RawMessage) (Described, error) {
	var out any
	var summary string
	switch kind {
	case Email:
		var c emailConfig
		if err := strictDecode(raw, &c); err != nil {
			return Described{}, err
		}
		addr, err := mail.ParseAddress(strings.TrimSpace(c.To))
		if err != nil || addr.Name != "" || len(addr.Address) > 254 || strings.Count(addr.Address, "@") != 1 {
			return Described{}, invalid("to must be a single e-mail address")
		}
		c.To = strings.ToLower(addr.Address)
		out, summary = c, c.To
	case Telegram:
		var c telegramConfig
		if err := strictDecode(raw, &c); err != nil {
			return Described{}, err
		}
		if !telegramTokenRe.MatchString(c.BotToken) {
			return Described{}, invalid("bot_token is not a valid Telegram bot token")
		}
		if !telegramChatRe.MatchString(c.ChatID) {
			return Described{}, invalid("chat_id must be a numeric chat id or an @channel name")
		}
		out, summary = c, "chat "+c.ChatID
	case Slack:
		var c slackConfig
		if err := strictDecode(raw, &c); err != nil {
			return Described{}, err
		}
		if !slackURLRe.MatchString(c.WebhookURL) {
			return Described{}, invalid("webhook_url must be a Slack incoming-webhook URL (https://hooks.slack.com/services/...)")
		}
		out, summary = c, "hooks.slack.com"
	case Webhook:
		var c webhookConfig
		if err := strictDecode(raw, &c); err != nil {
			return Described{}, err
		}
		t, err := safenet.ParseHTTPTarget(c.URL)
		if err != nil {
			var be *safenet.BlockedError
			if errors.As(err, &be) {
				return Described{}, invalid("url is not allowed (%s)", be.Reason)
			}
			return Described{}, invalid("url must be a valid http(s) URL")
		}
		c.URL = t.URL.String()
		if c.Secret == "" {
			c.Secret = NewSigningSecret()
		}
		if len(c.Secret) < 16 || len(c.Secret) > 200 {
			return Described{}, invalid("secret must be 16-200 characters")
		}
		out, summary = c, t.Host
	default:
		return Described{}, invalid("unknown channel kind %q", kind)
	}
	b, err := json.Marshal(out)
	if err != nil {
		return Described{}, err
	}
	return Described{Config: b, Summary: summary}, nil
}

// Summarize derives the non-secret summary from an already-validated configuration.
func Summarize(kind string, raw json.RawMessage) string {
	d, err := Validate(kind, raw)
	if err != nil {
		return ""
	}
	return d.Summary
}

// ---- text helpers ----------------------------------------------------------------------------

// clean removes control characters (including CR and LF) and caps the length.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max-1]) + "…"
	}
	return s
}

func headline(m Message) string {
	switch m.Kind {
	case Opened:
		return "Incident opened"
	case Acknowledged:
		return "Incident acknowledged"
	case Mitigated:
		return "Incident mitigated"
	case Resolved:
		return "Incident resolved"
	case SecurityFinding:
		return "Security finding"
	case SecurityDigest:
		return "Weekly security digest"
	case Test:
		return "Test notification"
	case Verification:
		return "Verify your Vel notification address"
	}
	return "Notification"
}

// plainText renders the message for text channels (email body, Telegram).
func plainText(m Message) string {
	var b strings.Builder
	if m.Kind == Verification {
		fmt.Fprintf(&b, "Your Vel verification code is: %s\n\nIt expires in 30 minutes. If you did not request it, ignore this message.\n", clean(m.Code, 16))
		return b.String()
	}
	fmt.Fprintf(&b, "%s: %s\n", headline(m), clean(m.Title, 300))
	if m.MonitorName != "" {
		fmt.Fprintf(&b, "Monitor: %s\n", clean(m.MonitorName, 200))
	}
	if m.Domain != "" {
		fmt.Fprintf(&b, "Domain: %s\n", clean(m.Domain, 253))
	}
	if m.Severity != "" {
		fmt.Fprintf(&b, "Severity: %s\n", clean(m.Severity, 20))
	}
	if m.State != "" {
		fmt.Fprintf(&b, "State: %s\n", clean(m.State, 20))
	}
	if !m.At.IsZero() {
		fmt.Fprintf(&b, "Time: %s\n", m.At.UTC().Format(time.RFC3339))
	}
	if m.Detail != "" {
		fmt.Fprintf(&b, "\n%s\n", clean(m.Detail, 1000))
	}
	if m.Link != "" {
		fmt.Fprintf(&b, "\n%s\n", clean(m.Link, 500))
	}
	if m.AckLink != "" {
		fmt.Fprintf(&b, "\nAcknowledge (opens a confirmation page): %s\n", clean(m.AckLink, 500))
	}
	if m.ResolveLink != "" {
		fmt.Fprintf(&b, "Resolve (opens a confirmation page): %s\n", clean(m.ResolveLink, 500))
	}
	return b.String()
}

// ---- HTTP plumbing ---------------------------------------------------------------------------

// HTTPSender holds the SSRF-safe client shared by the HTTP-based kinds.
type HTTPSender struct {
	// Client must be built by safenet.NewHTTPClient. Tests substitute a client that dials a local TLS server.
	Client  *http.Client
	Timeout time.Duration
}

const telegramBase = "https://api.telegram.org"

// NewHTTPSender builds the sender with the given dialer (safenet.NewDialer() in production).
func NewHTTPSender(d *safenet.Dialer) *HTTPSender {
	return &HTTPSender{
		Client:  safenet.NewHTTPClient(safenet.ClientOptions{Dialer: d, MaxRedirects: 0}),
		Timeout: 10 * time.Second,
	}
}

func (s *HTTPSender) post(ctx context.Context, target string, headers map[string]string, body []byte) error {
	// Re-validate on every send: stored configuration is not trusted to still be safe.
	if _, err := safenet.ParseHTTPTarget(target); err != nil {
		return fail("blocked", false)
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(string(body)))
	if err != nil {
		return fail("invalid_request", false)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Vel-Alerts/1.0")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return classifyHTTPError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _, _ = safenet.ReadLimited(resp.Body, 8<<10)
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode >= 500:
		return fail("http_"+strconv.Itoa(resp.StatusCode), true)
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return fail("redirect", false)
	default:
		return fail("http_"+strconv.Itoa(resp.StatusCode), false)
	}
}

func classifyHTTPError(err error) error {
	var be *safenet.BlockedError
	var dns *net.DNSError
	var ne net.Error
	switch {
	case errors.As(err, &be):
		return fail("blocked", false)
	case errors.Is(err, context.DeadlineExceeded):
		return fail("timeout", true)
	case errors.Is(err, context.Canceled):
		return fail("canceled", true)
	case errors.As(err, &dns):
		return fail("dns", true)
	case errors.As(err, &ne) && ne.Timeout():
		return fail("timeout", true)
	case errors.Is(err, safenet.ErrInvalidTarget):
		return fail("blocked", false)
	}
	var ue *url.Error
	if errors.As(err, &ue) && (strings.Contains(ue.Error(), "tls:") || strings.Contains(ue.Error(), "x509:")) {
		return fail("tls", true)
	}
	return fail("connect", true)
}

// SendTelegram posts a message through the Bot API.
func (s *HTTPSender) SendTelegram(ctx context.Context, raw json.RawMessage, m Message) error {
	var c telegramConfig
	if err := json.Unmarshal(raw, &c); err != nil || !telegramTokenRe.MatchString(c.BotToken) {
		return fail("bad_config", false)
	}
	text := plainText(m)
	if r := []rune(text); len(r) > 3900 {
		text = string(r[:3899]) + "…"
	}
	body, _ := json.Marshal(map[string]any{"chat_id": c.ChatID, "text": text, "disable_web_page_preview": true})
	return s.post(ctx, telegramBase+"/bot"+c.BotToken+"/sendMessage", nil, body)
}

var slackEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// SendSlack posts to an incoming webhook.
func (s *HTTPSender) SendSlack(ctx context.Context, raw json.RawMessage, m Message) error {
	var c slackConfig
	if err := json.Unmarshal(raw, &c); err != nil || !slackURLRe.MatchString(c.WebhookURL) {
		return fail("bad_config", false)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "*%s*: %s", headline(m), slackEscaper.Replace(clean(m.Title, 300)))
	if m.Severity != "" {
		fmt.Fprintf(&b, " (%s)", slackEscaper.Replace(clean(m.Severity, 20)))
	}
	if m.MonitorName != "" {
		fmt.Fprintf(&b, "\nMonitor: %s", slackEscaper.Replace(clean(m.MonitorName, 200)))
	}
	if m.Domain != "" {
		fmt.Fprintf(&b, "\nDomain: %s", slackEscaper.Replace(clean(m.Domain, 253)))
	}
	if m.Detail != "" {
		fmt.Fprintf(&b, "\n%s", slackEscaper.Replace(clean(m.Detail, 1000)))
	}
	if m.Link != "" {
		fmt.Fprintf(&b, "\n<%s|Open in Vel>", strings.NewReplacer("|", "%7C", ">", "%3E", "<", "%3C").Replace(clean(m.Link, 500)))
	}
	linkEscaper := strings.NewReplacer("|", "%7C", ">", "%3E", "<", "%3C")
	if m.AckLink != "" {
		fmt.Fprintf(&b, "\n<%s|Acknowledge>", linkEscaper.Replace(clean(m.AckLink, 500)))
	}
	if m.ResolveLink != "" {
		fmt.Fprintf(&b, " · <%s|Resolve>", linkEscaper.Replace(clean(m.ResolveLink, 500)))
	}
	body, _ := json.Marshal(map[string]any{"text": b.String()})
	return s.post(ctx, c.WebhookURL, nil, body)
}

// NewSigningSecret returns a random webhook signing secret ("whsec_" + 43 base64url characters).
func NewSigningSecret() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	return "whsec_" + base64.RawURLEncoding.EncodeToString(raw)
}

// Sign computes the webhook signature: hex(HMAC-SHA256(secret, timestamp + "." + body)).
func Sign(secret string, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// WebhookPayload is the JSON body sent to webhooks.
type WebhookPayload struct {
	ID        uuid.UUID        `json:"id"`
	Type      string           `json:"type"`
	CreatedAt time.Time        `json:"created_at"`
	Incident  *WebhookIncident `json:"incident,omitempty"`
	Monitor   *WebhookMonitor  `json:"monitor,omitempty"`
	Security  *WebhookSecurity `json:"security,omitempty"`
	Detail    string           `json:"detail,omitempty"`
	Link      string           `json:"link,omitempty"`
	// AcknowledgeURL and ResolveURL are single-use, expiring links. Opening them shows a confirmation page;
	// automation should not GET them speculatively.
	AcknowledgeURL string `json:"acknowledge_url,omitempty"`
	ResolveURL     string `json:"resolve_url,omitempty"`
}

// WebhookIncident describes the incident.
type WebhookIncident struct {
	ID       uuid.UUID `json:"id"`
	Title    string    `json:"title"`
	Severity string    `json:"severity"`
	State    string    `json:"state"`
}

// WebhookSecurity describes a security finding or digest.
type WebhookSecurity struct {
	Domain   string `json:"domain,omitempty"`
	Title    string `json:"title"`
	Severity string `json:"severity,omitempty"`
}

// WebhookMonitor describes the monitor.
type WebhookMonitor struct {
	Name string `json:"name"`
}

// SendWebhook posts a signed JSON payload.
func (s *HTTPSender) SendWebhook(ctx context.Context, raw json.RawMessage, m Message, now time.Time) error {
	var c webhookConfig
	if err := json.Unmarshal(raw, &c); err != nil {
		return fail("bad_config", false)
	}
	p := WebhookPayload{ID: m.DeliveryID, Type: "incident." + m.Kind, CreatedAt: m.At, Detail: clean(m.Detail, 1000), Link: m.Link,
		AcknowledgeURL: m.AckLink, ResolveURL: m.ResolveLink}
	switch m.Kind {
	case Test:
		p.Type = "test"
	case SecurityFinding:
		p.Type = "security.finding"
	case SecurityDigest:
		p.Type = "security.digest"
	}
	if m.Kind == SecurityFinding || m.Kind == SecurityDigest {
		p.Security = &WebhookSecurity{Domain: clean(m.Domain, 253), Title: clean(m.Title, 300), Severity: m.Severity}
	}
	if m.IncidentID != uuid.Nil {
		p.Incident = &WebhookIncident{ID: m.IncidentID, Title: clean(m.Title, 300), Severity: m.Severity, State: m.State}
	}
	if m.MonitorName != "" {
		p.Monitor = &WebhookMonitor{Name: clean(m.MonitorName, 200)}
	}
	body, err := json.Marshal(p)
	if err != nil {
		return fail("internal", false)
	}
	ts := now.Unix()
	headers := map[string]string{
		"X-Vel-Event":     p.Type,
		"X-Vel-Delivery":  m.DeliveryID.String(),
		"X-Vel-Timestamp": strconv.FormatInt(ts, 10),
	}
	if c.Secret != "" {
		headers["X-Vel-Signature"] = "v1=" + Sign(c.Secret, ts, body)
	}
	return s.post(ctx, c.URL, headers, body)
}
