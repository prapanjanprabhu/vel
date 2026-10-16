package checks

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"time"

	"github.com/vel-app/vel/pkg/safenet"
)

// Result is the outcome of one check execution.
type Result struct {
	OK           bool       `json:"ok"`
	StatusCode   int        `json:"status_code,omitempty"`
	LatencyMS    int        `json:"latency_ms"`
	TTFBMS       int        `json:"ttfb_ms,omitempty"`
	ErrorClass   string     `json:"error_class,omitempty"` // short, stable enum (see classify)
	CertNotAfter *time.Time `json:"cert_not_after,omitempty"`
	Bytes        int64      `json:"bytes,omitempty"`
	Detail       string     `json:"detail,omitempty"` // <= 200 chars, safe to show to the tenant
}

// Runner executes checks.
type Runner struct {
	Dialer    *safenet.Dialer
	UserAgent string
	Now       func() time.Time
	// UnsafeTestRoots replaces the system trust store; tests only (Semgrep forbids it in non-test code).
	UnsafeTestRoots *x509.CertPool
}

// NewRunner returns a production runner.
func NewRunner() *Runner {
	return &Runner{Dialer: safenet.NewDialer(), UserAgent: "Vel-Monitor/1.0 (+https://vel.example/monitoring)", Now: time.Now}
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func ms(d time.Duration) int { return int(d / time.Millisecond) }

func truncate(s string) string {
	if len(s) > 200 {
		return s[:200]
	}
	return s
}

// Run executes one check. It always returns, within about timeout, and never panics on hostile responses.
func (r *Runner) Run(ctx context.Context, typ Type, target string, cfg Config, timeout time.Duration) (res Result) {
	timeout = ClampTimeout(timeout)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := r.now()
	defer func() {
		if p := recover(); p != nil {
			res = Result{OK: false, ErrorClass: "internal", Detail: "check failed unexpectedly"}
		}
		res.LatencyMS = ms(r.now().Sub(start))
	}()

	// Re-validate: the worker does not trust stored data.
	norm, ncfg, _, err := Normalize(typ, target, mustJSON(cfg))
	if err != nil {
		return Result{ErrorClass: "invalid", Detail: truncate(err.Error())}
	}
	switch typ {
	case HTTP, Keyword:
		return r.runHTTP(ctx, typ, norm, ncfg)
	case SSL:
		return r.runSSL(ctx, norm, ncfg)
	case TCP:
		return r.runTCP(ctx, norm)
	}
	return Result{ErrorClass: "invalid", Detail: "unsupported type"}
}

func (r *Runner) runHTTP(ctx context.Context, typ Type, target string, cfg Config) Result {
	client := safenet.NewHTTPClient(safenet.ClientOptions{Dialer: r.Dialer, MaxRedirects: *cfg.MaxRedirects})
	method := http.MethodGet
	if typ == HTTP && cfg.Method == "HEAD" {
		method = http.MethodHead
	}
	var ttfbAt time.Time
	trace := &httptrace.ClientTrace{GotFirstResponseByte: func() { ttfbAt = r.now() }}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), method, target, nil)
	if err != nil {
		return Result{ErrorClass: "invalid", Detail: "could not build request"}
	}
	req.Header.Set("User-Agent", r.UserAgent)
	req.Header.Set("Accept", "*/*")

	start := r.now()
	resp, err := client.Do(req)
	if err != nil {
		class, detail, notAfter := classify(err)
		return Result{ErrorClass: class, Detail: detail, CertNotAfter: notAfter}
	}
	defer func() { _ = resp.Body.Close() }()
	res := Result{StatusCode: resp.StatusCode}
	if !ttfbAt.IsZero() {
		res.TTFBMS = ms(ttfbAt.Sub(start))
	}
	if resp.StatusCode < cfg.StatusMin || resp.StatusCode > cfg.StatusMax {
		res.ErrorClass, res.Detail = "status", truncate("unexpected HTTP status "+strconv.Itoa(resp.StatusCode))
		return res
	}
	if typ != Keyword {
		res.OK = true
		return res
	}

	body, truncated, err := safenet.ReadLimited(resp.Body, cfg.MaxBodyBytes)
	res.Bytes = int64(len(body))
	if err != nil {
		class, detail, _ := classify(err)
		res.ErrorClass, res.Detail = class, detail
		return res
	}
	found := containsKeyword(body, cfg.Keyword, cfg.CaseSensitive)
	switch {
	case cfg.KeywordAbsent && found:
		res.ErrorClass, res.Detail = "keyword", "forbidden keyword is present"
	case !cfg.KeywordAbsent && !found:
		res.ErrorClass = "keyword"
		res.Detail = "keyword not found"
		if truncated {
			res.Detail = "keyword not found in the first part of the response"
		}
	default:
		res.OK = true
	}
	return res
}

func containsKeyword(body []byte, kw string, caseSensitive bool) bool {
	if caseSensitive {
		return bytes.Contains(body, []byte(kw))
	}
	return strings.Contains(strings.ToLower(string(body)), strings.ToLower(kw))
}

func (r *Runner) runTCP(ctx context.Context, target string) Result {
	conn, err := r.Dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		class, detail, _ := classify(err)
		return Result{ErrorClass: class, Detail: detail}
	}
	_ = conn.Close()
	return Result{OK: true}
}

func (r *Runner) runSSL(ctx context.Context, target string, cfg Config) Result {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return Result{ErrorClass: "invalid", Detail: "malformed target"}
	}
	conn, err := r.Dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		class, detail, _ := classify(err)
		return Result{ErrorClass: class, Detail: detail}
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	tc := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: r.UnsafeTestRoots, Time: r.now})
	if err := tc.HandshakeContext(ctx); err != nil {
		class, detail, notAfter := classify(err)
		return Result{ErrorClass: class, Detail: detail, CertNotAfter: notAfter}
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return Result{ErrorClass: "tls", Detail: "server presented no certificate"}
	}
	notAfter := certs[0].NotAfter.UTC()
	res := Result{CertNotAfter: &notAfter}
	days := int(notAfter.Sub(r.now()).Hours() / 24)
	if days < cfg.WarnDays {
		res.ErrorClass = "tls_expiring"
		res.Detail = truncate("certificate expires in " + strconv.Itoa(max(days, 0)) + " days")
		return res
	}
	res.OK = true
	return res
}

// classify maps an error to a stable class, a tenant-safe detail string and (for certificate errors) the
// certificate's expiry when known. It never includes raw network error text, which may contain internal
// addresses or resolver details.
func classify(err error) (class, detail string, notAfter *time.Time) {
	var be *safenet.BlockedError
	var dns *net.DNSError
	var inv x509.CertificateInvalidError
	var host x509.HostnameError
	var unk x509.UnknownAuthorityError
	var ne net.Error
	switch {
	case errors.As(err, &be):
		return "blocked", truncate(be.Error()), nil
	case errors.Is(err, safenet.ErrTooManyRedirects):
		return "redirect", "too many redirects", nil
	case errors.Is(err, safenet.ErrInvalidTarget):
		return "blocked", "redirect target is not allowed", nil
	case errors.As(err, &inv):
		na := inv.Cert.NotAfter.UTC()
		if inv.Reason == x509.Expired {
			return "tls_expired", "certificate has expired", &na
		}
		return "tls", "certificate is not valid", &na
	case errors.As(err, &host):
		na := host.Certificate.NotAfter.UTC()
		return "tls_hostname", "certificate does not match the host name", &na
	case errors.As(err, &unk):
		var na *time.Time
		if unk.Cert != nil {
			t := unk.Cert.NotAfter.UTC()
			na = &t
		}
		return "tls_untrusted", "certificate is not trusted", na
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout", "the check timed out", nil
	case errors.Is(err, context.Canceled):
		return "canceled", "the check was canceled", nil
	case errors.As(err, &dns):
		return "dns", "host name could not be resolved", nil
	case errors.Is(err, safenet.ErrNoAddresses):
		return "dns", "host name has no addresses", nil
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout", "the check timed out", nil
	case strings.Contains(err.Error(), "server response headers exceeded"):
		return "response_too_large", "response headers are too large", nil
	case strings.Contains(err.Error(), "http: server gave HTTP response to HTTPS client"):
		return "tls", "server does not speak TLS on this port", nil
	case strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "x509:"):
		return "tls", "TLS handshake failed", nil
	}
	return "connect", "connection failed", nil
}
