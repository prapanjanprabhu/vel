package checks_test

import (
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/vel-app/vel/pkg/checks"
	"github.com/vel-app/vel/pkg/safenet"
)

// ---- harness ---------------------------------------------------------------------------------

type fakeDNS map[string]netip.Addr

func (f fakeDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok {
		return []netip.Addr{a}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func runner() *checks.Runner {
	r := checks.NewRunner()
	r.Dialer = &safenet.Dialer{
		Policy: safenet.UnsafeTestPolicy(netip.MustParsePrefix("127.0.0.0/8")),
		Resolver: fakeDNS{
			"public.test":   netip.MustParseAddr("127.0.0.1"),
			"other.test":    netip.MustParseAddr("127.0.0.1"),
			"internal.test": netip.MustParseAddr("10.1.1.1"),
		},
		DialTimeout: 2 * time.Second,
	}
	return r
}

func normalized(t *testing.T, typ checks.Type, target, cfg string) (string, checks.Config) {
	t.Helper()
	n, c, _, err := checks.Normalize(typ, target, json.RawMessage(cfg))
	if err != nil {
		t.Fatalf("Normalize(%s, %s, %s): %v", typ, target, cfg, err)
	}
	return n, c
}

func portOf(l net.Listener) int { return l.Addr().(*net.TCPAddr).Port }

func start(t *testing.T, h http.Handler) (srv *httptest.Server, base string) {
	t.Helper()
	srv = httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, fmt.Sprintf("http://public.test:%d", portOf(srv.Listener))
}

func run(t *testing.T, typ checks.Type, target, cfg string, timeout time.Duration) checks.Result {
	t.Helper()
	n, c := normalized(t, typ, target, cfg)
	return runner().Run(context.Background(), typ, n, c, timeout)
}

// ---- HTTP and keyword ------------------------------------------------------------------------

func TestHTTPStatusRules(t *testing.T) {
	_, base := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte("hello"))
		case "/teapot":
			w.WriteHeader(http.StatusTeapot)
		case "/boom":
			w.WriteHeader(http.StatusInternalServerError)
		case "/head":
			if r.Method != http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		}
	}))

	if res := run(t, checks.HTTP, base+"/ok", `{}`, 5*time.Second); !res.OK || res.StatusCode != 200 || res.ErrorClass != "" || res.LatencyMS < 0 {
		t.Fatalf("ok: %+v", res)
	}
	if res := run(t, checks.HTTP, base+"/boom", `{}`, 5*time.Second); res.OK || res.ErrorClass != "status" || res.StatusCode != 500 {
		t.Fatalf("500: %+v", res)
	}
	if res := run(t, checks.HTTP, base+"/teapot", `{"status_min":418,"status_max":418}`, 5*time.Second); !res.OK {
		t.Fatalf("custom status range: %+v", res)
	}
	if res := run(t, checks.HTTP, base+"/head", `{"method":"head"}`, 5*time.Second); !res.OK {
		t.Fatalf("HEAD: %+v", res)
	}
}

func TestHTTPRedirects(t *testing.T) {
	var base string
	var p int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/final":
			_, _ = w.Write([]byte("done"))
		case "/one":
			http.Redirect(w, r, base+"/final", http.StatusMovedPermanently)
		case "/loop":
			http.Redirect(w, r, base+"/loop", http.StatusFound)
		case "/internal":
			http.Redirect(w, r, fmt.Sprintf("http://internal.test:%d/", p), http.StatusFound)
		case "/literal":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/file":
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
		}
	}))
	t.Cleanup(srv.Close)
	p = portOf(srv.Listener)
	base = fmt.Sprintf("http://public.test:%d", p)

	if res := run(t, checks.HTTP, base+"/one", `{}`, 5*time.Second); !res.OK || res.StatusCode != 200 {
		t.Fatalf("followed redirect: %+v", res)
	}
	if res := run(t, checks.HTTP, base+"/one", `{"max_redirects":0}`, 5*time.Second); !res.OK || res.StatusCode != 301 {
		t.Fatalf("redirects disabled: the 301 itself is returned (and is inside the default 200-399 range): %+v", res)
	}
	if res := run(t, checks.HTTP, base+"/one", `{"max_redirects":0,"status_max":299}`, 5*time.Second); res.OK || res.StatusCode != 301 || res.ErrorClass != "status" {
		t.Fatalf("a strict range must reject the un-followed 301: %+v", res)
	}
	if res := run(t, checks.HTTP, base+"/loop", `{"max_redirects":3}`, 5*time.Second); res.OK || res.ErrorClass != "redirect" {
		t.Fatalf("loop: %+v", res)
	}
	for _, path := range []string{"/internal", "/literal", "/file"} {
		res := run(t, checks.HTTP, base+path, `{}`, 5*time.Second)
		if res.OK || res.ErrorClass != "blocked" {
			t.Errorf("%s: want blocked, got %+v", path, res)
		}
		if strings.Contains(res.Detail, "10.1.1.1") || strings.Contains(res.Detail, "169.254") {
			t.Errorf("%s: detail leaks the internal address: %q", path, res.Detail)
		}
	}
}

func TestKeywordMatching(t *testing.T) {
	_, base := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>Welcome to the Dashboard — status: OPERATIONAL</html>"))
	}))
	cases := []struct {
		name, cfg string
		ok        bool
		class     string
	}{
		{"present", `{"keyword":"dashboard"}`, true, ""},
		{"case sensitive miss", `{"keyword":"dashboard","case_sensitive":true}`, false, "keyword"},
		{"case sensitive hit", `{"keyword":"Dashboard","case_sensitive":true}`, true, ""},
		{"unicode", `{"keyword":"—"}`, true, ""},
		{"missing", `{"keyword":"maintenance"}`, false, "keyword"},
		{"must be absent: absent", `{"keyword":"maintenance","keyword_absent":true}`, true, ""},
		{"must be absent: present", `{"keyword":"operational","keyword_absent":true}`, false, "keyword"},
	}
	for _, c := range cases {
		res := run(t, checks.Keyword, base+"/", c.cfg, 5*time.Second)
		if res.OK != c.ok || res.ErrorClass != c.class {
			t.Errorf("%s: %+v", c.name, res)
		}
	}
}

func TestHostileResponsesAreBounded(t *testing.T) {
	_, base := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/infinite":
			chunk := []byte(strings.Repeat("a", 32<<10))
			for i := 0; i < 100000; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		case "/gzipbomb": // ~50 MiB of zeros compresses to a few KiB
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			zero := make([]byte, 1<<20)
			for i := 0; i < 50; i++ {
				if _, err := zw.Write(zero); err != nil {
					return
				}
			}
			_ = zw.Close()
		case "/lateword": // keyword sits beyond the scan limit
			_, _ = w.Write([]byte(strings.Repeat("x", 4096) + "NEEDLE"))
		case "/headerbomb":
			w.Header().Set("X-Junk", strings.Repeat("j", 200<<10))
			w.WriteHeader(http.StatusOK)
		case "/slow":
			w.WriteHeader(http.StatusOK)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			time.Sleep(5 * time.Second)
		}
	}))

	start := time.Now()
	res := run(t, checks.Keyword, base+"/infinite", `{"keyword":"nothere","max_body_bytes":65536}`, 10*time.Second)
	if res.OK || res.ErrorClass != "keyword" || res.Bytes != 65536 || !strings.Contains(res.Detail, "first part") {
		t.Fatalf("infinite body: %+v", res)
	}
	res = run(t, checks.Keyword, base+"/gzipbomb", `{"keyword":"nothere","max_body_bytes":1048576}`, 10*time.Second)
	if res.Bytes > 1<<20 || res.ErrorClass != "keyword" {
		t.Fatalf("gzip bomb not bounded: %+v", res)
	}
	res = run(t, checks.Keyword, base+"/lateword", `{"keyword":"NEEDLE","max_body_bytes":1024}`, 5*time.Second)
	if res.OK {
		t.Fatalf("keyword beyond the scan limit must not match: %+v", res)
	}
	res = run(t, checks.HTTP, base+"/headerbomb", `{}`, 5*time.Second)
	if res.OK || res.ErrorClass != "response_too_large" {
		t.Fatalf("header bomb: %+v", res)
	}
	if time.Since(start) > 15*time.Second {
		t.Fatalf("hostile responses took %v", time.Since(start))
	}

	// A server that stalls after the headers: the body read must honour the overall timeout.
	begin := time.Now()
	res = run(t, checks.Keyword, base+"/slow", `{"keyword":"x"}`, 1500*time.Millisecond)
	if res.OK || (res.ErrorClass != "timeout" && res.ErrorClass != "keyword") || time.Since(begin) > 4*time.Second {
		t.Fatalf("slow body: %+v after %v", res, time.Since(begin))
	}
}

func TestNonHTTPAndHangingServers(t *testing.T) {
	// Speaks garbage instead of HTTP.
	junk, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = junk.Close() })
	go func() {
		for {
			c, err := junk.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("\x00\x01SSH-2.0-nonsense\r\n\r\n"))
			_ = c.Close()
		}
	}()
	if res := run(t, checks.HTTP, fmt.Sprintf("http://public.test:%d/", portOf(junk)), `{}`, 3*time.Second); res.OK || res.ErrorClass == "" {
		t.Fatalf("garbage server: %+v", res)
	}

	// Accepts the connection and never answers.
	hang, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hang.Close() })
	go func() {
		for {
			c, err := hang.Accept()
			if err != nil {
				return
			}
			_ = c // hold open
		}
	}()
	begin := time.Now()
	res := run(t, checks.HTTP, fmt.Sprintf("http://public.test:%d/", portOf(hang)), `{}`, 1200*time.Millisecond)
	if res.OK || res.ErrorClass != "timeout" || time.Since(begin) > 3*time.Second {
		t.Fatalf("hung server: %+v after %v", res, time.Since(begin))
	}
}

func TestRunRefusesBlockedTargetsWithoutConnecting(t *testing.T) {
	r := checks.NewRunner() // production policy
	for _, c := range []struct {
		typ    checks.Type
		target string
	}{
		{checks.HTTP, "http://127.0.0.1:8080/"}, {checks.HTTP, "http://169.254.169.254/"}, {checks.Keyword, "http://[::1]/"},
		{checks.TCP, "10.0.0.1:22"}, {checks.SSL, "192.168.1.1:443"}, {checks.HTTP, "http://2130706433/"},
	} {
		// Normalize refuses these at creation; the worker re-checks on every run.
		res := r.Run(context.Background(), c.typ, c.target, checks.Config{Keyword: "x"}, time.Second)
		if res.OK || res.ErrorClass != "invalid" {
			t.Errorf("%s %s: %+v", c.typ, c.target, res)
		}
	}
}

// ---- TCP -------------------------------------------------------------------------------------

func TestTCP(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	open := fmt.Sprintf("public.test:%d", portOf(l))
	if res := run(t, checks.TCP, open, `{}`, 3*time.Second); !res.OK {
		t.Fatalf("open port: %+v", res)
	}
	closed := portOf(l)
	_ = l.Close()
	res := run(t, checks.TCP, fmt.Sprintf("public.test:%d", closed), `{}`, 3*time.Second)
	if res.OK || res.ErrorClass != "connect" {
		t.Fatalf("closed port: %+v", res)
	}
	if res := run(t, checks.TCP, "internal.test:22", `{}`, 3*time.Second); res.OK || res.ErrorClass != "blocked" {
		t.Fatalf("name resolving to a private address: %+v", res)
	}
	if res := run(t, checks.TCP, "nxdomain.test:22", `{}`, 3*time.Second); res.OK || res.ErrorClass != "dns" {
		t.Fatalf("NXDOMAIN: %+v", res)
	}
}

// ---- SSL -------------------------------------------------------------------------------------

type certServer struct {
	port  int
	roots *x509.CertPool
}

// serveTLS starts a TLS listener whose certificate is valid [base-30d, base+10d] for dnsName.
func serveTLS(t *testing.T, dnsName string, base time.Time) certServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: dnsName}, DNSNames: []string{dnsName},
		NotBefore: base.Add(-30 * 24 * time.Hour), NotAfter: base.Add(10 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	l, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }()
		}
	}()
	return certServer{port: portOf(l), roots: roots}
}

func TestSSLExpiryAndTrust(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cs := serveTLS(t, "public.test", base)
	target := fmt.Sprintf("public.test:%d", cs.port)

	check := func(now time.Time, cfg string, roots *x509.CertPool, tgt string) checks.Result {
		n, c := normalized(t, checks.SSL, tgt, cfg)
		r := runner()
		r.Now = func() time.Time { return now }
		r.UnsafeTestRoots = roots
		return r.Run(context.Background(), checks.SSL, n, c, 5*time.Second)
	}

	// 10 days left, warn at 5: fine, and the expiry is reported.
	res := check(base, `{"warn_days":5}`, cs.roots, target)
	if !res.OK || res.CertNotAfter == nil || !res.CertNotAfter.Equal(base.Add(10*24*time.Hour)) {
		t.Fatalf("healthy cert: %+v", res)
	}
	// 10 days left, warn at 14: failing early warning.
	if res := check(base, `{"warn_days":14}`, cs.roots, target); res.OK || res.ErrorClass != "tls_expiring" || res.CertNotAfter == nil {
		t.Fatalf("expiring cert: %+v", res)
	}
	// Expired.
	if res := check(base.Add(11*24*time.Hour), `{}`, cs.roots, target); res.OK || res.ErrorClass != "tls_expired" || res.CertNotAfter == nil {
		t.Fatalf("expired cert: %+v", res)
	}
	// Untrusted issuer (system roots only).
	if res := check(base, `{}`, nil, target); res.OK || res.ErrorClass != "tls_untrusted" {
		t.Fatalf("untrusted: %+v", res)
	}
	// Hostname mismatch: same server reached under a different name.
	if res := check(base, `{}`, cs.roots, fmt.Sprintf("other.test:%d", cs.port)); res.OK || res.ErrorClass != "tls_hostname" {
		t.Fatalf("hostname mismatch: %+v", res)
	}
	// Plain-text server on a TLS check.
	plain := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(plain.Close)
	if res := check(base, `{}`, cs.roots, fmt.Sprintf("public.test:%d", portOf(plain.Listener))); res.OK || !strings.HasPrefix(res.ErrorClass, "tls") {
		t.Fatalf("non-TLS server: %+v", res)
	}
}

// ---- configuration ---------------------------------------------------------------------------

func TestNormalizeAppliesDefaultsAndIsIdempotent(t *testing.T) {
	cases := []struct {
		typ    checks.Type
		target string
		cfg    string
		want   string
	}{
		{checks.HTTP, "HTTPS://Example.COM", `{}`, "https://example.com/"},
		{checks.HTTP, "https://example.com/a?b=1", `{"method":"head","max_redirects":0}`, "https://example.com/a?b=1"},
		{checks.Keyword, "https://example.com", `{"keyword":"ok"}`, "https://example.com/"},
		{checks.SSL, "Example.com", `{}`, "example.com:443"},
		{checks.SSL, "example.com:8443", `{"warn_days":30}`, "example.com:8443"},
		{checks.TCP, "example.com:5432", ``, "example.com:5432"},
		{checks.Heartbeat, "", `{"expected_every_s":3600}`, "heartbeat"},
		{checks.Heartbeat, "heartbeat", `{"expected_every_s":60,"grace_s":0}`, "heartbeat"},
	}
	for _, c := range cases {
		target, _, cfgJSON, err := checks.Normalize(c.typ, c.target, json.RawMessage(c.cfg))
		if err != nil || target != c.want {
			t.Errorf("%s %s: got %q err=%v", c.typ, c.target, target, err)
			continue
		}
		target2, _, cfgJSON2, err := checks.Normalize(c.typ, target, cfgJSON)
		if err != nil || target2 != target || string(cfgJSON2) != string(cfgJSON) {
			t.Errorf("%s %s: not idempotent: %q %s / %q %s (%v)", c.typ, c.target, target, cfgJSON, target2, cfgJSON2, err)
		}
	}
}

func TestNormalizeRejectsBadInput(t *testing.T) {
	bad := []struct {
		typ    checks.Type
		target string
		cfg    string
	}{
		{"heartbeat", "https://example.com", `{}`},
		{"", "https://example.com", `{}`},
		{checks.HTTP, "https://example.com", `{"keyword":"x"}`},    // keyword field on an http monitor
		{checks.HTTP, "https://example.com", `{"unknown":1}`},      // unknown field
		{checks.HTTP, "https://example.com", `{"method":"POST"}`},  // only GET/HEAD
		{checks.HTTP, "https://example.com", `{"status_min":700}`}, // out of range
		{checks.HTTP, "https://example.com", `{"status_min":300,"status_max":200}`},
		{checks.HTTP, "https://example.com", `{"max_redirects":11}`},
		{checks.HTTP, "https://example.com", `{"max_redirects":-1}`},
		{checks.HTTP, "https://example.com", `[]`},
		{checks.HTTP, "https://example.com", `null`},
		{checks.HTTP, "https://example.com", `{"status_min":"200"}`},
		{checks.HTTP, "https://example.com", `{} {}`},
		{checks.HTTP, "https://example.com", `{"method":"GET"` + strings.Repeat(" ", 5000) + `}`},
		{checks.Keyword, "https://example.com", `{}`}, // keyword required
		{checks.Keyword, "https://example.com", `{"keyword":"  "}`},
		{checks.Keyword, "https://example.com", `{"keyword":"a\u0000b"}`},
		{checks.Keyword, "https://example.com", `{"keyword":"` + strings.Repeat("k", 257) + `"}`},
		{checks.Keyword, "https://example.com", `{"keyword":"x","max_body_bytes":10}`},
		{checks.Keyword, "https://example.com", `{"keyword":"x","max_body_bytes":99999999999}`},
		{checks.Keyword, "https://example.com", `{"keyword":"x","method":"HEAD"}`},
		{checks.SSL, "example.com", `{"warn_days":0,"max_redirects":1}`},
		{checks.SSL, "example.com", `{"warn_days":91}`},
		{checks.TCP, "example.com", `{}`}, // port required
		{checks.TCP, "example.com:80", `{"warn_days":3}`},
		{checks.Heartbeat, "", `{}`}, // expected_every_s required
		{checks.Heartbeat, "", `{"expected_every_s":59}`},
		{checks.Heartbeat, "", `{"expected_every_s":604801}`},
		{checks.Heartbeat, "", `{"expected_every_s":3600,"grace_s":-1}`},
		{checks.Heartbeat, "", `{"expected_every_s":3600,"grace_s":86401}`},
		{checks.Heartbeat, "https://example.com", `{"expected_every_s":3600}`}, // no target
		{checks.Heartbeat, "", `{"expected_every_s":3600,"keyword":"x"}`},
		{checks.HTTP, "https://example.com", `{"expected_every_s":3600}`},
		{checks.HTTP, "http://127.0.0.1/", `{}`},
		{checks.HTTP, "http://localhost/", `{}`},
		{checks.TCP, "169.254.169.254:80", `{}`},
	}
	for _, c := range bad {
		if _, _, _, err := checks.Normalize(c.typ, c.target, json.RawMessage(c.cfg)); err == nil {
			t.Errorf("accepted %s %q %.60s", c.typ, c.target, c.cfg)
		}
	}
}

func FuzzNormalize(f *testing.F) {
	f.Add("http", "https://example.com", `{}`)
	f.Add("keyword", "http://[::1]/", `{"keyword":"x"}`)
	f.Add("ssl", "example.com:443", `{"warn_days":14}`)
	f.Add("tcp", "10.0.0.1:22", `{}`)
	f.Add("http", "http://2130706433/", `{"method":"HEAD"}`)
	f.Fuzz(func(t *testing.T, typ, target, cfg string) {
		n, _, cj, err := checks.Normalize(checks.Type(typ), target, json.RawMessage(cfg))
		if err != nil {
			return
		}
		n2, _, cj2, err := checks.Normalize(checks.Type(typ), n, cj)
		if err != nil || n2 != n || string(cj2) != string(cj) {
			t.Fatalf("not idempotent for %q %q %q: %q %q (%v)", typ, target, cfg, n, n2, err)
		}
	})
}
