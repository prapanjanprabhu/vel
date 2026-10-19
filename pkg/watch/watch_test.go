package watch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---- hostnames ---------------------------------------------------------------------------------

func TestNormalizeHostname(t *testing.T) {
	ok := map[string]string{"Example.COM": "example.com", " www.example.org ": "www.example.org", "bücher.example": "xn--bcher-kva.example"}
	for in, want := range ok {
		if got, err := NormalizeHostname(in, nil); err != nil || got != want {
			t.Errorf("%q -> %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "localhost", "10.0.0.1", "[::1]", "127.0.0.1", "intranet", "a.internal", "_dmarc.example.com", "example..com", "user@example.com", "http://example.com", "example.com/path", "exa mple.com", "metadata.google.internal", "0x7f000001", "2130706433"} {
		if got, err := NormalizeHostname(in, nil); !errors.Is(err, ErrInvalidHost) {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
	if _, err := NormalizeHostname("app.vel.test", []string{"vel.test"}); !errors.Is(err, ErrInvalidHost) {
		t.Error("reserved domain accepted")
	}
}

// ---- ownership proofs --------------------------------------------------------------------------

type fakeTXT struct {
	recs map[string][]string
	err  error
}

func (f fakeTXT) LookupTXT(_ context.Context, name string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	if r, ok := f.recs[name]; ok {
		return r, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func TestCheckDNSProof(t *testing.T) {
	tok := "abc123"
	name := DNSProofName("example.com")
	if name != "_vel-verify.example.com" {
		t.Fatal(name)
	}
	cases := []struct {
		name string
		r    fakeTXT
		want Outcome
	}{
		{"proven", fakeTXT{recs: map[string][]string{name: {"v=spf1 -all", "vel-verify=abc123"}}}, Proven},
		{"proven with spaces", fakeTXT{recs: map[string][]string{name: {" vel-verify=abc123 "}}}, Proven},
		{"split chunks", fakeTXT{recs: map[string][]string{name: {"vel-verify=", "abc123"}}}, Proven},
		{"someone else's token", fakeTXT{recs: map[string][]string{name: {"vel-verify=zzz"}}}, Missing},
		{"no record", fakeTXT{}, Missing},
		{"timeout is not a verdict", fakeTXT{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}, Unknown},
		{"servfail is not a verdict", fakeTXT{err: errors.New("server misbehaving")}, Unknown},
	}
	for _, c := range cases {
		if got := CheckDNSProof(context.Background(), c.r, "example.com", tok); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// siteClient returns an HTTP client whose every connection goes to srv, regardless of host or port.
func siteClient(srv *httptest.Server, follow bool) *http.Client {
	pool := x509.NewCertPool()
	if srv.Certificate() != nil {
		pool.AddCert(srv.Certificate())
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}
	c := &http.Client{Transport: tr}
	if !follow {
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	} else {
		c.CheckRedirect = func(_ *http.Request, via []*http.Request) error {
			if len(via) > 3 {
				return errors.New("too many redirects")
			}
			return nil
		}
	}
	return c
}

func TestCheckHTTPProof(t *testing.T) {
	handler := func(status int, body string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != ProofPath {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
	}
	// httptest's certificate is valid for example.com.
	for _, c := range []struct {
		name   string
		h      http.Handler
		want   Outcome
		client func(*httptest.Server) *http.Client
	}{
		{"proven", handler(200, "vel-verify=tok\n"), Proven, nil},
		{"wrong token", handler(200, "vel-verify=other"), Missing, nil},
		{"404", handler(404, "no"), Missing, nil},
		{"server error is not a verdict", handler(503, "x"), Unknown, nil},
		{"rate limited is not a verdict", handler(429, "x"), Unknown, nil},
		{"redirect to another host cannot prove", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example.net/.well-known/vel-verify.txt", http.StatusFound)
		}), Unknown, nil}, // the second hop fails to connect in this harness; either way it is not Proven
	} {
		srv := httptest.NewTLSServer(c.h)
		got := CheckHTTPProof(context.Background(), siteClient(srv, true), "example.com", "tok")
		srv.Close()
		if got != c.want && (c.name != "redirect to another host cannot prove" || got != Missing) {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	// A client that cannot connect says nothing about ownership.
	srv := httptest.NewTLSServer(handler(200, ""))
	cl := siteClient(srv, true)
	srv.Close()
	if got := CheckHTTPProof(context.Background(), cl, "example.com", "tok"); got != Unknown {
		t.Errorf("connection failure: %v", got)
	}
}

// ---- DNS snapshots -----------------------------------------------------------------------------

type fakeDNS struct {
	ips   map[string][]string // network -> ips
	cname string
	mx    []*net.MX
	ns    []*net.NS
	txt   []string
	fail  string // record type that fails with a timeout
}

func (f fakeDNS) LookupIP(_ context.Context, network, _ string) ([]net.IP, error) {
	if f.fail == "A" && network == "ip4" {
		return nil, &net.DNSError{Err: "timeout", IsTimeout: true}
	}
	var out []net.IP
	for _, s := range f.ips[network] {
		out = append(out, net.ParseIP(s))
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	return out, nil
}
func (f fakeDNS) LookupCNAME(_ context.Context, host string) (string, error) {
	if f.cname == "" {
		return host + ".", nil // what net.Resolver returns when there is no CNAME
	}
	return f.cname, nil
}
func (f fakeDNS) LookupMX(context.Context, string) ([]*net.MX, error) { return f.mx, nil }
func (f fakeDNS) LookupNS(context.Context, string) ([]*net.NS, error) { return f.ns, nil }
func (f fakeDNS) LookupTXT(context.Context, string) ([]string, error) {
	if f.txt == nil {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	return f.txt, nil
}

func TestSnapshotAndDiff(t *testing.T) {
	d := fakeDNS{ips: map[string][]string{"ip4": {"203.0.113.9", "203.0.113.1"}, "ip6": {"2001:db8::1"}}, cname: "", txt: []string{"v=spf1 -all"},
		mx: []*net.MX{{Host: "Mail.Example.com.", Pref: 10}}, ns: []*net.NS{{Host: "ns2.example.com."}, {Host: "ns1.example.com."}}}
	a, err := SnapshotDNS(context.Background(), d, "example.com", DefaultRecordTypes)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a["A"], []string{"203.0.113.1", "203.0.113.9"}) || !slices.Equal(a["NS"], []string{"ns1.example.com", "ns2.example.com"}) ||
		!slices.Equal(a["MX"], []string{"10 mail.example.com"}) || len(a["CNAME"]) != 0 {
		t.Fatalf("%+v", a)
	}
	b, _ := SnapshotDNS(context.Background(), d, "example.com", DefaultRecordTypes)
	if a.HashHex() != b.HashHex() || len(Diff(a, b)) != 0 {
		t.Fatal("identical snapshots must hash and diff equal regardless of lookup order")
	}

	d2 := d
	d2.ns = []*net.NS{{Host: "ns.evil.test."}}
	d2.ips = map[string][]string{"ip4": {"203.0.113.9"}, "ip6": {"2001:db8::1"}}
	c, _ := SnapshotDNS(context.Background(), d2, "example.com", DefaultRecordTypes)
	changes := Diff(a, c)
	if len(changes) != 2 || changes[0].Type != "A" || !slices.Equal(changes[0].Removed, []string{"203.0.113.1"}) || changes[1].Type != "NS" || len(changes[1].Added) != 1 {
		t.Fatalf("%+v", changes)
	}
	if DNSChangeSeverity(changes) != SevHigh || DNSChangeSeverity(changes[:1]) != SevLow || DNSChangeSeverity([]Change{{Type: "MX"}}) != SevMedium {
		t.Fatal("severity")
	}
	if a.HashHex() == c.HashHex() {
		t.Fatal("different snapshots must hash differently")
	}

	// A record removed entirely is a change; a type with no baseline is not.
	d3 := d
	d3.txt = nil
	e, _ := SnapshotDNS(context.Background(), d3, "example.com", DefaultRecordTypes)
	if ch := Diff(a, e); len(ch) != 1 || ch[0].Type != "TXT" || len(ch[0].Removed) != 1 {
		t.Fatalf("%+v", ch)
	}
	if ch := Diff(Records{"A": a["A"]}, a); len(ch) != 0 {
		t.Fatalf("unbaselined types must not alert: %+v", ch)
	}

	// A resolver failure must fail the snapshot, never look like "all records removed".
	d.fail = "A"
	if _, err := SnapshotDNS(context.Background(), d, "example.com", []string{"A"}); err == nil {
		t.Fatal("timeout produced a snapshot")
	}
	if _, err := SnapshotDNS(context.Background(), d, "example.com", []string{"SRV"}); err == nil {
		t.Fatal("unsupported type accepted")
	}
}

func TestCNAMEIsReported(t *testing.T) {
	d := fakeDNS{cname: "target.cdn.example.net."}
	r, err := SnapshotDNS(context.Background(), d, "www.example.com", []string{"CNAME"})
	if err != nil || !slices.Equal(r["CNAME"], []string{"target.cdn.example.net"}) {
		t.Fatalf("%+v %v", r, err)
	}
}

// ---- headers -----------------------------------------------------------------------------------

func hdr(kv ...string) *HeaderResult {
	h := map[string]string{}
	for i := 0; i < len(kv); i += 2 {
		h[kv[i]] = kv[i+1]
	}
	return &HeaderResult{Status: 200, Headers: h}
}

func TestAnalyzeHeaders(t *testing.T) {
	best := hdr("strict-transport-security", "max-age=63072000; includeSubDomains; preload",
		"content-security-policy", "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
		"x-content-type-options", "nosniff", "referrer-policy", "strict-origin-when-cross-origin", "permissions-policy", "camera=()")
	yes := true
	best.HTTPRedirect = &yes
	best.Cookies = []CookieInfo{{Name: "s", Secure: true, HTTPOnly: true, SameSite: "lax"}}
	if r := AnalyzeHeaders(best); r.Score != 100 || len(r.Rules) != 0 {
		t.Fatalf("best: %d %+v", r.Score, r.Rules)
	}

	worst := AnalyzeHeaders(&HeaderResult{Status: 200, Headers: map[string]string{"server": "Apache/2.4.41"}, HTTPRedirect: new(bool),
		Cookies: []CookieInfo{{Name: "sid"}}})
	ids := ruleIDs(worst.Rules)
	for id, sev := range map[string]string{"headers.hsts_missing": SevMedium, "headers.csp_missing": SevMedium, "headers.nosniff_missing": SevLow,
		"headers.referrer_missing": SevLow, "headers.clickjacking": SevLow, "headers.no_https_redirect": SevMedium, "headers.cookie_flags": SevLow, "headers.version_disclosure": SevLow} {
		if ids[id] != sev {
			t.Errorf("%s = %q, want %q", id, ids[id], sev)
		}
	}
	if worst.Score != 0 {
		t.Errorf("worst score %d", worst.Score)
	}

	// Weights are explainable: score + deducted points == 100 (version disclosure is unscored).
	for _, r := range []HeaderReport{worst, AnalyzeHeaders(hdr("strict-transport-security", "max-age=3600", "content-security-policy", "script-src 'unsafe-inline'"))} {
		sum := r.Score
		for _, ru := range r.Rules {
			sum += ru.Points
		}
		if sum != 100 {
			t.Errorf("score %d + deductions != 100 (%d): %+v", r.Score, sum, r.Rules)
		}
	}

	weak := AnalyzeHeaders(hdr("strict-transport-security", "max-age=3600", "content-security-policy", "script-src 'self' 'unsafe-inline'", "referrer-policy", "unsafe-url", "x-frame-options", "deny"))
	ids = ruleIDs(weak.Rules)
	if ids["headers.hsts_short"] != SevLow || ids["headers.csp_unsafe"] != SevMedium || ids["headers.referrer_weak"] != SevLow || ids["headers.clickjacking"] != "" {
		t.Fatalf("%+v", weak.Rules)
	}
	if ruleIDs(AnalyzeHeaders(hdr("strict-transport-security", "includeSubDomains")).Rules)["headers.hsts_invalid"] == "" {
		t.Fatal("HSTS without max-age must be flagged")
	}
}

func TestFetchHeaders(t *testing.T) {
	https := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("X-Powered-By", "Express 4.18")
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "secret-value", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		_, _ = w.Write([]byte("hi"))
	}))
	defer https.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host+"/", http.StatusMovedPermanently)
	}))
	defer plain.Close()
	follow := siteClient(https, true)
	// Port 80 requests go to the plain server: build a client that sends http:// there.
	noFollow := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, n, plain.Listener.Addr().String())
	}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	res, err := FetchHeaders(context.Background(), follow, noFollow, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != 200 || res.Headers["strict-transport-security"] != "max-age=31536000" || res.HTTPRedirect == nil || !*res.HTTPRedirect {
		t.Fatalf("%+v", res)
	}
	if len(res.Cookies) != 1 || res.Cookies[0].Name != "sid" || !res.Cookies[0].Secure || res.Cookies[0].SameSite != "lax" {
		t.Fatalf("%+v", res.Cookies)
	}
	if b, _ := json.Marshal(res); strings.Contains(string(b), "secret-value") {
		t.Fatal("cookie value leaked into the result")
	}
}

// ---- content -----------------------------------------------------------------------------------

const pageHTML = `<html><head><title> My   Shop </title><script src="/app.js"></script><script src="https://cdn.example.net/lib.js"></script>
<script>var hacked = "hacked by nobody"</script></head><body><iframe src="//ads.example.org/x"></iframe><p>Welcome to the shop</p></body></html>`

func TestParsePage(t *testing.T) {
	title, ext, phrases := ParsePage([]byte(pageHTML), "shop.example.com")
	if title != "My Shop" || !slices.Equal(ext, []string{"ads.example.org", "cdn.example.net"}) || len(phrases) != 0 {
		t.Fatalf("%q %v %v", title, ext, phrases)
	}
	_, ext, phrases = ParsePage([]byte(`<body><h1>HACKED   BY Zed</h1><script src="https://static.shop.example.com/a.js"></script></body>`), "shop.example.com")
	if len(ext) != 0 || !slices.Equal(phrases, []string{"hacked by"}) {
		t.Fatalf("%v %v", ext, phrases)
	}
	// Garbage never panics.
	for _, in := range []string{"", "<", "<<<>>>", "<script src", "\x00\xff<title>", strings.Repeat("<a ", 10000)} {
		ParsePage([]byte(in), "x.example.com")
	}
}

func TestCompare(t *testing.T) {
	base := &Page{Status: 200, Size: 5000, SHA256: []byte{1}, Title: "Shop", ExternalHosts: []string{"cdn.example.net"}}
	same := *base
	if got := Compare(base, &same, ModeStatic); len(got) != 0 {
		t.Fatalf("identical: %+v", got)
	}
	if Compare(nil, base, ModeStatic) != nil {
		t.Fatal("first fingerprint is a baseline")
	}
	broken := *base
	broken.Status = 503
	if Compare(base, &broken, ModeStatic) != nil || Compare(&broken, base, ModeStatic) != nil {
		t.Fatal("non-200 is the uptime monitor's business")
	}

	changed := *base
	changed.SHA256, changed.Title = []byte{2}, "Pwned"
	got := ruleIDs2(Compare(base, &changed, ModeStatic))
	if got["content.changed"] != SevLow || got["content.title_changed"] != SevMedium {
		t.Fatalf("static: %+v", got)
	}
	if got := Compare(base, &changed, ModeDynamic); len(got) != 0 {
		t.Fatalf("dynamic pages are allowed to change: %+v", got)
	}

	bad := *base
	bad.SHA256 = []byte{3}
	bad.ExternalHosts = []string{"cdn.example.net", "evil.example.org"}
	bad.Phrases = []string{"hacked by"}
	bad.Size = 1200
	got = ruleIDs2(Compare(base, &bad, ModeDynamic))
	if got["content.new_external_host"] != SevHigh || got["content.defacement_phrase"] != SevHigh || got["content.shrunk"] != SevMedium {
		t.Fatalf("dynamic indicators: %+v", got)
	}
	// An existing phrase or host is not "new".
	prev := bad
	if got := Compare(&prev, &bad, ModeDynamic); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func ruleIDs2(in []Indicator) map[string]string {
	m := map[string]string{}
	for _, i := range in {
		m[i.ID] = i.Severity
	}
	return m
}

func TestValidPath(t *testing.T) {
	for _, p := range []string{"/", "/robots.txt", "/static/app.js", "/a-b_c.d~e%20f"} {
		if !ValidPath(p) {
			t.Errorf("%q rejected", p)
		}
	}
	for _, p := range []string{"", "x", "/../etc/passwd", "/a/./b", "//evil.com", "/a?b=1", "/a#f", "/a b", "/a\nb", "/" + strings.Repeat("a", 250), "http://x/y"} {
		if ValidPath(p) {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestFetchPage(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("a", MaxPageBytes+500)))
		case "/away":
			http.Redirect(w, r, "https://other.example.net/", http.StatusFound)
		default:
			_, _ = w.Write([]byte(pageHTML))
		}
	}))
	defer srv.Close()
	cl := siteClient(srv, true)
	p, err := FetchPage(context.Background(), cl, "example.com", "/")
	if err != nil || p.Status != 200 || p.Title != "My Shop" || len(p.SHA256) != 32 || p.Size != len(pageHTML) {
		t.Fatalf("%+v %v", p, err)
	}
	if p, err := FetchPage(context.Background(), cl, "example.com", "/big"); err != nil || !p.Truncated || p.Size != MaxPageBytes {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := FetchPage(context.Background(), cl, "example.com", "/away"); err == nil {
		t.Fatal("followed a redirect off the verified host")
	}
	if _, err := FetchPage(context.Background(), cl, "example.com", "/../x"); err == nil {
		t.Fatal("bad path accepted")
	}
}

// ---- CT, RDAP, ports ---------------------------------------------------------------------------

func TestCTCerts(t *testing.T) {
	var queries atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries.Add(1)
		switch r.URL.Query().Get("q") {
		case "www.example.com":
			_, _ = w.Write([]byte(`[
			 {"serial_number":"AA11","issuer_name":"C=US, O=Good CA","not_before":"2026-09-26T22:49:11","not_after":"2026-12-25T22:56:35","name_value":"www.example.com\nexample.com"},
			 {"serial_number":"aa11","issuer_name":"C=US, O=Good CA","not_before":"2026-09-26T22:49:11","not_after":"2026-12-25T22:56:35","name_value":"www.example.com"},
			 {"serial_number":"","issuer_name":"x","not_before":"2026-01-01T00:00:00","not_after":"2026-01-02T00:00:00","name_value":"x"}]`))
		case "*.example.com":
			_, _ = w.Write([]byte(`[{"serial_number":"BB22","issuer_name":"C=XX, O=Rogue CA","not_before":"2026-10-10T01:02:03.5","not_after":"2027-01-08T01:02:03","name_value":"*.example.com"}]`))
		default:
			http.Error(w, "bad", 500)
		}
	}))
	defer srv.Close()
	c := &CTClient{Base: srv.URL, HTTP: siteClient(srv, true)}
	got, err := c.Certs(context.Background(), "www.example.com")
	if err != nil || queries.Load() != 2 {
		t.Fatalf("%v queries=%d", err, queries.Load())
	}
	if len(got) != 2 || got[0].Serial != "bb22" || got[1].Serial != "aa11" || got[0].Issuer != "C=XX, O=Rogue CA" || got[1].Names[1] != "example.com" || got[0].NotBefore.Year() != 2026 {
		t.Fatalf("%+v", got)
	}
	// A bare registrable domain asks only once (its parent is a public suffix).
	queries.Store(0)
	if _, err := c.Certs(context.Background(), "example.com"); err == nil && queries.Load() != 1 {
		t.Fatalf("queries=%d", queries.Load())
	}
	if _, err := c.Certs(context.Background(), "nothing.example.net"); err == nil {
		t.Fatal("HTTP 500 was treated as success")
	}
	html := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html>busy</html>")) }))
	defer html.Close()
	if _, err := (&CTClient{Base: html.URL, HTTP: siteClient(html, true)}).Certs(context.Background(), "example.com"); err == nil {
		t.Fatal("non-JSON accepted")
	}
}

func TestParentDomain(t *testing.T) {
	for in, want := range map[string]string{"www.example.com": "example.com", "a.b.example.co.uk": "b.example.co.uk", "example.com": "", "example.co.uk": "", "com": ""} {
		if got := parentDomain(in); got != want {
			t.Errorf("%q -> %q want %q", in, got, want)
		}
	}
}

func TestRDAPExpiry(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dns.json":
			_, _ = fmt.Fprintf(w, `{"services":[[["com","net"],["http://insecure.invalid/","%s/rdap/"]],[["org"],["http://only-plain.invalid/"]]]}`, srv.URL)
		case "/rdap/domain/example.com":
			_, _ = w.Write([]byte(`{"events":[{"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"},{"eventAction":"expiration","eventDate":"2027-08-13T04:00:00Z"}],
			 "entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Example Registrar"]]]}]}`))
		case "/rdap/domain/nodate.com":
			_, _ = w.Write([]byte(`{"events":[{"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := &RDAPClient{Bootstrap: srv.URL + "/dns.json", HTTP: siteClient(srv, true)}
	e, err := c.Expiry(context.Background(), "www.example.com")
	if err != nil || e.Domain != "example.com" || e.Registrar != "Example Registrar" || !e.ExpiresAt.Equal(time.Date(2027, 8, 13, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v %v", e, err)
	}
	for _, host := range []string{"nodate.com", "gone.com", "site.org", "site.unknowntld", "localhost"} {
		if _, err := c.Expiry(context.Background(), host); !errors.Is(err, ErrNoRDAP) {
			t.Errorf("%s: %v", host, err)
		}
	}
}

func TestScanAddrs(t *testing.T) {
	open := map[string]bool{"203.0.113.5:22": true, "203.0.113.5:6379": true, "203.0.113.6:22": true}
	var dials atomic.Int32
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		dials.Add(1)
		if open[addr] {
			a, b := net.Pipe()
			_ = b.Close()
			return a, nil
		}
		return nil, errors.New("refused")
	}
	addrs := []netip.Addr{netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("203.0.113.6")}
	res, err := scanAddrs(context.Background(), dial, addrs, []int{22, 80, 6379}, time.Second, time.Millisecond)
	if err != nil || !slices.Equal(res.Open, []int{22, 6379}) || !slices.Equal(res.IPs, []string{"203.0.113.5", "203.0.113.6"}) || dials.Load() != 6 {
		t.Fatalf("%+v %v dials=%d", res, err, dials.Load())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := scanAddrs(ctx, dial, addrs, []int{22}, time.Second, time.Millisecond); err == nil {
		t.Fatal("cancelled scan returned results")
	}
	for _, p := range DefaultPorts {
		if p == 80 || p == 443 || p < 1 || p > 65535 {
			t.Errorf("unexpected default port %d", p)
		}
	}
}
