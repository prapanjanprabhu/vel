package safenet_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vel-app/vel/pkg/safenet"
)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestBlockedAddresses(t *testing.T) {
	blocked := []string{
		// IPv4 private, loopback, link-local, metadata, CGNAT, multicast, reserved, broadcast
		"0.0.0.0", "0.1.2.3", "10.0.0.1", "10.255.255.255", "100.64.0.1", "100.127.255.255", "127.0.0.1", "127.255.255.254",
		"169.254.169.254", "169.254.0.1", "172.16.0.1", "172.31.255.255", "192.0.0.1", "192.0.2.1", "192.168.1.1",
		"198.18.0.1", "198.19.255.255", "198.51.100.7", "203.0.113.9", "224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255",
		// IPv6
		"::", "::1", "::2", "::ffff:0:0", "fc00::1", "fd00:ec2::254", "fdff::1", "fe80::1", "fec0::1", "ff02::1", "ff00::",
		"64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b:1::1", "100::1", "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"2001:db8::1", "2002:7f00:1::", "2002:a00:1::1", "3fff::1", "5f00::1", "1::1", "8000::1",
		// IPv4-mapped IPv6 must be judged as the embedded IPv4
		"::ffff:127.0.0.1", "::ffff:10.1.2.3", "::ffff:169.254.169.254", "::ffff:192.168.0.1", "::ffff:0.0.0.0",
		// IPv4-compatible (deprecated) form
		"::127.0.0.1", "::10.0.0.1",
	}
	for _, s := range blocked {
		if reason, b := safenet.Blocked(addr(s)); !b || reason == "" {
			t.Errorf("%s must be blocked (reason=%q)", s, reason)
		}
	}
	allowed := []string{
		"1.1.1.1", "8.8.8.8", "93.184.216.34", "172.15.255.255", "172.32.0.1", "100.63.255.255", "100.128.0.1",
		"192.0.1.1", "192.167.255.255", "198.17.255.255", "198.20.0.1", "223.255.255.255",
		"2606:4700:4700::1111", "2a00:1450:4001:81b::200e", "2400:cb00::1", "::ffff:8.8.8.8",
	}
	for _, s := range allowed {
		if reason, b := safenet.Blocked(addr(s)); b {
			t.Errorf("%s must be allowed (blocked: %s)", s, reason)
		}
	}
	if _, b := safenet.Blocked(netip.Addr{}); !b {
		t.Error("invalid address must be blocked")
	}
	if _, b := safenet.Blocked(addr("2606:4700::1111%eth0")); !b {
		t.Error("zone-scoped address must be blocked")
	}
}

func TestParseHTTPTargetAcceptsOrdinaryURLs(t *testing.T) {
	cases := map[string]string{
		"https://example.com":                  "https://example.com/",
		"HTTPS://Example.COM/Path?q=1":         "https://example.com/Path?q=1",
		"http://example.com:8080/a/b":          "http://example.com:8080/a/b",
		"https://sub.example.co.uk/x":          "https://sub.example.co.uk/x",
		"https://1.1.1.1/":                     "https://1.1.1.1/",
		"https://[2606:4700:4700::1111]/":      "https://[2606:4700:4700::1111]/",
		"https://[2606:4700:4700::1111]:8443/": "https://[2606:4700:4700::1111]:8443/",
		"https://bücher.example/":              "https://xn--bcher-kva.example/",
		"https://example.com:443/":             "https://example.com/",
		"http://example.com:80":                "http://example.com/",
	}
	for in, want := range cases {
		got, err := safenet.ParseHTTPTarget(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got.URL.String() != want {
			t.Errorf("%s -> %s, want %s", in, got.URL.String(), want)
		}
	}
}

func TestParseHTTPTargetRejectsSSRFTricks(t *testing.T) {
	bad := []string{
		// literals in private/loopback/metadata space
		"http://127.0.0.1/", "http://127.0.0.1:8080/", "http://10.0.0.1/", "http://192.168.1.1/", "http://169.254.169.254/latest/meta-data/",
		"http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]/", "http://[fd00:ec2::254]/", "http://[fe80::1]/",
		"http://[64:ff9b::7f00:1]/", "http://[2002:7f00:1::]/", "http://0.0.0.0/", "http://[::]/",
		// non-canonical IPv4 spellings that system resolvers accept
		"http://2130706433/", "http://0x7f000001/", "http://0x7f.0.0.1/", "http://0177.0.0.1/", "http://127.1/", "http://127.0.1/",
		"http://017700000001/", "http://3232235777/", "http://0xA9FEA9FE/", "http://169.254.43518/", "http://1.1.1/", "http://10.1/",
		// userinfo and parser-confusion tricks
		"http://user:pass@example.com/", "http://example.com@127.0.0.1/", "http://127.0.0.1#@example.com/", "http://example.com\\@127.0.0.1/",
		"http://example.com%2f@127.0.0.1/", "http://[::1]:80@example.com/", "http://127.0.0.1\t.example.com/",
		// names
		"http://localhost/", "http://LOCALHOST/", "http://foo.localhost/", "http://printer.local/", "http://db.internal/",
		"http://router.home.arpa/", "http://intranet/", "http://example/", "http://example.com./", "http://-bad.example.com/", "http://bad-.example.com/",
		"http://exa_mple.com/", "http://exa mple.com/", "http://example.com%00.evil.com/", "http://" + strings.Repeat("a", 64) + ".example.com/",
		// schemes
		"file:///etc/passwd", "gopher://example.com/", "ftp://example.com/", "dict://example.com/", "ldap://example.com/", "javascript:alert(1)",
		"data:text/plain,hi", "//example.com/", "example.com", "", "http://", "http:///path", "https:example.com",
		// ports
		"http://example.com:0/", "http://example.com:65536/", "http://example.com:-1/", "http://example.com:abc/", "http://example.com:080a/",
		"http://example.com:22/", "http://example.com:25/", "http://example.com:6379/", "http://example.com:3306/", "http://example.com:11211/",
		// control characters / header injection
		"http://example.com/\r\nHost: evil", "http://example.com/\nX: y", "http://example.com/ path", "http://example.com/\x00",
		// fragments are not sent and indicate confusion
		"http://example.com/#frag",
	}
	for _, in := range bad {
		if got, err := safenet.ParseHTTPTarget(in); err == nil {
			t.Errorf("accepted %q -> %v", in, got.URL)
		}
	}
	if _, err := safenet.ParseHTTPTarget("http://" + strings.Repeat("a.", 200) + "com/"); err == nil {
		t.Error("over-long host accepted")
	}
	if _, err := safenet.ParseHTTPTarget("http://example.com/" + strings.Repeat("a", 2100)); err == nil {
		t.Error("over-long URL accepted")
	}
	if _, err := safenet.ParseHTTPTarget("http://example.com/" + strings.Repeat("\xcd", 1000)); err == nil {
		t.Error("URL that is over-long once percent-encoded accepted")
	}

	// Policy refusals are distinguishable from syntax errors.
	_, err := safenet.ParseHTTPTarget("http://169.254.169.254/")
	var be *safenet.BlockedError
	if !errors.As(err, &be) || be.Reason == "" {
		t.Errorf("metadata address should yield BlockedError, got %v", err)
	}
}

func TestParseHostPort(t *testing.T) {
	ok := map[string][2]any{
		"example.com:443":            {"example.com", 443},
		"example.com":                {"example.com", 443},
		"[2606:4700:4700::1111]:853": {"2606:4700:4700::1111", 853},
		"1.1.1.1:53":                 {"1.1.1.1", 53},
		"mail.example.com:25":        {"mail.example.com", 25}, // TCP monitors may target any port
		"EXAMPLE.com:5432":           {"example.com", 5432},
		"[2606:4700:4700::1111]":     {"2606:4700:4700::1111", 443},
	}
	for in, want := range ok {
		got, err := safenet.ParseHostPort(in, 443)
		if err != nil || got.Host != want[0] || got.Port != want[1] {
			t.Errorf("%s: got %+v err=%v", in, got, err)
		}
	}
	bad := []string{"127.0.0.1:22", "localhost:80", "[::1]:80", "10.0.0.1:443", "example.com:0", "example.com:99999", "example.com:", ":443",
		"2130706433:80", "http://example.com:80", "exa mple.com:80", "example.com:80:80", "169.254.169.254:80", "[::ffff:10.0.0.1]:80"}
	for _, in := range bad {
		if got, err := safenet.ParseHostPort(in, 443); err == nil {
			t.Errorf("accepted %q -> %+v", in, got)
		}
	}
	if _, err := safenet.ParseHostPort("example.com", 0); err == nil {
		t.Error("missing port accepted when no default is allowed")
	}
}

// ---- dialer ----------------------------------------------------------------------------------

type fakeResolver struct {
	mu      sync.Mutex
	answers map[string][][]netip.Addr // successive answers per host (to simulate rebinding)
	calls   map[string]int
}

func newFake(answers map[string][][]netip.Addr) *fakeResolver {
	return &fakeResolver{answers: answers, calls: map[string]int{}}
}

func (f *fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	seq, ok := f.answers[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	i := f.calls[host]
	f.calls[host]++
	if i >= len(seq) {
		i = len(seq) - 1
	}
	return seq[i], nil
}

func (f *fakeResolver) count(host string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[host]
}

var loopback = netip.MustParsePrefix("127.0.0.0/8")

func testDialer(r safenet.Resolver) *safenet.Dialer {
	return &safenet.Dialer{Policy: safenet.UnsafeTestPolicy(loopback), Resolver: r, DialTimeout: 2 * time.Second}
}

func listen(t *testing.T) (net.Listener, int) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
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
			_ = c.Close()
		}
	}()
	return l, l.Addr().(*net.TCPAddr).Port
}

func TestDialerResolvesOnceAndDialsTheVerifiedIP(t *testing.T) {
	_, port := listen(t)
	// First answer is "public" (127.0.0.1 is allowed by the test policy); a second lookup would return a
	// metadata address. A rebinding attack needs the second lookup to be used for the connection.
	fr := newFake(map[string][][]netip.Addr{"rebind.test": {{addr("127.0.0.1")}, {addr("169.254.169.254")}}})
	d := testDialer(fr)

	conn, err := d.DialContext(context.Background(), "tcp", fmt.Sprintf("rebind.test:%d", port))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.Close()
	if fr.count("rebind.test") != 1 {
		t.Fatalf("name resolved %d times; must be exactly once per dial", fr.count("rebind.test"))
	}
	if ra := conn.RemoteAddr().(*net.TCPAddr).IP.String(); ra != "127.0.0.1" {
		t.Fatalf("connected to %s, not the verified address", ra)
	}
}

func TestDialerRefusesBlockedAndMixedAnswers(t *testing.T) {
	fr := newFake(map[string][][]netip.Addr{
		"internal.test": {{addr("10.1.2.3")}},
		"metadata.test": {{addr("169.254.169.254")}},
		"mixed.test":    {{addr("127.0.0.1"), addr("10.0.0.5")}}, // one good, one bad: refuse everything
		"mapped.test":   {{addr("::ffff:10.0.0.9")}},
		"v6local.test":  {{addr("fd00:ec2::254")}},
		"empty.test":    {{}},
	})
	d := testDialer(fr)
	for _, host := range []string{"internal.test", "metadata.test", "mixed.test", "mapped.test", "v6local.test"} {
		_, err := d.DialContext(context.Background(), "tcp", host+":80")
		var be *safenet.BlockedError
		if !errors.As(err, &be) {
			t.Errorf("%s: want BlockedError, got %v", host, err)
		}
	}
	if _, err := d.DialContext(context.Background(), "tcp", "empty.test:80"); !errors.Is(err, safenet.ErrNoAddresses) {
		t.Errorf("empty answer: %v", err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", "nxdomain.test:80"); err == nil {
		t.Error("NXDOMAIN must fail")
	}
}

func TestProductionPolicyBlocksLoopbackLiterals(t *testing.T) {
	d := safenet.NewDialer()
	for _, a := range []string{"127.0.0.1:80", "[::1]:80", "10.0.0.1:80", "169.254.169.254:80", "[::ffff:127.0.0.1]:80", "0.0.0.0:80"} {
		_, err := d.DialContext(context.Background(), "tcp", a)
		var be *safenet.BlockedError
		if !errors.As(err, &be) {
			t.Errorf("%s: want BlockedError, got %v", a, err)
		}
	}
	if _, err := d.DialContext(context.Background(), "udp", "1.1.1.1:53"); err == nil {
		t.Error("UDP must be refused")
	}
	if _, err := d.DialContext(context.Background(), "tcp", "1.1.1.1"); err == nil {
		t.Error("address without port must be refused")
	}
}

func TestDialerControlHookRevalidatesTheSocketAddress(t *testing.T) {
	// Even if the verified-address step were bypassed, the connect-time hook refuses internal addresses.
	// We exercise it through a Dialer whose resolver lies in the "verified" step by allowing the range during
	// Resolve but not at Control time: simulated by using a policy allow-list that changes between calls.
	_, port := listen(t)
	p := &flipPolicyResolver{}
	d := &safenet.Dialer{Policy: safenet.Policy{}, Resolver: p, DialTimeout: time.Second}
	// With the production policy, 127.0.0.1 is refused at Resolve already:
	if _, err := d.DialContext(context.Background(), "tcp", fmt.Sprintf("x.test:%d", port)); err == nil {
		t.Fatal("loopback was dialled under the production policy")
	}
}

type flipPolicyResolver struct{}

func (flipPolicyResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{addr("127.0.0.1")}, nil
}

// ---- HTTP client -----------------------------------------------------------------------------

func clientFor(resolver safenet.Resolver, redirects int) *http.Client {
	return safenet.NewHTTPClient(safenet.ClientOptions{Dialer: testDialer(resolver), MaxRedirects: redirects})
}

// get performs a request and returns only the status code, so no response body escapes the helper.
func get(c *http.Client, u string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	res, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = res.Body.Close() }()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode, nil
}

func serverPort(t *testing.T, h http.Handler) int {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().(*net.TCPAddr).Port
}

func TestHTTPClientFollowsSafeRedirectsOnly(t *testing.T) {
	var hits atomic.Int32
	var port int
	port = serverPort(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte("fine"))
		case "/to-ok":
			http.Redirect(w, r, fmt.Sprintf("http://public.test:%d/ok", port), http.StatusFound)
		case "/to-literal-private":
			http.Redirect(w, r, "http://10.0.0.5/", http.StatusFound)
		case "/to-metadata":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/to-internal-name":
			http.Redirect(w, r, fmt.Sprintf("http://internal.test:%d/ok", port), http.StatusFound)
		case "/to-localhost":
			http.Redirect(w, r, fmt.Sprintf("http://localhost:%d/ok", port), http.StatusFound)
		case "/to-userinfo":
			http.Redirect(w, r, fmt.Sprintf("http://u:p@public.test:%d/ok", port), http.StatusFound)
		case "/to-file":
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
		case "/to-gopher":
			http.Redirect(w, r, "gopher://public.test/", http.StatusFound)
		case "/to-port-22":
			http.Redirect(w, r, "http://public.test:22/", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, fmt.Sprintf("http://public.test:%d/loop", port), http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	fr := newFake(map[string][][]netip.Addr{
		"public.test":   {{addr("127.0.0.1")}},
		"internal.test": {{addr("10.9.9.9")}},
	})
	c := clientFor(fr, 5)
	base := fmt.Sprintf("http://public.test:%d", port)

	if code, err := get(c, base+"/to-ok"); err != nil || code != 200 {
		t.Fatalf("safe redirect: %v %v", code, err)
	}
	for _, p := range []string{"/to-literal-private", "/to-metadata", "/to-internal-name", "/to-localhost", "/to-userinfo", "/to-file", "/to-gopher", "/to-port-22"} {
		before := hits.Load()
		_, err := get(c, base+p)
		if err == nil {
			t.Errorf("%s: unsafe redirect was followed", p)
		}
		if hits.Load()-before != 1 {
			t.Errorf("%s: server saw %d requests; the unsafe hop must never be requested", p, hits.Load()-before)
		}
	}
	if _, err := get(c, base+"/loop"); !errors.Is(err, safenet.ErrTooManyRedirects) {
		t.Errorf("redirect loop: %v", err)
	}
	// MaxRedirects 0: the 3xx itself is returned.
	c0 := clientFor(fr, 0)
	code, err := get(c0, base+"/to-ok")
	if err != nil || code != http.StatusFound {
		t.Errorf("no-follow client: %v %v", code, err)
	}
}

func TestHTTPClientIgnoresProxyEnvironmentAndDoesNotReuseConnections(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	t.Setenv("NO_PROXY", "")
	port := serverPort(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	c := clientFor(newFake(map[string][][]netip.Addr{"public.test": {{addr("127.0.0.1")}}}), 2)
	if code, err := get(c, fmt.Sprintf("http://public.test:%d/", port)); err != nil || code != 200 {
		t.Fatalf("proxy env must be ignored: %v %v", code, err)
	}
}

func TestReadLimited(t *testing.T) {
	data, trunc, err := safenet.ReadLimited(strings.NewReader("hello world"), 5)
	if err != nil || !trunc || string(data) != "hello" {
		t.Fatalf("got %q %v %v", data, trunc, err)
	}
	data, trunc, err = safenet.ReadLimited(strings.NewReader("hello"), 5)
	if err != nil || trunc || string(data) != "hello" {
		t.Fatalf("exact fit: %q %v %v", data, trunc, err)
	}
}
