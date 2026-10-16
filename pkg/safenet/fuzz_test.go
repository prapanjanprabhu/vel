package safenet_test

import (
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/vel-app/vel/pkg/safenet"
)

// FuzzBlocked checks properties that do not depend on our own block table: whatever the standard library
// considers special-purpose must be blocked, and IPv4-mapped addresses must be judged as their IPv4 form.
func FuzzBlocked(f *testing.F) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "::1", "::ffff:127.0.0.1", "2606:4700::1", "8.8.8.8", "fd00:ec2::254", "64:ff9b::1"} {
		a := netip.MustParseAddr(s)
		b := a.As16()
		f.Add(b[:])
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) != 16 {
			return
		}
		a := netip.AddrFrom16([16]byte(raw))
		_, blocked := safenet.Blocked(a)
		u := a.Unmap()
		if _, b2 := safenet.Blocked(u); b2 != blocked {
			t.Fatalf("%s: mapped and unmapped verdicts differ", a)
		}
		special := u.IsLoopback() || u.IsPrivate() || u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() ||
			u.IsInterfaceLocalMulticast() || u.IsMulticast() || u.IsUnspecified()
		if special && !blocked {
			t.Fatalf("%s is special-purpose per net/netip but was allowed", a)
		}
		if !blocked && u.Is6() && !u.IsGlobalUnicast() {
			t.Fatalf("%s allowed but is not global unicast", a)
		}
		if !blocked && u.Is4() {
			// Spot-check the well-known reserved blocks independently of the table.
			b := u.As4()
			switch {
			case b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224:
				t.Fatalf("%s allowed", a)
			case b[0] == 169 && b[1] == 254, b[0] == 192 && b[1] == 168, b[0] == 172 && b[1]&0xf0 == 16, b[0] == 100 && b[1]&0xc0 == 64:
				t.Fatalf("%s allowed", a)
			}
		}
	})
}

// FuzzParseHTTPTarget: anything accepted must be fully normalised, free of userinfo, point at an allowed
// destination and be a fixed point of the parser.
func FuzzParseHTTPTarget(f *testing.F) {
	for _, s := range []string{
		"https://example.com", "http://127.0.0.1/", "http://2130706433/", "http://[::ffff:7f00:1]/", "http://a@b/",
		"http://example.com:8080/x?y=1", "https://bücher.example/", "http://0x7f.1/", "http://example.com/\r\n", "https://[::1]:443/",
		"http://exa%6dple.com/", "http://example.com%2f@127.0.0.1/", "http://169.254.169.254/", "//example.com", "http://１２７.０.０.１/",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		tg, err := safenet.ParseHTTPTarget(raw)
		if err != nil {
			return
		}
		if tg.URL.User != nil || (tg.URL.Scheme != "http" && tg.URL.Scheme != "https") || tg.URL.Fragment != "" {
			t.Fatalf("accepted unsafe URL %q -> %v", raw, tg.URL)
		}
		if tg.Port < 1 || tg.Port > 65535 {
			t.Fatalf("bad port %d for %q", tg.Port, raw)
		}
		if strings.ContainsAny(tg.URL.String(), " \t\r\n\x00") {
			t.Fatalf("whitespace survived in %q", tg.URL)
		}
		if tg.IP.IsValid() {
			if reason, blocked := safenet.Blocked(tg.IP); blocked {
				t.Fatalf("%q accepted but %s is blocked (%s)", raw, tg.IP, reason)
			}
		} else {
			if h := tg.URL.Hostname(); h != strings.ToLower(h) || strings.ContainsAny(h, "_ :@") || strings.HasSuffix(h, ".") {
				t.Fatalf("host %q not normalised for input %q", h, raw)
			}
			last := tg.Host[strings.LastIndexByte(tg.Host, '.')+1:]
			if _, err := url.ParseRequestURI("/" + last); err != nil || (last != "" && last[0] >= '0' && last[0] <= '9' && strings.Trim(last, "0123456789") == "") {
				t.Fatalf("numeric last label accepted: %q (%q)", tg.Host, raw)
			}
		}
		again, err := safenet.ParseHTTPTarget(tg.URL.String())
		if err != nil || again.URL.String() != tg.URL.String() {
			t.Fatalf("not idempotent: %q -> %q -> %v", raw, tg.URL, err)
		}
	})
}

// FuzzParseHostPort: accepted host:port targets never name a blocked IP literal and are normalised.
func FuzzParseHostPort(f *testing.F) {
	for _, s := range []string{"example.com:443", "[::1]:80", "127.0.0.1:22", "2130706433:80", "a:b:c", "[2606:4700::1]:853", ":::", "example.com:99999"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		tg, err := safenet.ParseHostPort(raw, 443)
		if err != nil {
			return
		}
		if tg.Port < 1 || tg.Port > 65535 || tg.Host == "" {
			t.Fatalf("bad result %+v for %q", tg, raw)
		}
		if tg.IP.IsValid() {
			if _, blocked := safenet.Blocked(tg.IP); blocked {
				t.Fatalf("%q accepted with blocked IP %s", raw, tg.IP)
			}
		}
		if again, err := safenet.ParseHostPort(tg.HostPort(), 443); err != nil || again.HostPort() != tg.HostPort() {
			t.Fatalf("not idempotent: %q -> %q -> %v", raw, tg.HostPort(), err)
		}
	})
}
