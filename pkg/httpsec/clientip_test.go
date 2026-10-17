package httpsec_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/vel-app/vel/pkg/httpsec"
)

func TestClientIPTrustsForwardedHeaderOnlyFromProxies(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	mk := func(remote, xff string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return r
	}
	cases := []struct{ remote, xff, want string }{
		{"203.0.113.9:1", "1.2.3.4", "203.0.113.9"},              // untrusted peer: header ignored (spoofing)
		{"10.0.0.5:1", "198.51.100.7", "198.51.100.7"},           // trusted proxy: use header
		{"10.0.0.5:1", "6.6.6.6, 198.51.100.7", "198.51.100.7"},  // attacker-prepended entry ignored
		{"10.0.0.5:1", "198.51.100.7, 10.0.0.9", "198.51.100.7"}, // chain of trusted proxies
		{"10.0.0.5:1", "", "10.0.0.5"},                           // no header
		{"10.0.0.5:1", "not-an-ip", "10.0.0.5"},                  // garbage ignored
		{"[::ffff:203.0.113.9]:1", "1.2.3.4", "203.0.113.9"},     // IPv4-mapped normalised
		{"[2001:db8::1]:1", "1.2.3.4", "2001:db8::1"},            // IPv6 untrusted
	}
	for _, c := range cases {
		if got := httpsec.ClientIP(mk(c.remote, c.xff), trusted); got != c.want {
			t.Errorf("ClientIP(%s, %q) = %s, want %s", c.remote, c.xff, got, c.want)
		}
	}
}
