// Package safenet is the single, audited gateway for every outbound connection whose destination is
// influenced by a tenant (ADR-0009): monitor targets, webhook URLs, SSL/TCP checks, redirects.
//
// Defence in depth, in order:
//  1. Strict target syntax (no userinfo, no numeric-IP tricks, IDNA-normalised names).
//  2. DNS is resolved once; every returned address must be globally routable or the whole target is
//     refused (a mixed public/internal answer is an attack signature).
//  3. The connection goes to a verified IP, never to the name again (no rebinding window).
//  4. A net.Dialer Control hook re-validates the *actual* socket address immediately before connect.
//  5. Redirects are capped and each hop goes through 1-4 again; responses are size- and time-bounded.
package safenet

import (
	"fmt"
	"net/netip"
)

// IPv4: everything that is not ordinary public unicast space.
var blockedV4 = []struct {
	p      netip.Prefix
	reason string
}{
	{netip.MustParsePrefix("0.0.0.0/8"), "this-network address"},
	{netip.MustParsePrefix("10.0.0.0/8"), "private network (RFC 1918)"},
	{netip.MustParsePrefix("100.64.0.0/10"), "carrier-grade NAT"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local / cloud metadata"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private network (RFC 1918)"},
	{netip.MustParsePrefix("192.0.0.0/24"), "IETF protocol assignments"},
	{netip.MustParsePrefix("192.0.2.0/24"), "documentation range"},
	{netip.MustParsePrefix("192.88.99.0/24"), "6to4 relay anycast"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private network (RFC 1918)"},
	{netip.MustParsePrefix("198.18.0.0/15"), "benchmarking range"},
	{netip.MustParsePrefix("198.51.100.0/24"), "documentation range"},
	{netip.MustParsePrefix("203.0.113.0/24"), "documentation range"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved / broadcast"},
}

// IPv6 is an allow-list: only global unicast 2000::/3 minus the ranges below can be reached.
var globalUnicastV6 = netip.MustParsePrefix("2000::/3")

var blockedV6 = []struct {
	p      netip.Prefix
	reason string
}{
	{netip.MustParsePrefix("2001::/23"), "IETF protocol assignments (incl. Teredo)"},
	{netip.MustParsePrefix("2001:db8::/32"), "documentation range"},
	{netip.MustParsePrefix("2002::/16"), "6to4 (embeds IPv4)"},
	{netip.MustParsePrefix("3fff::/20"), "documentation range"},
}

// Blocked reports whether a may not be contacted, with a human-readable reason that is safe to show to
// the tenant who supplied the target. IPv4-mapped IPv6 addresses are unwrapped and judged as IPv4.
func Blocked(a netip.Addr) (reason string, blocked bool) {
	if !a.IsValid() {
		return "invalid address", true
	}
	if a.Zone() != "" {
		return "scoped (zone) address", true
	}
	a = a.Unmap()
	if a.Is4() {
		for _, b := range blockedV4 {
			if b.p.Contains(a) {
				return b.reason, true
			}
		}
		return "", false
	}
	if !globalUnicastV6.Contains(a) {
		// ::/128 unspecified, ::1 loopback, ::ffff:0:0/96 mapped (handled above), 64:ff9b::/96 NAT64,
		// fc00::/7 unique local (includes the AWS fd00:ec2::254 metadata address), fe80::/10 link-local,
		// fec0::/10 site-local, ff00::/8 multicast: none are in 2000::/3.
		return "not a global unicast IPv6 address", true
	}
	for _, b := range blockedV6 {
		if b.p.Contains(a) {
			return b.reason, true
		}
	}
	return "", false
}

// BlockedError is returned when a destination is refused; it never wraps a lower-level network error,
// so callers can tell a policy refusal from a connectivity failure.
type BlockedError struct {
	Host   string
	Reason string
}

func (e *BlockedError) Error() string { return fmt.Sprintf("destination not allowed: %s", e.Reason) }

// Policy decides which addresses may be contacted. The zero value is the production policy.
type Policy struct {
	// allow punches holes in the block list. It is unexported on purpose: only UnsafeTestPolicy can set it,
	// and a Semgrep rule forbids that constructor outside _test.go files.
	allow []netip.Prefix
}

// UnsafeTestPolicy returns a policy that additionally permits the given ranges (e.g. 127.0.0.0/8 so tests can
// talk to httptest servers). NEVER use outside tests; CI fails the build if it appears in non-test code.
func UnsafeTestPolicy(allow ...netip.Prefix) Policy { return Policy{allow: allow} }

// Blocked applies the policy to a.
func (p Policy) Blocked(a netip.Addr) (string, bool) {
	for _, ok := range p.allow {
		if ok.Contains(a.Unmap()) {
			return "", false
		}
	}
	return Blocked(a)
}
