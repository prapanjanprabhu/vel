package safenet

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// Syntax errors for targets (distinct from BlockedError, which is a policy decision on a resolved IP).
var (
	ErrInvalidTarget = errors.New("invalid target")
)

const (
	maxURLLen  = 2048
	maxHostLen = 253
)

// Target is a validated destination.
type Target struct {
	Scheme string     // "http" or "https" ("" for host:port targets)
	Host   string     // lower-case ASCII (IDNA) name, or canonical IP literal without brackets/zone
	Port   int        // 1..65535 (defaults applied for http/https)
	IP     netip.Addr // set when Host is an IP literal
	URL    *url.URL   // set for http/https targets, userinfo-free
}

// HostPort returns "host:port" with IPv6 literals bracketed.
func (t *Target) HostPort() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// internalSuffixes are rejected by name for friendlier errors; the IP check remains the real control
// because any name can resolve anywhere.
var internalSuffixes = []string{".localhost", ".local", ".internal", ".localdomain", ".home.arpa", ".lan", ".intranet", ".corp", ".private"}

// ValidateHost normalises a host name or IP literal (no brackets, no port).
func ValidateHost(host string) (normalized string, ip netip.Addr, err error) {
	if host == "" || len(host) > maxHostLen {
		return "", netip.Addr{}, fmt.Errorf("%w: host is empty or too long", ErrInvalidTarget)
	}
	for _, r := range host {
		if r <= 0x20 || r == 0x7f || r == '\\' || r == '/' || r == '@' || r == '?' || r == '#' || r == '%' {
			return "", netip.Addr{}, fmt.Errorf("%w: illegal character in host", ErrInvalidTarget)
		}
	}

	if strings.Contains(host, ":") { // IPv6 literal (brackets already stripped)
		a, err := netip.ParseAddr(host)
		if err != nil || !a.Is6() {
			return "", netip.Addr{}, fmt.Errorf("%w: malformed IPv6 literal", ErrInvalidTarget)
		}
		return a.String(), a, nil
	}
	if a, err := netip.ParseAddr(host); err == nil { // canonical dotted-quad only (rejects leading zeros)
		return a.String(), a, nil
	}

	if looksNumeric(host) {
		return "", netip.Addr{}, fmt.Errorf("%w: non-canonical IP address form", ErrInvalidTarget)
	}
	if strings.HasSuffix(host, ".") {
		return "", netip.Addr{}, fmt.Errorf("%w: trailing dot", ErrInvalidTarget)
	}

	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", netip.Addr{}, fmt.Errorf("%w: not a valid domain name", ErrInvalidTarget)
	}
	ascii = strings.ToLower(ascii)
	// IDNA can map look-alike characters (e.g. fullwidth digits) onto ASCII digits: judge the result too.
	if a, err := netip.ParseAddr(ascii); err == nil {
		return a.String(), a, nil
	}
	if looksNumeric(ascii) {
		return "", netip.Addr{}, fmt.Errorf("%w: non-canonical IP address form", ErrInvalidTarget)
	}
	if len(ascii) > maxHostLen || !strings.Contains(ascii, ".") && ascii != "localhost" {
		// Single-label names resolve via search domains on the resolver host: refuse them.
		return "", netip.Addr{}, fmt.Errorf("%w: host must be a fully-qualified domain name", ErrInvalidTarget)
	}
	for _, label := range strings.Split(ascii, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", netip.Addr{}, fmt.Errorf("%w: invalid domain label", ErrInvalidTarget)
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", netip.Addr{}, fmt.Errorf("%w: invalid domain label", ErrInvalidTarget)
			}
		}
	}
	if ascii == "localhost" {
		return "", netip.Addr{}, &BlockedError{Host: ascii, Reason: "loopback"}
	}
	for _, s := range internalSuffixes {
		if strings.HasSuffix(ascii, s) {
			return "", netip.Addr{}, &BlockedError{Host: ascii, Reason: "internal-only domain suffix"}
		}
	}
	return ascii, netip.Addr{}, nil
}

// looksNumeric reports whether a system resolver could read host as an IPv4 address (2130706433, 0177.0.0.1,
// 0x7f.1, 127.1): its last label is all digits or 0x-hex. Real top-level domains are never numeric.
func looksNumeric(host string) bool {
	last := host[strings.LastIndexByte(host, '.')+1:]
	return isAllDigits(last) || (len(last) >= 2 && (last[:2] == "0x" || last[:2] == "0X"))
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// deniedHTTPPorts are well-known non-HTTP services. An HTTP request to them is at best useless and at worst a
// protocol-smuggling vector; TCP monitors (which send nothing) may still target them.
var deniedHTTPPorts = map[int]bool{
	7: true, 9: true, 11: true, 13: true, 15: true, 17: true, 19: true, 20: true, 21: true, 22: true, 23: true,
	25: true, 37: true, 42: true, 43: true, 53: true, 69: true, 77: true, 79: true, 87: true, 95: true,
	101: true, 102: true, 103: true, 104: true, 109: true, 110: true, 111: true, 113: true, 115: true,
	117: true, 119: true, 123: true, 135: true, 137: true, 139: true, 143: true, 161: true, 179: true,
	389: true, 427: true, 445: true, 465: true, 512: true, 513: true, 514: true, 515: true, 526: true,
	530: true, 531: true, 532: true, 540: true, 548: true, 554: true, 556: true, 563: true, 587: true,
	601: true, 636: true, 989: true, 990: true, 993: true, 995: true, 1080: true, 1433: true, 1521: true,
	1723: true, 2049: true, 2375: true, 2376: true, 3128: true, 3306: true, 3389: true, 4190: true,
	5060: true, 5061: true, 5432: true, 5900: true, 6379: true, 6665: true, 6666: true, 6667: true,
	6668: true, 6669: true, 6697: true, 9200: true, 10080: true, 11211: true, 27017: true,
}

// ParseHTTPTarget validates an http(s) URL used by HTTP/keyword monitors, webhooks and redirect hops.
func ParseHTTPTarget(raw string) (*Target, error) {
	if raw == "" || len(raw) > maxURLLen {
		return nil, fmt.Errorf("%w: URL is empty or too long", ErrInvalidTarget)
	}
	for _, r := range raw {
		if r < 0x21 || r == 0x7f { // controls and spaces (incl. CR/LF header-injection attempts)
			return nil, fmt.Errorf("%w: URL contains whitespace or control characters", ErrInvalidTarget)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL", ErrInvalidTarget)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: only http and https are supported", ErrInvalidTarget)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: credentials in URLs are not allowed", ErrInvalidTarget)
	}
	if u.Opaque != "" || u.Host == "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: malformed URL", ErrInvalidTarget)
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			return nil, fmt.Errorf("%w: invalid port", ErrInvalidTarget)
		}
		port = n
	}
	if deniedHTTPPorts[port] {
		return nil, fmt.Errorf("%w: port %d is not allowed for HTTP checks", ErrInvalidTarget, port)
	}
	host, ip, err := ValidateHost(u.Hostname())
	if err != nil {
		return nil, err
	}
	if ip.IsValid() {
		if reason, blocked := Blocked(ip); blocked {
			return nil, &BlockedError{Host: host, Reason: reason}
		}
	}
	// Re-serialise from validated parts so what we store (and request) is exactly what we validated.
	norm := &url.URL{Scheme: scheme, Host: hostForURL(host, ip, port, scheme), Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery}
	if u.Path == "" {
		norm.Path, norm.RawPath = "/", ""
	}
	// Percent-encoding can triple the length, so the limit applies to the normalised form as well.
	s := norm.String()
	if len(s) > maxURLLen {
		return nil, fmt.Errorf("%w: URL is too long once encoded", ErrInvalidTarget)
	}
	norm2, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL", ErrInvalidTarget)
	}
	return &Target{Scheme: scheme, Host: host, Port: port, IP: ip, URL: norm2}, nil
}

func hostForURL(host string, ip netip.Addr, port int, scheme string) string {
	h := host
	if ip.IsValid() && ip.Is6() {
		h = "[" + host + "]"
	}
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		return h
	}
	return h + ":" + strconv.Itoa(port)
}

// ParseHostPort validates "host:port" (or "[v6]:port") for TCP and SSL monitors. defaultPort 0 means required.
func ParseHostPort(raw string, defaultPort int) (*Target, error) {
	if raw == "" || len(raw) > maxHostLen+8 {
		return nil, fmt.Errorf("%w: empty or too long", ErrInvalidTarget)
	}
	host, portStr, hasPort := raw, "", false
	if strings.HasPrefix(raw, "[") {
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			if !strings.HasSuffix(raw, "]") {
				return nil, fmt.Errorf("%w: malformed host:port", ErrInvalidTarget)
			}
			h, p = strings.Trim(raw, "[]"), ""
		} else {
			hasPort = true
		}
		host, portStr = h, p
	} else if i := strings.LastIndexByte(raw, ':'); i >= 0 && strings.Count(raw, ":") == 1 {
		host, portStr, hasPort = raw[:i], raw[i+1:], true
	}
	port := defaultPort
	if hasPort && portStr == "" {
		return nil, fmt.Errorf("%w: empty port", ErrInvalidTarget)
	}
	if portStr != "" {
		n, err := strconv.Atoi(portStr)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != portStr {
			return nil, fmt.Errorf("%w: invalid port", ErrInvalidTarget)
		}
		port = n
	}
	if port == 0 {
		return nil, fmt.Errorf("%w: a port is required", ErrInvalidTarget)
	}
	h, ip, err := ValidateHost(host)
	if err != nil {
		return nil, err
	}
	if ip.IsValid() {
		if reason, blocked := Blocked(ip); blocked {
			return nil, &BlockedError{Host: h, Reason: reason}
		}
	}
	return &Target{Host: h, Port: port, IP: ip}, nil
}
