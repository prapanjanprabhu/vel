// Package watch implements the probes behind Vel's domain and website security watch: ownership proofs, DNS
// snapshots, domain expiry (RDAP), TLS inspection, security headers, page-content fingerprints, Certificate
// Transparency lookups and an opt-in TCP port check.
//
// Every probe that talks to a customer-controlled or third-party host goes through pkg/safenet (SSRF-safe
// resolution, no redirects to internal targets, size and time caps). Probes return plain data; the rules that turn
// data into findings are pure functions in this package so they can be tested and explained without a network.
//
// Passive vs active: DNS lookups, RDAP and CT queries only talk to public infrastructure services and never
// contact the customer's server. TLS inspection, header and content fetches and port checks are active: they
// send requests to the customer's host, so they run only for domains whose ownership was proven.
package watch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/vel-app/vel/pkg/safenet"
)

// UserAgent identifies Vel's probes to site operators.
const UserAgent = "VelSecurityWatch/1.0"

// Severity levels of a finding. Rules with SevInfo are shown in reports but never raised as findings.
const (
	SevInfo   = "info"
	SevLow    = "low"
	SevMedium = "medium"
	SevHigh   = "high"
)

// Rule is one explainable check result: why a score went down or why a finding exists.
type Rule struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	Points   int    `json:"points,omitempty"` // points deducted (or not earned)
}

// DialFunc opens a connection; production uses (*safenet.Dialer).DialContext.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// ErrInvalidHost is returned for hostnames that cannot be watched.
var ErrInvalidHost = errors.New("invalid domain")

// NormalizeHostname validates a domain to watch: a plain, fully qualified, public-looking DNS name (IDNs become
// punycode). IP literals, single labels, internal suffixes and reserved hosts are refused.
func NormalizeHostname(raw string, reserved []string) (string, error) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	host, ip, err := safenet.ValidateHost(raw)
	if err != nil {
		var blocked *safenet.BlockedError
		if errors.As(err, &blocked) {
			return "", fmt.Errorf("%w: that name is not allowed (%s)", ErrInvalidHost, blocked.Reason)
		}
		return "", fmt.Errorf("%w: %s", ErrInvalidHost, strings.TrimPrefix(err.Error(), safenet.ErrInvalidTarget.Error()+": "))
	}
	if ip.IsValid() {
		return "", fmt.Errorf("%w: use a domain name, not an IP address", ErrInvalidHost)
	}
	if strings.HasPrefix(host, "_") || strings.Contains(host, "..") || !strings.Contains(host, ".") {
		return "", fmt.Errorf("%w: not a valid domain name", ErrInvalidHost)
	}
	for _, rh := range reserved {
		if host == rh || strings.HasSuffix(host, "."+rh) {
			return "", fmt.Errorf("%w: that domain is reserved", ErrInvalidHost)
		}
	}
	return host, nil
}

// Clock lets tests control time.
type Clock func() time.Time

func (c Clock) now() time.Time {
	if c == nil {
		return time.Now()
	}
	return c()
}
