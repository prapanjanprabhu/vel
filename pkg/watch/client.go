package watch

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"time"

	"github.com/vel-app/vel/pkg/safenet"
)

// Defaults for the production endpoints.
const (
	DefaultCTBase        = "https://crt.sh"
	DefaultRDAPBootstrap = "https://data.iana.org/rdap/dns.json"
)

// Client is the production implementation of every probe. All network access to hosts goes through one
// safenet.Dialer, so the SSRF policy is identical for ownership proofs, TLS inspection, page fetches, CT, RDAP and
// port checks.
type Client struct {
	Dialer *safenet.Dialer
	DNS    DNS
	CT     *CTClient
	RDAP   *RDAPClient
	Roots  *x509.CertPool // nil = system roots
	Clock  Clock

	follow, noFollow *http.Client
	PortGap          time.Duration // pause between port attempts (default 100 ms)
}

// NewClient builds a Client. ctBase and rdapBootstrap may be empty to use the defaults.
func NewClient(d *safenet.Dialer, ctBase, rdapBootstrap string) *Client {
	if d == nil {
		d = safenet.NewDialer()
	}
	if ctBase == "" {
		ctBase = DefaultCTBase
	}
	if rdapBootstrap == "" {
		rdapBootstrap = DefaultRDAPBootstrap
	}
	c := &Client{
		Dialer:   d,
		DNS:      &net.Resolver{PreferGo: true},
		follow:   safenet.NewHTTPClient(safenet.ClientOptions{Dialer: d, MaxRedirects: 3}),
		noFollow: safenet.NewHTTPClient(safenet.ClientOptions{Dialer: d, MaxRedirects: 0}),
	}
	c.CT = &CTClient{Base: ctBase, HTTP: c.follow}
	c.RDAP = &RDAPClient{Bootstrap: rdapBootstrap, HTTP: c.follow}
	return c
}

// UseHTTPClients replaces the HTTP clients (tests point them at local servers).
func (c *Client) UseHTTPClients(follow, noFollow *http.Client) {
	c.follow, c.noFollow = follow, noFollow
	c.CT.HTTP, c.RDAP.HTTP = follow, follow
}

// ProofDNS checks the DNS ownership proof.
func (c *Client) ProofDNS(ctx context.Context, host, token string) Outcome {
	return CheckDNSProof(ctx, c.DNS, host, token)
}

// ProofHTTP checks the HTTP file ownership proof.
func (c *Client) ProofHTTP(ctx context.Context, host, token string) Outcome {
	return CheckHTTPProof(ctx, c.follow, host, token)
}

// Records snapshots DNS records (passive).
func (c *Client) Records(ctx context.Context, host string, types []string) (Records, error) {
	return SnapshotDNS(ctx, c.DNS, host, types)
}

// TLS inspects the TLS service on port 443 (active).
func (c *Client) TLS(ctx context.Context, host string) (*TLSReport, error) {
	return InspectTLS(ctx, c.Dialer.DialContext, host, c.Roots, c.Clock.now())
}

// Headers fetches the front page headers (active).
func (c *Client) Headers(ctx context.Context, host string) (*HeaderResult, error) {
	return FetchHeaders(ctx, c.follow, c.noFollow, host)
}

// Page fingerprints one path (active).
func (c *Client) Page(ctx context.Context, host, path string) (*Page, error) {
	return FetchPage(ctx, c.follow, host, path)
}

// Certificates lists CT-logged certificates (passive).
func (c *Client) Certificates(ctx context.Context, host string) ([]CTCert, error) {
	return c.CT.Certs(ctx, host)
}

// Expiry looks up the registration expiry (passive).
func (c *Client) Expiry(ctx context.Context, host string) (*Expiry, error) {
	return c.RDAP.Expiry(ctx, host)
}

// Ports checks the fixed port list (active, opt-in).
func (c *Client) Ports(ctx context.Context, host string) (*PortResult, error) {
	gap := c.PortGap
	if gap <= 0 {
		gap = 100 * time.Millisecond
	}
	return ScanPorts(ctx, c.Dialer, host, DefaultPorts, 3*time.Second, gap)
}
