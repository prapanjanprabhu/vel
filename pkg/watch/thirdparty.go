package watch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/vel-app/vel/pkg/safenet"
)

// ---- Certificate Transparency ----------------------------------------------------------------

// CTCert is one logged certificate.
type CTCert struct {
	Serial    string    `json:"serial"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Names     []string  `json:"names"`
}

// CTClient queries a crt.sh-compatible search endpoint (passive: it never contacts the watched host). crt.sh is
// a free service run by Sectigo without an SLA; failures are recorded as scan errors and never raise findings.
type CTClient struct {
	Base string // e.g. https://crt.sh
	HTTP *http.Client
}

const maxCTBytes = 8 << 20

type ctRow struct {
	Serial    string `json:"serial_number"`
	Issuer    string `json:"issuer_name"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
	Names     string `json:"name_value"`
}

func parseCTTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05", time.RFC3339} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func (c *CTClient) query(ctx context.Context, q string) ([]ctRow, error) {
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	u := strings.TrimRight(c.Base, "/") + "/?output=json&q=" + url.QueryEscape(q)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, errors.New("certificate transparency lookup failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("certificate transparency lookup returned %d", resp.StatusCode)
	}
	body, truncated, err := safenet.ReadLimited(resp.Body, maxCTBytes)
	if err != nil || truncated {
		return nil, errors.New("certificate transparency response unreadable or too large")
	}
	var rows []ctRow
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, errors.New("certificate transparency response is not the expected JSON")
	}
	return rows, nil
}

// Certs returns the certificates logged for host and for a wildcard covering it, newest first, one per serial
// number (a certificate and its precertificate share a serial), at most 300.
func (c *CTClient) Certs(ctx context.Context, host string) ([]CTCert, error) {
	queries := []string{host}
	if parent := parentDomain(host); parent != "" {
		queries = append(queries, "*."+parent)
	}
	bySerial := map[string]CTCert{}
	for _, q := range queries {
		rows, err := c.query(ctx, q)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			s := strings.ToLower(strings.TrimSpace(r.Serial))
			if s == "" || len(s) > 80 {
				continue
			}
			var names []string
			for _, n := range strings.Split(r.Names, "\n") {
				if n = strings.ToLower(strings.TrimSpace(n)); n != "" && len(names) < 20 {
					names = append(names, truncate(n, 253))
				}
			}
			cert := CTCert{Serial: s, Issuer: truncate(r.Issuer, 200), NotBefore: parseCTTime(r.NotBefore), NotAfter: parseCTTime(r.NotAfter), Names: names}
			if _, dup := bySerial[s]; !dup {
				bySerial[s] = cert
			}
		}
	}
	out := make([]CTCert, 0, len(bySerial))
	for _, v := range bySerial {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].NotBefore.Equal(out[j].NotBefore) {
			return out[i].NotBefore.After(out[j].NotBefore)
		}
		return out[i].Serial < out[j].Serial
	})
	if len(out) > 300 {
		out = out[:300]
	}
	return out, nil
}

// parentDomain returns the parent of host if that parent is not a public suffix ("www.example.com" -> "example.com").
func parentDomain(host string) string {
	i := strings.IndexByte(host, '.')
	if i < 0 {
		return ""
	}
	parent := host[i+1:]
	if suffix, _ := publicsuffix.PublicSuffix(parent); suffix == parent {
		return ""
	}
	return parent
}

// ---- Domain expiry (RDAP) ---------------------------------------------------------------------

// Expiry is a registration expiry date from the registry.
type Expiry struct {
	Domain    string    `json:"domain"` // the registrable domain that was looked up
	ExpiresAt time.Time `json:"expires_at"`
	Registrar string    `json:"registrar,omitempty"`
}

// ErrNoRDAP means the registry for this TLD publishes no RDAP service (or no expiry date).
var ErrNoRDAP = errors.New("expiry date is not available from the registry")

// RDAPClient looks up registration data using the IANA bootstrap (RFC 9224) and the registry's RDAP service
// (RFC 9083). Passive: it talks to registries, not to the watched host.
type RDAPClient struct {
	Bootstrap string // https://data.iana.org/rdap/dns.json
	HTTP      *http.Client

	mu      sync.Mutex
	loaded  time.Time
	byTLD   map[string]string
	Clock   Clock
	baseTTL time.Duration
}

type bootstrapFile struct {
	Services [][][]string `json:"services"`
}

func (c *RDAPClient) fetch(ctx context.Context, u string, max int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/rdap+json, application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, errors.New("rdap request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrNoRDAP
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rdap returned %d", resp.StatusCode)
	}
	b, truncated, err := safenet.ReadLimited(resp.Body, max)
	if err != nil || truncated {
		return nil, errors.New("rdap response unreadable or too large")
	}
	return b, nil
}

func (c *RDAPClient) serviceFor(ctx context.Context, tld string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ttl := c.baseTTL
	if ttl == 0 {
		ttl = 24 * time.Hour
	}
	if c.byTLD == nil || c.Clock.now().Sub(c.loaded) > ttl {
		b, err := c.fetch(ctx, c.Bootstrap, 4<<20)
		if err != nil {
			return "", err
		}
		var f bootstrapFile
		if err := json.Unmarshal(b, &f); err != nil {
			return "", errors.New("rdap bootstrap is not the expected JSON")
		}
		m := map[string]string{}
		for _, svc := range f.Services {
			if len(svc) != 2 {
				continue
			}
			base := ""
			for _, u := range svc[1] {
				if strings.HasPrefix(u, "https://") { // never follow a registry onto plain HTTP
					base = u
					break
				}
			}
			if base == "" {
				continue
			}
			for _, t := range svc[0] {
				m[strings.ToLower(t)] = base
			}
		}
		c.byTLD, c.loaded = m, c.Clock.now()
	}
	base, ok := c.byTLD[tld]
	if !ok {
		return "", ErrNoRDAP
	}
	return base, nil
}

// Expiry looks up the registrable domain of host.
func (c *RDAPClient) Expiry(ctx context.Context, host string) (*Expiry, error) {
	reg, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return nil, ErrNoRDAP
	}
	tld := reg[strings.LastIndexByte(reg, '.')+1:]
	base, err := c.serviceFor(ctx, tld)
	if err != nil {
		return nil, err
	}
	b, err := c.fetch(ctx, strings.TrimRight(base, "/")+"/domain/"+url.PathEscape(reg), 2<<20)
	if err != nil {
		return nil, err
	}
	var d struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
		Entities []struct {
			Roles []string `json:"roles"`
			VCard []any    `json:"vcardArray"`
		} `json:"entities"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, errors.New("rdap response is not the expected JSON")
	}
	out := &Expiry{Domain: reg}
	for _, e := range d.Events {
		if strings.EqualFold(e.Action, "expiration") {
			t, err := time.Parse(time.RFC3339, e.Date)
			if err != nil {
				continue
			}
			out.ExpiresAt = t.UTC()
		}
	}
	if out.ExpiresAt.IsZero() {
		return nil, ErrNoRDAP
	}
	for _, e := range d.Entities {
		for _, r := range e.Roles {
			if r == "registrar" {
				out.Registrar = vcardName(e.VCard)
			}
		}
	}
	return out, nil
}

// vcardName digs the "fn" property out of a jCard (RFC 7095): ["vcard", [["fn", {}, "text", "Name"], ...]].
func vcardName(v []any) string {
	if len(v) < 2 {
		return ""
	}
	props, _ := v[1].([]any)
	for _, p := range props {
		arr, _ := p.([]any)
		if len(arr) >= 4 && arr[0] == "fn" {
			if s, ok := arr[3].(string); ok {
				return truncate(s, 100)
			}
		}
	}
	return ""
}

// ---- Ports (opt-in) ---------------------------------------------------------------------------

// DefaultPorts are the only ports ever checked: common remote-access, database and cache services whose
// exposure to the internet is usually a mistake. Web ports 80 and 443 are not listed (they are expected).
var DefaultPorts = []int{21, 22, 23, 25, 53, 110, 143, 445, 465, 587, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 11211, 27017}

// SensitivePorts are exposures worth a high-severity finding.
var SensitivePorts = map[int]bool{21: true, 23: true, 445: true, 1433: true, 3306: true, 3389: true, 5432: true, 5900: true, 6379: true, 9200: true, 11211: true, 27017: true}

// PortResult lists the addresses that were checked and the ports that accepted a TCP connection.
type PortResult struct {
	IPs  []string `json:"ips"`
	Open []int    `json:"open"`
}

// ScanPorts connects to each fixed port on at most 4 of the host's verified public addresses, one connection at
// a time with a pause between attempts (rate limit). It sends no data and closes connections immediately.
func ScanPorts(ctx context.Context, d *safenet.Dialer, host string, ports []int, perDial, gap time.Duration) (*PortResult, error) {
	addrs, err := d.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) > 4 {
		addrs = addrs[:4]
	}
	return scanAddrs(ctx, d.DialContext, addrs, ports, perDial, gap)
}

func scanAddrs(ctx context.Context, dial DialFunc, addrs []netip.Addr, ports []int, perDial, gap time.Duration) (*PortResult, error) {
	res := &PortResult{IPs: []string{}, Open: []int{}}
	open := map[int]bool{}
	for _, a := range addrs {
		res.IPs = append(res.IPs, a.String())
		for _, p := range ports {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			dctx, cancel := context.WithTimeout(ctx, perDial)
			conn, err := dial(dctx, "tcp", netip.AddrPortFrom(a, uint16(p)).String()) // #nosec G115 -- ports come from a fixed list of valid ports
			cancel()
			if err == nil {
				_ = conn.Close()
				open[p] = true
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(gap):
			}
		}
	}
	for p := range open {
		res.Open = append(res.Open, p)
	}
	sort.Ints(res.Open)
	return res, nil
}
