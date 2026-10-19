package watch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"time"
)

// RecordTypes are the DNS record types that can be watched.
var RecordTypes = []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT"}

// DefaultRecordTypes is what a new domain watches. A and AAAA are included but noisy behind CDNs and load
// balancers, so the owner can switch them off per domain.
var DefaultRecordTypes = []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT"}

// ValidRecordType reports whether t is watchable.
func ValidRecordType(t string) bool { return slices.Contains(RecordTypes, t) }

// DNS is the resolver surface used for snapshots; *net.Resolver satisfies it.
type DNS interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Records maps a record type to its sorted, normalised values.
type Records map[string][]string

// Maximum values kept per type: a hostile or misconfigured zone cannot bloat our storage.
const maxRecordValues = 50
const maxRecordValueLen = 512

func notFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func trimDot(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

// SnapshotDNS resolves the requested record types. A definitive "no such record" is an empty set (a record that
// disappeared is a change worth reporting); any other failure fails the whole snapshot so a resolver hiccup is
// never reported as "all records removed".
func SnapshotDNS(ctx context.Context, r DNS, host string, types []string) (Records, error) {
	out := Records{}
	for _, t := range types {
		if !ValidRecordType(t) {
			return nil, fmt.Errorf("unsupported record type %q", t)
		}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		var vals []string
		var err error
		switch t {
		case "A", "AAAA":
			network := map[string]string{"A": "ip4", "AAAA": "ip6"}[t]
			var ips []net.IP
			ips, err = r.LookupIP(cctx, network, host)
			for _, ip := range ips {
				vals = append(vals, ip.String())
			}
		case "CNAME":
			var c string
			c, err = r.LookupCNAME(cctx, host)
			if err == nil && trimDot(c) != trimDot(host) && c != "" {
				vals = append(vals, trimDot(c))
			}
		case "MX":
			var mx []*net.MX
			mx, err = r.LookupMX(cctx, host)
			for _, m := range mx {
				vals = append(vals, fmt.Sprintf("%d %s", m.Pref, trimDot(m.Host)))
			}
		case "NS":
			var ns []*net.NS
			ns, err = r.LookupNS(cctx, host)
			for _, n := range ns {
				vals = append(vals, trimDot(n.Host))
			}
		case "TXT":
			vals, err = r.LookupTXT(cctx, host)
		}
		cancel()
		if err != nil && !notFound(err) {
			return nil, fmt.Errorf("dns %s lookup failed", t)
		}
		for i, v := range vals {
			if len(v) > maxRecordValueLen {
				vals[i] = v[:maxRecordValueLen]
			}
		}
		sort.Strings(vals)
		vals = slices.Compact(vals)
		if len(vals) > maxRecordValues {
			vals = vals[:maxRecordValues]
		}
		if vals == nil {
			vals = []string{}
		}
		out[t] = vals
	}
	return out, nil
}

// Hash is a stable digest of the records, used to detect change cheaply.
func (r Records) Hash() []byte {
	keys := make([]string, 0, len(r))
	for k := range r {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		b, _ := json.Marshal(r[k]) // []string always marshals
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write(b)
		h.Write([]byte{0})
	}
	return h.Sum(nil)
}

// HashHex is Hash in hex.
func (r Records) HashHex() string { return hex.EncodeToString(r.Hash()) }

// Change is one record type whose values differ.
type Change struct {
	Type    string   `json:"type"`
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
}

// Diff lists what changed between two snapshots, restricted to the types present in both.
func Diff(old, cur Records) []Change {
	var out []Change
	types := make([]string, 0, len(cur))
	for t := range cur {
		types = append(types, t)
	}
	sort.Strings(types)
	for _, t := range types {
		prev, ok := old[t]
		if !ok {
			continue // type newly watched: no baseline for it
		}
		c := Change{Type: t, Added: []string{}, Removed: []string{}}
		for _, v := range cur[t] {
			if !slices.Contains(prev, v) {
				c.Added = append(c.Added, v)
			}
		}
		for _, v := range prev {
			if !slices.Contains(cur[t], v) {
				c.Removed = append(c.Removed, v)
			}
		}
		if len(c.Added) > 0 || len(c.Removed) > 0 {
			out = append(out, c)
		}
	}
	return out
}

// DNSChangeSeverity rates a change: nameserver, mail and CNAME changes are how domains are hijacked; address
// changes are common and low.
func DNSChangeSeverity(changes []Change) string {
	sev := SevLow
	for _, c := range changes {
		switch c.Type {
		case "NS":
			return SevHigh
		case "MX", "CNAME":
			sev = SevMedium
		}
	}
	return sev
}
