package watch

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/vel-app/vel/pkg/safenet"
)

// Ownership of a watched domain is proven in one of two ways, both bound to a random per-claim token:
//
//	dns_txt    TXT  _vel-verify.<host> = "vel-verify=<token>"
//	http_file  GET  https://<host>/.well-known/vel-verify.txt  ->  body "vel-verify=<token>"
//
// Only a proven domain is ever scanned. The token is random per claim, so someone else's claim for the same name
// cannot be proven with your record, and a record can be removed to revoke access.
const (
	proofLabel = "_vel-verify."
	proofKey   = "vel-verify="
	// ProofPath is where the http_file method looks.
	ProofPath = "/.well-known/vel-verify.txt"

	// MethodDNS and MethodHTTP are the stored method names.
	MethodDNS  = "dns_txt"
	MethodHTTP = "http_file"
)

// Outcome of one proof check.
type Outcome int

const (
	// Proven: the proof is there with the right value.
	Proven Outcome = iota
	// Missing: the host answered definitively and the proof is not there (no record, 404, wrong value).
	Missing
	// Unknown: the check failed in a way that says nothing about ownership (timeout, SERVFAIL, TLS failure).
	Unknown
)

// NewToken returns a fresh random proof token.
func NewToken() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// DNSProofName is the DNS name that must carry the proof.
func DNSProofName(host string) string { return proofLabel + host }

// ProofValue is the value (TXT string or file body) that proves a claim.
func ProofValue(token string) string { return proofKey + token }

// TXTResolver looks up TXT records. *net.Resolver satisfies it.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

func equalConstTime(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// CheckDNSProof looks for the claim's TXT value. Long TXT records may be split into chunks; each string and
// their concatenation are compared.
func CheckDNSProof(ctx context.Context, r TXTResolver, host, token string) Outcome {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	records, err := r.LookupTXT(ctx, DNSProofName(host))
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return Missing
		}
		return Unknown
	}
	want := ProofValue(token)
	for _, rec := range records {
		if equalConstTime(strings.TrimSpace(rec), want) {
			return Proven
		}
	}
	if equalConstTime(strings.TrimSpace(strings.Join(records, "")), want) {
		return Proven
	}
	return Missing
}

// CheckHTTPProof fetches the proof file over HTTPS. Redirects may only stay on the same host, so a site that
// redirects somewhere else cannot "prove" a name with someone else's file.
func CheckHTTPProof(ctx context.Context, client *http.Client, host, token string) Outcome {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+ProofPath, nil)
	if err != nil {
		return Unknown
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		var blocked *safenet.BlockedError
		if errors.As(err, &blocked) {
			return Missing // the name points somewhere we refuse to talk to: it cannot be proven
		}
		return Unknown
	}
	defer func() { _ = resp.Body.Close() }()
	if !strings.EqualFold(resp.Request.URL.Hostname(), host) {
		return Missing
	}
	if resp.StatusCode == http.StatusOK {
		body, _, err := safenet.ReadLimited(resp.Body, 1024)
		if err != nil && !errors.Is(err, io.EOF) {
			return Unknown
		}
		if equalConstTime(strings.TrimSpace(string(body)), ProofValue(token)) {
			return Proven
		}
		return Missing
	}
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return Unknown
	}
	return Missing
}
