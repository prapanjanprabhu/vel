package apitest

import (
	"context"
	"errors"
	"sync"

	"github.com/vel-app/vel/pkg/watch"
)

// FakeProber answers every security-watch probe from scripted values and records which hosts were contacted,
// so tests can prove that unverified domains are never touched and no test reaches the internet.
type FakeProber struct {
	mu sync.Mutex
	// Proofs maps host -> outcome for both proof methods (default Missing).
	Proofs  map[string]watch.Outcome
	Recs    map[string]watch.Records // host -> records
	RecsErr error
	TLSRep  *watch.TLSReport
	TLSErr  error
	Hdr     *watch.HeaderResult
	HdrErr  error
	Pages   map[string]*watch.Page // "host/path"
	PageErr error
	CTs     []watch.CTCert
	CTErr   error
	Exp     *watch.Expiry
	ExpErr  error
	PortRes *watch.PortResult
	PortErr error

	calls []string
}

func (f *FakeProber) record(kind, host string) {
	f.mu.Lock()
	f.calls = append(f.calls, kind+" "+host)
	f.mu.Unlock()
}

// Calls returns "kind host" for every probe so far.
func (f *FakeProber) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// ActiveCalls counts calls of kinds that contact the watched host itself (everything except proofs, DNS, CT, expiry).
func (f *FakeProber) ActiveCalls(host string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		for _, k := range []string{"tls ", "headers ", "page ", "ports "} {
			if len(c) > len(k) && c[:len(k)] == k && c[len(k):len(k)+len(host)] == host {
				n++
			}
		}
	}
	return n
}

// Reset forgets recorded calls.
func (f *FakeProber) Reset() { f.mu.Lock(); f.calls = nil; f.mu.Unlock() }

// SetProof sets the proof outcome for a host.
func (f *FakeProber) SetProof(host string, o watch.Outcome) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Proofs == nil {
		f.Proofs = map[string]watch.Outcome{}
	}
	f.Proofs[host] = o
}

func (f *FakeProber) proof(host string) watch.Outcome {
	f.mu.Lock()
	defer f.mu.Unlock()
	if o, ok := f.Proofs[host]; ok {
		return o
	}
	return watch.Missing
}

// ProofDNS implements security.Prober.
func (f *FakeProber) ProofDNS(_ context.Context, host, _ string) watch.Outcome {
	f.record("proof-dns", host)
	return f.proof(host)
}

// ProofHTTP implements security.Prober.
func (f *FakeProber) ProofHTTP(_ context.Context, host, _ string) watch.Outcome {
	f.record("proof-http", host)
	return f.proof(host)
}

// Records implements security.Prober.
func (f *FakeProber) Records(_ context.Context, host string, types []string) (watch.Records, error) {
	f.record("dns", host)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.RecsErr != nil {
		return nil, f.RecsErr
	}
	out := watch.Records{}
	for _, t := range types {
		out[t] = append([]string{}, f.Recs[host][t]...)
	}
	return out, nil
}

// TLS implements security.Prober.
func (f *FakeProber) TLS(_ context.Context, host string) (*watch.TLSReport, error) {
	f.record("tls", host)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.TLSErr != nil {
		return nil, f.TLSErr
	}
	if f.TLSRep == nil {
		return nil, watch.ErrNoTLS
	}
	r := *f.TLSRep
	r.Host = host
	return &r, nil
}

// Headers implements security.Prober.
func (f *FakeProber) Headers(_ context.Context, host string) (*watch.HeaderResult, error) {
	f.record("headers", host)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.HdrErr != nil {
		return nil, f.HdrErr
	}
	if f.Hdr == nil {
		return nil, errors.New("no scripted headers")
	}
	h := *f.Hdr
	return &h, nil
}

// Page implements security.Prober.
func (f *FakeProber) Page(_ context.Context, host, path string) (*watch.Page, error) {
	f.record("page", host+path)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.PageErr != nil {
		return nil, f.PageErr
	}
	if p, ok := f.Pages[host+path]; ok {
		c := *p
		return &c, nil
	}
	return nil, errors.New("no scripted page")
}

// Certificates implements security.Prober.
func (f *FakeProber) Certificates(_ context.Context, host string) ([]watch.CTCert, error) {
	f.record("ct", host)
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]watch.CTCert(nil), f.CTs...), f.CTErr
}

// Expiry implements security.Prober.
func (f *FakeProber) Expiry(_ context.Context, host string) (*watch.Expiry, error) {
	f.record("expiry", host)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ExpErr != nil {
		return nil, f.ExpErr
	}
	if f.Exp == nil {
		return nil, watch.ErrNoRDAP
	}
	e := *f.Exp
	return &e, nil
}

// Ports implements security.Prober.
func (f *FakeProber) Ports(_ context.Context, host string) (*watch.PortResult, error) {
	f.record("ports", host)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.PortErr != nil {
		return nil, f.PortErr
	}
	if f.PortRes == nil {
		return &watch.PortResult{IPs: []string{}, Open: []int{}}, nil
	}
	r := *f.PortRes
	return &r, nil
}
