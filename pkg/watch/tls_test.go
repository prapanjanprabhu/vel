package watch

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

type pki struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	pool   *x509.CertPool
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newPKI(t *testing.T, now time.Time) *pki {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &pki{caCert: cert, caKey: key, pool: pool}
}

// issue returns a chain (leaf first). withIntermediate puts an intermediate between root and leaf.
func (p *pki) issue(t *testing.T, name string, notBefore, notAfter time.Time, withIntermediate bool) (certs [][]byte, key *ecdsa.PrivateKey) {
	t.Helper()
	signer, signerCert := p.caKey, p.caCert
	var chain [][]byte
	if withIntermediate {
		ik := newKey(t)
		itmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Intermediate"},
			NotBefore: notBefore, NotAfter: notAfter.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, itmpl, p.caCert, &ik.PublicKey, p.caKey)
		if err != nil {
			t.Fatal(err)
		}
		signerCert, _ = x509.ParseCertificate(der)
		signer = ik
		chain = append(chain, der)
	}
	key = newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return append([][]byte{der}, chain...), key
}

// serveTLS starts a TLS listener and returns a DialFunc that ignores the requested address.
func serveTLS(t *testing.T, chain [][]byte, key *ecdsa.PrivateKey, min, max uint16) DialFunc {
	t.Helper()
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}}, MinVersion: min, MaxVersion: max}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}()
		}
	}()
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}
}

func ruleIDs(rs []Rule) map[string]string {
	m := map[string]string{}
	for _, r := range rs {
		m[r.ID] = r.Severity
	}
	return m
}

func TestInspectTLSGrades(t *testing.T) {
	now := time.Now()
	p := newPKI(t, now)
	host := "site.example.com"
	good, gk := p.issue(t, host, now.Add(-time.Hour), now.Add(90*24*time.Hour), false)

	t.Run("healthy site gets A+ with TLS 1.2 and 1.3 only", func(t *testing.T) {
		dial := serveTLS(t, good, gk, tls.VersionTLS12, tls.VersionTLS13)
		r, err := InspectTLS(context.Background(), dial, host, p.pool, now)
		if err != nil {
			t.Fatal(err)
		}
		if r.VerifyError != "" || !r.Supports["TLS 1.3"] || !r.Supports["TLS 1.2"] || r.Supports["TLS 1.1"] || r.Supports["TLS 1.0"] {
			t.Fatalf("unexpected report: %+v", r)
		}
		if g, score, rules := GradeTLS(r); g != "A+" || score != 100 || len(rules) != 0 {
			t.Fatalf("grade %s score %d rules %+v", g, score, rules)
		}
		if r.Version != "TLS 1.3" || r.Cipher == "" || len(r.Chain) != 1 || r.DaysLeft < 88 || r.DaysLeft > 90 {
			t.Fatalf("details: %+v", r)
		}
	})

	t.Run("TLS 1.2 only is an A with an informational note", func(t *testing.T) {
		dial := serveTLS(t, good, gk, tls.VersionTLS12, tls.VersionTLS12)
		r, err := InspectTLS(context.Background(), dial, host, p.pool, now)
		if err != nil {
			t.Fatal(err)
		}
		g, _, rules := GradeTLS(r)
		if g != "A" || ruleIDs(rules)["tls.no_tls13"] != SevInfo {
			t.Fatalf("grade %s rules %+v", g, rules)
		}
	})

	t.Run("legacy protocols are reported", func(t *testing.T) {
		dial := serveTLS(t, good, gk, tls.VersionTLS10, tls.VersionTLS13)
		r, err := InspectTLS(context.Background(), dial, host, p.pool, now)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Supports["TLS 1.0"] || !r.Supports["TLS 1.1"] {
			t.Skipf("this Go runtime's TLS client refuses legacy versions: %v", r.Supports)
		}
		g, _, rules := GradeTLS(r)
		if ruleIDs(rules)["tls.legacy_protocols"] != SevMedium || g == "A+" {
			t.Fatalf("grade %s rules %+v", g, rules)
		}
	})

	t.Run("expired certificate", func(t *testing.T) {
		old, k := p.issue(t, host, now.Add(-90*24*time.Hour), now.Add(-time.Hour), false)
		dial := serveTLS(t, old, k, tls.VersionTLS12, tls.VersionTLS13)
		r, err := InspectTLS(context.Background(), dial, host, p.pool, now)
		if err != nil {
			t.Fatal(err)
		}
		g, _, rules := GradeTLS(r)
		if r.VerifyError != "expired" || g != "F" || ruleIDs(rules)["tls.cert_expired"] != SevHigh || r.DaysLeft >= 0 {
			t.Fatalf("%+v grade %s rules %+v", r, g, rules)
		}
	})

	t.Run("certificate for another name", func(t *testing.T) {
		other, k := p.issue(t, "other.example.com", now.Add(-time.Hour), now.Add(90*24*time.Hour), false)
		dial := serveTLS(t, other, k, tls.VersionTLS12, tls.VersionTLS13)
		r, err := InspectTLS(context.Background(), dial, host, p.pool, now)
		if err != nil {
			t.Fatal(err)
		}
		if g, _, rules := GradeTLS(r); r.VerifyError != "hostname_mismatch" || g != "F" || ruleIDs(rules)["tls.hostname_mismatch"] == "" {
			t.Fatalf("%+v grade %s", r, g)
		}
	})

	t.Run("untrusted root", func(t *testing.T) {
		dial := serveTLS(t, good, gk, tls.VersionTLS12, tls.VersionTLS13)
		r, err := InspectTLS(context.Background(), dial, host, newPKI(t, now).pool, now)
		if err != nil {
			t.Fatal(err)
		}
		// One certificate whose issuer is not trusted and was not sent: looks like an incomplete chain.
		if r.VerifyError != "unknown_authority" || !r.IncompleteChain {
			t.Fatalf("%+v", r)
		}
	})

	t.Run("self-signed certificate", func(t *testing.T) {
		k := newKey(t)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		dial := serveTLS(t, [][]byte{der}, k, tls.VersionTLS12, tls.VersionTLS13)
		r, err := InspectTLS(context.Background(), dial, host, p.pool, now)
		if err != nil {
			t.Fatal(err)
		}
		g, _, rules := GradeTLS(r)
		if !r.SelfSigned || r.IncompleteChain || g != "F" || ruleIDs(rules)["tls.self_signed"] != SevHigh {
			t.Fatalf("%+v grade %s rules %+v", r, g, rules)
		}
	})

	t.Run("a missing intermediate is an incomplete chain, not an unknown CA", func(t *testing.T) {
		chain, k := p.issue(t, host, now.Add(-time.Hour), now.Add(90*24*time.Hour), true)
		dial := serveTLS(t, chain[:1], k, tls.VersionTLS12, tls.VersionTLS13) // leaf only
		r, err := InspectTLS(context.Background(), dial, host, p.pool, now)
		if err != nil {
			t.Fatal(err)
		}
		g, _, rules := GradeTLS(r)
		if r.VerifyError != "unknown_authority" || !r.IncompleteChain || ruleIDs(rules)["tls.incomplete_chain"] != SevMedium || g == "F" {
			t.Fatalf("%+v grade %s rules %+v", r, g, rules)
		}
		full := serveTLS(t, chain, k, tls.VersionTLS12, tls.VersionTLS13) // the whole chain verifies
		r, err = InspectTLS(context.Background(), full, host, p.pool, now)
		if err != nil || r.VerifyError != "" || len(r.Chain) != 2 {
			t.Fatalf("%+v %v", r, err)
		}
	})

	t.Run("expiry thresholds", func(t *testing.T) {
		for _, c := range []struct {
			days int
			want string
		}{{5, SevHigh}, {10, SevMedium}, {25, SevLow}} {
			chain, k := p.issue(t, host, now.Add(-time.Hour), now.Add(time.Duration(c.days)*24*time.Hour+time.Hour), false)
			dial := serveTLS(t, chain, k, tls.VersionTLS12, tls.VersionTLS13)
			r, err := InspectTLS(context.Background(), dial, host, p.pool, now)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, rules := GradeTLS(r); ruleIDs(rules)["tls.expires_soon"] != c.want {
				t.Fatalf("%d days: %+v", c.days, rules)
			}
		}
	})
}

func TestInspectTLSNotTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-test\r\n"))
			_ = c.Close()
		}
	}()
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}
	if _, err := InspectTLS(context.Background(), dial, "x.example.com", nil, time.Now()); !errors.Is(err, ErrNoTLS) {
		t.Fatalf("got %v", err)
	}
}

func TestGradeTLSWeakCertificate(t *testing.T) {
	r := &TLSReport{Supports: map[string]bool{"TLS 1.2": true, "TLS 1.3": true}, DaysLeft: 80,
		Chain: []CertInfo{{KeyAlg: "RSA", KeyBits: 1024, SigAlg: "SHA1-RSA"}}}
	g, _, rules := GradeTLS(r)
	ids := ruleIDs(rules)
	if ids["tls.weak_key"] != SevHigh || ids["tls.weak_signature"] != SevHigh || g != "F" {
		t.Fatalf("grade %s rules %+v", g, rules)
	}
	none := &TLSReport{Supports: map[string]bool{"TLS 1.0": true}, DaysLeft: 80}
	if g, _, rules := GradeTLS(none); g != "F" || ruleIDs(rules)["tls.no_modern_protocol"] != SevHigh {
		t.Fatalf("grade %s rules %+v", g, rules)
	}
}
