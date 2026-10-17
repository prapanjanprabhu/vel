package pki_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/vel-app/vel/api/internal/pki"
)

var now = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

func parse(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(certPEM)
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestIssueAndVerifyWorkerCertificate(t *testing.T) {
	ca, err := pki.NewCA("Vel test CA", now)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := ca.IssueWorker("eu", "worker-eu-1", pki.DefaultTTL, now)
	if err != nil {
		t.Fatal(err)
	}
	cert := parse(t, iss.CertPEM)
	region, name, err := pki.WorkerIdentity(cert)
	if err != nil || region != "eu" || name != "worker-eu-1" {
		t.Fatalf("identity: %q %q %v", region, name, err)
	}
	if got := strings.ToLower(iss.Serial); got != iss.Serial || got == "" {
		t.Fatalf("serial must be lower-case hex: %q", iss.Serial)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: now.Add(24 * time.Hour)}); err != nil {
		t.Fatalf("chain: %v", err)
	}
	// Expired, not yet valid, wrong usage, foreign CA.
	if _, err := cert.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: now.Add(31 * 24 * time.Hour)}); err == nil {
		t.Error("expired certificate verified")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, CurrentTime: now}); err == nil {
		t.Error("client certificate verified for server auth")
	}
	other, _ := pki.NewCA("Other CA", now)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: other.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: now}); err == nil {
		t.Error("certificate verified under a foreign CA")
	}
	if _, err := tls.X509KeyPair(iss.CertPEM, iss.KeyPEM); err != nil {
		t.Errorf("key pair: %v", err)
	}
}

func TestIssueRejectsBadInput(t *testing.T) {
	ca, _ := pki.NewCA("CA", now)
	for _, c := range []struct{ region, name string }{
		{"", "w"}, {"EU", "w"}, {"eu", ""}, {"eu", "W"}, {"eu", "a/b"}, {"eu/x", "w"}, {"europe-west-1", "w"}, {"eu", "-w"}, {"eu", strings.Repeat("a", 64)},
	} {
		if _, err := ca.IssueWorker(c.region, c.name, time.Hour, now); err == nil {
			t.Errorf("accepted region=%q name=%q", c.region, c.name)
		}
	}
	if _, err := ca.IssueWorker("eu", "w", 0, now); err == nil {
		t.Error("zero ttl accepted")
	}
	if _, err := ca.IssueWorker("eu", "w", 200*24*time.Hour, now); err == nil {
		t.Error("over-long ttl accepted")
	}
}

func TestWorkerIdentityRejectsForeignCertificates(t *testing.T) {
	ca, _ := pki.NewCA("CA", now)
	srv, _ := ca.IssueServer([]string{"gateway.example.test"}, []string{"127.0.0.1"}, time.Hour, now)
	if _, _, err := pki.WorkerIdentity(parse(t, srv.CertPEM)); err == nil {
		t.Error("a server certificate has no worker identity")
	}
	good, _ := ca.IssueWorker("us", "w1", time.Hour, now)
	c := parse(t, good.CertPEM)
	for _, uri := range []string{"vel://worker/us", "vel://worker/us/w1/extra", "vel://other/us/w1", "http://worker/us/w1", "vel://worker/US/w1", "vel://worker/us/w1?x=1", "vel://u@worker/us/w1"} {
		u, _ := url.Parse(uri)
		c2 := *c
		c2.URIs = []*url.URL{u}
		if _, _, err := pki.WorkerIdentity(&c2); err == nil {
			t.Errorf("accepted identity %q", uri)
		}
	}
	c3 := *c
	c3.URIs = nil
	if _, _, err := pki.WorkerIdentity(&c3); err == nil {
		t.Error("no URI SAN accepted")
	}
	u1, _ := url.Parse("vel://worker/us/w1")
	c4 := *c
	c4.URIs = []*url.URL{u1, u1}
	if _, _, err := pki.WorkerIdentity(&c4); err == nil {
		t.Error("two URI SANs accepted (ambiguous region)")
	}
}

func TestCARoundTrip(t *testing.T) {
	ca, _ := pki.NewCA("CA", now)
	cp, kp, err := ca.MarshalCA()
	if err != nil {
		t.Fatal(err)
	}
	back, err := pki.LoadCA(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := back.IssueWorker("in", "w", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parse(t, iss.CertPEM).Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: now}); err != nil {
		t.Fatalf("cert from reloaded CA must verify under the original: %v", err)
	}
	if _, err := pki.LoadCA(iss.CertPEM, iss.KeyPEM); err == nil {
		t.Error("a leaf certificate must not load as a CA")
	}
	if _, err := pki.LoadCA([]byte("junk"), kp); err == nil {
		t.Error("junk PEM accepted")
	}
}
