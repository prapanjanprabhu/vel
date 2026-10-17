package gateway_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vel-app/vel/api/internal/gateway"
	"github.com/vel-app/vel/api/internal/pki"
)

func TestCertReloaderPicksUpRotatedFilesAndSurvivesBadOnes(t *testing.T) {
	ca, _ := pki.NewCA("CA", time.Now())
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "s.crt"), filepath.Join(dir, "s.key")
	write := func(dns string) string {
		iss, err := ca.IssueServer([]string{dns}, nil, time.Hour, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(key, iss.KeyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(crt, iss.CertPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(crt, time.Now(), time.Now().Add(time.Duration(len(dns))*time.Second)) // distinct mtimes
		return iss.Serial
	}
	first := write("a.example.test")
	r, err := gateway.NewCertReloader(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	c1, _ := r.GetCertificate(nil)
	if c1.Leaf != nil && pki.SerialHex(c1.Leaf.SerialNumber) != first {
		t.Fatal("wrong initial certificate")
	}
	second := write("bbbbbbbb.example.test")
	c2, err := r.GetCertificate(nil)
	if err != nil || c2 == c1 {
		t.Fatalf("rotation not picked up: %v", err)
	}
	_ = second
	// A half-written replacement must not take the gateway down.
	if err := os.WriteFile(crt, []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(crt, time.Now(), time.Now().Add(time.Hour))
	if c3, err := r.GetCertificate(nil); err != nil || c3 != c2 {
		t.Fatalf("must keep serving the previous certificate: %v", err)
	}
	if _, err := gateway.NewCertReloader(filepath.Join(dir, "missing.crt"), key); err == nil {
		t.Fatal("missing certificate must fail at startup")
	}
	if _, err := gateway.LoadClientCAs(crt); err == nil {
		t.Fatal("garbage CA bundle accepted")
	}
}
