// Package pki is a minimal private certificate authority for worker (and later agent) mutual TLS.
//
// Identity lives in a URI SAN: vel://worker/<region>/<name>. The gateway derives a worker's region from the
// verified certificate and nothing else. Certificates are short-lived (default 30 days) and ECDSA P-256;
// revocation is by serial in the workers table.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// URI scheme and namespace for identities.
const (
	scheme       = "vel"
	workerHost   = "worker"
	CAValidity   = 10 * 365 * 24 * time.Hour
	WorkerMaxTTL = 90 * 24 * time.Hour
	DefaultTTL   = 30 * 24 * time.Hour
)

var (
	regionRe = regexp.MustCompile(`^[a-z]{2,8}$`)
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

// CA holds the signing key and certificate.
type CA struct {
	Cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// NewCA creates a self-signed root. now is injectable for tests.
func NewCA(commonName string, now time.Time) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: commonName, Organization: []string{"Vel"}},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(CAValidity),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
		MaxPathLenZero: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, key: key}, nil
}

// Issued is a freshly minted leaf certificate with its private key.
type Issued struct {
	CertPEM, KeyPEM []byte
	Serial          string // lower-case hex, as stored in workers.serial
	NotAfter        time.Time
}

// IssueWorker mints a client certificate for a regional worker.
func (ca *CA) IssueWorker(region, name string, ttl time.Duration, now time.Time) (*Issued, error) {
	if !regionRe.MatchString(region) || !nameRe.MatchString(name) {
		return nil, errors.New("pki: invalid region or worker name")
	}
	if ttl <= 0 || ttl > WorkerMaxTTL {
		return nil, fmt.Errorf("pki: ttl must be in (0, %s]", WorkerMaxTTL)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	id := &url.URL{Scheme: scheme, Host: workerHost, Path: "/" + region + "/" + name}
	tmpl := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: "vel-worker-" + name, Organization: []string{"Vel"}},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(ttl),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{id}, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &Issued{
		CertPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:   pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}),
		Serial:   SerialHex(sn),
		NotAfter: tmpl.NotAfter.UTC(),
	}, nil
}

// IssueServer mints a server certificate for the gateway (dev and tests; production may use any CA).
func (ca *CA) IssueServer(dnsNames []string, ips []string, ttl time.Duration, now time.Time) (*Issued, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: "vel-gateway", Organization: []string{"Vel"}},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(ttl),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: dnsNames, BasicConstraintsValid: true,
	}
	for _, s := range ips {
		if ip := parseIP(s); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &Issued{
		CertPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:   pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}),
		Serial:   SerialHex(sn),
		NotAfter: tmpl.NotAfter.UTC(),
	}, nil
}

// SerialHex renders a serial the way the workers table stores it.
func SerialHex(sn *big.Int) string { return fmt.Sprintf("%x", sn) }

// WorkerIdentity extracts (region, name) from a verified worker certificate.
func WorkerIdentity(cert *x509.Certificate) (region, name string, err error) {
	if len(cert.URIs) != 1 {
		return "", "", errors.New("pki: certificate must carry exactly one URI SAN")
	}
	u := cert.URIs[0]
	if u.Scheme != scheme || u.Host != workerHost || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", errors.New("pki: not a worker identity")
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) != 2 || !strings.HasPrefix(u.Path, "/") {
		return "", "", errors.New("pki: malformed worker identity")
	}
	r, n := parts[0], parts[1]
	if !regionRe.MatchString(r) || !nameRe.MatchString(n) {
		return "", "", errors.New("pki: malformed worker identity")
	}
	return r, n, nil
}

// MarshalCA serialises the CA for storage (the key file must be kept 0600 and offline-backed-up).
func (ca *CA) MarshalCA() (certPEM, keyPEM []byte, err error) {
	kb, err := x509.MarshalECPrivateKey(ca.key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), nil
}

// LoadCA parses a CA certificate and key.
func LoadCA(certPEM, keyPEM []byte) (*CA, error) {
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("pki: invalid PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA {
		return nil, errors.New("pki: certificate is not a CA")
	}
	return &CA{Cert: cert, key: key}, nil
}

// Pool returns a pool containing only this CA.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

func parseIP(s string) net.IP { return net.ParseIP(s) }
