package gateway

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"sync"
	"time"
)

// CertReloader serves the gateway's server certificate from disk and picks up a replaced file without a
// restart (certificate rotation).
type CertReloader struct {
	certFile, keyFile string
	mu                sync.Mutex
	mtime             time.Time
	cert              *tls.Certificate
}

// NewCertReloader loads the certificate once so configuration errors surface at startup.
func NewCertReloader(certFile, keyFile string) (*CertReloader, error) {
	r := &CertReloader{certFile: certFile, keyFile: keyFile}
	if _, err := r.GetCertificate(nil); err != nil {
		return nil, err
	}
	return r, nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	st, err := os.Stat(r.certFile)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cert != nil && st.ModTime().Equal(r.mtime) {
		return r.cert, nil
	}
	c, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		if r.cert != nil {
			return r.cert, nil // keep serving the previous certificate if the new files are half-written
		}
		return nil, err
	}
	r.cert, r.mtime = &c, st.ModTime()
	return r.cert, nil
}

// LoadClientCAs reads the PEM bundle of CAs allowed to issue worker certificates.
func LoadClientCAs(file string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(file) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("gateway: no certificates found in client CA file")
	}
	return pool, nil
}
