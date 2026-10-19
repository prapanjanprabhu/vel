package watch

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// tlsVersions are probed one at a time (min = max) to learn which protocol versions a server accepts.
var tlsVersions = []struct {
	name string
	id   uint16
}{
	{"TLS 1.0", tls.VersionTLS10},
	{"TLS 1.1", tls.VersionTLS11},
	{"TLS 1.2", tls.VersionTLS12},
	{"TLS 1.3", tls.VersionTLS13},
}

// CertInfo is the public description of one certificate in the chain.
type CertInfo struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	KeyAlg    string    `json:"key_alg"`
	KeyBits   int       `json:"key_bits"`
	SigAlg    string    `json:"sig_alg"`
	IsCA      bool      `json:"is_ca"`
}

// TLSReport is what a handshake showed. It contains only public certificate data.
type TLSReport struct {
	Host     string          `json:"host"`
	Version  string          `json:"version"` // negotiated by the best handshake
	Cipher   string          `json:"cipher"`
	Supports map[string]bool `json:"supports"` // protocol name -> accepted
	// VerifyError is empty when the chain is trusted for Host: expired, not_yet_valid, unknown_authority,
	// hostname_mismatch or other.
	VerifyError     string     `json:"verify_error,omitempty"`
	SelfSigned      bool       `json:"self_signed,omitempty"`
	IncompleteChain bool       `json:"incomplete_chain,omitempty"`
	Chain           []CertInfo `json:"chain"`
	SANs            []string   `json:"sans,omitempty"`
	DaysLeft        int        `json:"days_left"`
}

// ErrNoTLS means no TLS handshake succeeded on port 443 (nothing listening, not TLS, or no common protocol).
var ErrNoTLS = errors.New("no TLS service on port 443")

func hello(ctx context.Context, dial DialFunc, host string, min, max uint16) (*tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := dial(ctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// Verification is done by hand below so a bad certificate can still be described; no application data is
	// ever sent over this connection, so skipping the built-in check cannot leak anything.
	// nosemgrep: vel-insecure-tls -- inspection only: no application data is sent and the chain is verified manually in InspectTLS
	c := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: min, MaxVersion: max, InsecureSkipVerify: true}) // #nosec G402 -- inspection only, chain verified manually below
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := c.ConnectionState()
	return &st, nil
}

func keyInfo(c *x509.Certificate) (string, int) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	}
	return c.PublicKeyAlgorithm.String(), 0
}

func certInfo(c *x509.Certificate) CertInfo {
	alg, bits := keyInfo(c)
	return CertInfo{
		Subject: truncate(c.Subject.String(), 200), Issuer: truncate(c.Issuer.String(), 200),
		NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(),
		KeyAlg: alg, KeyBits: bits, SigAlg: c.SignatureAlgorithm.String(), IsCA: c.IsCA,
	}
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// InspectTLS probes the protocol versions the server accepts and examines the certificate chain it presents.
// roots nil means the system roots. Only the TLS handshake is performed.
func InspectTLS(ctx context.Context, dial DialFunc, host string, roots *x509.CertPool, now time.Time) (*TLSReport, error) {
	rep := &TLSReport{Host: host, Supports: map[string]bool{}}
	var best *tls.ConnectionState
	for _, v := range tlsVersions {
		st, err := hello(ctx, dial, host, v.id, v.id)
		rep.Supports[v.name] = err == nil
		if err == nil {
			best = st
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if best == nil || len(best.PeerCertificates) == 0 {
		return nil, ErrNoTLS
	}
	rep.Version = tls.VersionName(best.Version)
	rep.Cipher = tls.CipherSuiteName(best.CipherSuite)

	certs := best.PeerCertificates
	for _, c := range certs {
		if len(rep.Chain) < 10 {
			rep.Chain = append(rep.Chain, certInfo(c))
		}
	}
	leaf := certs[0]
	rep.SANs = leaf.DNSNames
	if len(rep.SANs) > 20 {
		rep.SANs = rep.SANs[:20]
	}
	rep.DaysLeft = int(leaf.NotAfter.Sub(now).Hours() / 24)
	if leaf.NotAfter.Before(now) {
		rep.DaysLeft = int(-(now.Sub(leaf.NotAfter).Hours() / 24)) - 1
	}
	rep.SelfSigned = len(certs) == 1 && leaf.Subject.String() == leaf.Issuer.String()

	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: inter, CurrentTime: now})
	if err != nil {
		var ce x509.CertificateInvalidError
		var hn x509.HostnameError
		var ua x509.UnknownAuthorityError
		switch {
		case errors.As(err, &ce) && ce.Reason == x509.Expired:
			if now.Before(leaf.NotBefore) {
				rep.VerifyError = "not_yet_valid"
			} else {
				rep.VerifyError = "expired"
			}
		case errors.As(err, &hn):
			rep.VerifyError = "hostname_mismatch"
		case errors.As(err, &ua):
			rep.VerifyError = "unknown_authority"
			// A real issuer that the server failed to send is an incomplete chain, not an unknown CA.
			rep.IncompleteChain = !rep.SelfSigned && len(certs) == 1 && leaf.Subject.String() != leaf.Issuer.String()
		default:
			rep.VerifyError = "other"
		}
	}
	return rep, nil
}

// GradeTLS turns a report into a letter grade by documented deductions. It is an explanation aid, not a
// substitute for a full TLS audit: cipher suites, key exchange and certificate transparency are not graded.
func GradeTLS(r *TLSReport) (grade string, score int, rules []Rule) {
	score = 100
	fatal := false
	deduct := func(id, sev, title, detail string, pts int, isFatal bool) {
		score -= pts
		fatal = fatal || isFatal
		rules = append(rules, Rule{ID: id, Severity: sev, Title: title, Detail: detail, Points: pts})
	}
	switch r.VerifyError {
	case "":
	case "expired":
		deduct("tls.cert_expired", SevHigh, "The certificate has expired", "", 100, true)
	case "not_yet_valid":
		deduct("tls.cert_not_yet_valid", SevHigh, "The certificate is not valid yet", "", 100, true)
	case "hostname_mismatch":
		deduct("tls.hostname_mismatch", SevHigh, "The certificate does not cover this hostname", "", 100, true)
	case "unknown_authority":
		switch {
		case r.SelfSigned:
			deduct("tls.self_signed", SevHigh, "The certificate is self-signed", "Browsers will show a warning.", 100, true)
		case r.IncompleteChain:
			deduct("tls.incomplete_chain", SevMedium, "The server does not send its intermediate certificate", "Some clients cannot build the chain.", 30, false)
		default:
			deduct("tls.untrusted", SevHigh, "The certificate chain is not trusted", "", 100, true)
		}
	default:
		deduct("tls.invalid_chain", SevHigh, "The certificate chain could not be validated", "", 100, true)
	}
	if r.VerifyError == "" {
		switch {
		case r.DaysLeft <= 7:
			deduct("tls.expires_soon", SevHigh, "The certificate expires within 7 days", fmt.Sprintf("%d days left", r.DaysLeft), 20, false)
		case r.DaysLeft <= 14:
			deduct("tls.expires_soon", SevMedium, "The certificate expires within 14 days", fmt.Sprintf("%d days left", r.DaysLeft), 10, false)
		case r.DaysLeft <= 30:
			deduct("tls.expires_soon", SevLow, "The certificate expires within 30 days", fmt.Sprintf("%d days left", r.DaysLeft), 5, false)
		}
	}
	var legacy []string
	for _, v := range []string{"TLS 1.0", "TLS 1.1"} {
		if r.Supports[v] {
			legacy = append(legacy, v)
		}
	}
	modern := r.Supports["TLS 1.2"] || r.Supports["TLS 1.3"]
	switch {
	case !modern:
		deduct("tls.no_modern_protocol", SevHigh, "The server supports neither TLS 1.2 nor TLS 1.3", "", 60, false)
	case len(legacy) > 0:
		deduct("tls.legacy_protocols", SevMedium, "The server still accepts "+strings.Join(legacy, " and "), "TLS 1.0 and 1.1 are deprecated (RFC 8996).", 25, false)
	}
	if modern && !r.Supports["TLS 1.3"] {
		deduct("tls.no_tls13", SevInfo, "TLS 1.3 is not supported", "", 5, false)
	}
	if len(r.Chain) > 0 {
		leaf := r.Chain[0]
		if strings.HasPrefix(leaf.SigAlg, "SHA1") || strings.HasPrefix(leaf.SigAlg, "MD5") || strings.HasPrefix(leaf.SigAlg, "MD2") {
			deduct("tls.weak_signature", SevHigh, "The certificate is signed with a weak algorithm", leaf.SigAlg, 40, false)
		}
		switch {
		case leaf.KeyAlg == "RSA" && leaf.KeyBits < 2048:
			deduct("tls.weak_key", SevHigh, "The certificate's RSA key is shorter than 2048 bits", fmt.Sprintf("%d bits", leaf.KeyBits), 40, false)
		case leaf.KeyAlg == "ECDSA" && leaf.KeyBits < 256:
			deduct("tls.weak_key", SevHigh, "The certificate's ECDSA key is smaller than 256 bits", fmt.Sprintf("%d bits", leaf.KeyBits), 40, false)
		}
	}
	if score < 0 {
		score = 0
	}
	switch {
	case fatal || score < 50:
		grade = "F"
	case score >= 100 && r.Supports["TLS 1.3"] && len(legacy) == 0:
		grade = "A+"
	case score >= 90:
		grade = "A"
	case score >= 80:
		grade = "B"
	case score >= 65:
		grade = "C"
	default:
		grade = "D"
	}
	return grade, score, rules
}
