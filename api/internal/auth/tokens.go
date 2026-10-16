package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"
)

var b64 = base64.RawURLEncoding

// randomBytes returns n cryptographically secure random bytes. crypto/rand.Read does not fail on
// supported platforms (Go 1.24+ terminates the process on entropy failure), so no error is returned.
func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func sha256sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// newToken returns a 256-bit random token (base64url) and its SHA-256 hash for storage.
func newToken() (token string, hash []byte) {
	raw := randomBytes(32)
	return b64.EncodeToString(raw), sha256sum([]byte(b64.EncodeToString(raw)))
}

func hashToken(token string) []byte { return sha256sum([]byte(token)) }

// csrfToken derives the CSRF token for a session id: HMAC-SHA256(key, "csrf|"+sessionID). It is
// recomputable on every request (no storage, survives page reloads) and unguessable without the key.
func csrfToken(key []byte, sessionID string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("csrf|"))
	m.Write([]byte(sessionID))
	return b64.EncodeToString(m.Sum(nil))
}

func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

const keyAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// randomString returns n characters drawn uniformly from alphabet using rejection sampling.
func randomString(n int, alphabet string) string {
	max := 256 - (256 % len(alphabet))
	var sb strings.Builder
	for sb.Len() < n {
		for _, b := range randomBytes(n * 2) {
			if int(b) >= max {
				continue
			}
			sb.WriteByte(alphabet[int(b)%len(alphabet)])
			if sb.Len() == n {
				break
			}
		}
	}
	return sb.String()
}

// Recovery codes use Crockford base32 minus ambiguous characters: 10 chars (~50 bits), shown as XXXXX-XXXXX.
const recoveryAlphabet = "ABCDEFGHJKMNPQRSTVWXYZ23456789"

func newRecoveryCode() string {
	c := randomString(10, recoveryAlphabet)
	return c[:5] + "-" + c[5:]
}

// normalizeRecoveryCode upper-cases and strips separators/spaces so users can type it loosely.
func normalizeRecoveryCode(s string) string {
	s = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s))
	if len(s) != 10 {
		return ""
	}
	return s[:5] + "-" + s[5:]
}
