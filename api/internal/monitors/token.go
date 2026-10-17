package monitors

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// newPingToken returns a 256-bit random ping token and its SHA-256 hash (the only thing stored).
func newPingToken() (token string, hash []byte) {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	token = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	return token, sum[:]
}
