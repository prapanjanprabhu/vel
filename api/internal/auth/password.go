package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// Params are Argon2id cost parameters.
type Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
	SaltLen   uint32
	KeyLen    uint32
}

// DefaultParams exceed OWASP's minimum Argon2id guidance (19 MiB, t=2, p=1): 64 MiB, t=3, p=2.
var DefaultParams = Params{MemoryKiB: 64 * 1024, Time: 3, Threads: 2, SaltLen: 16, KeyLen: 32}

// Decoded hashes from the database are untrusted input too: bound the work they can demand.
const (
	maxMemoryKiB = 256 * 1024
	maxTime      = 10
	maxThreads   = 16
)

// ErrHasherBusy means too many hashes are already running; callers should answer 503.
var ErrHasherBusy = errors.New("auth: password hasher is busy")

// Hasher hashes and verifies passwords with bounded concurrency (each hash allocates MemoryKiB).
type Hasher struct {
	p     Params
	sem   chan struct{}
	dummy string
}

// NewHasher creates a Hasher allowing at most maxConcurrent simultaneous hashes.
func NewHasher(p Params, maxConcurrent int) (*Hasher, error) {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	h := &Hasher{p: p, sem: make(chan struct{}, maxConcurrent)}
	d, err := h.Hash(context.Background(), "vel-dummy-password-for-timing-equalisation")
	if err != nil {
		return nil, err
	}
	h.dummy = d
	return h, nil
}

func (h *Hasher) acquire(ctx context.Context) error {
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ErrHasherBusy
	}
}

func (h *Hasher) release() { <-h.sem }

func normalize(pw string) []byte { return norm.NFKC.Bytes([]byte(pw)) }

// Hash returns a PHC-format Argon2id string.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()
	salt := make([]byte, h.p.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey(normalize(password), salt, h.p.Time, h.p.MemoryKiB, h.p.Threads, h.p.KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version,
		h.p.MemoryKiB, h.p.Time, h.p.Threads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

type parsedHash struct {
	p    Params
	salt []byte
	key  []byte
}

func parseHash(encoded string) (parsedHash, error) {
	var ph parsedHash
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return ph, errors.New("auth: unsupported hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return ph, errors.New("auth: unsupported argon2 version")
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return ph, errors.New("auth: malformed argon2 parameters")
	}
	if m == 0 || m > maxMemoryKiB || t == 0 || t > maxTime || p == 0 || p > maxThreads {
		return ph, errors.New("auth: argon2 parameters out of bounds")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return ph, errors.New("auth: malformed salt")
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < 16 || len(key) > 64 {
		return ph, errors.New("auth: malformed hash")
	}
	// #nosec G115 -- salt and key lengths were bounded to 8..64 above
	return parsedHash{p: Params{MemoryKiB: m, Time: t, Threads: p, SaltLen: uint32(len(salt)), KeyLen: uint32(len(key))}, salt: salt, key: key}, nil
}

// Verify checks password against encoded in constant time. needsRehash is true when the stored
// parameters are weaker than the current ones (rehash after a successful login).
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (ok, needsRehash bool, err error) {
	ph, err := parseHash(encoded)
	if err != nil {
		return false, false, err
	}
	if err := h.acquire(ctx); err != nil {
		return false, false, err
	}
	defer h.release()
	got := argon2.IDKey(normalize(password), ph.salt, ph.p.Time, ph.p.MemoryKiB, ph.p.Threads, ph.p.KeyLen)
	ok = subtle.ConstantTimeCompare(got, ph.key) == 1
	needsRehash = ok && (ph.p.MemoryKiB < h.p.MemoryKiB || ph.p.Time < h.p.Time || ph.p.Threads < h.p.Threads)
	return ok, needsRehash, nil
}

// DummyVerify burns the same CPU/memory as a real verification so unknown accounts are not distinguishable by timing.
func (h *Hasher) DummyVerify(ctx context.Context, password string) error {
	_, _, err := h.Verify(ctx, password, h.dummy)
	return err
}

// PasswordError explains why a password was rejected (safe to show to the user).
type PasswordError struct{ Reason string }

func (e *PasswordError) Error() string { return "weak password: " + e.Reason }

// common is a small deny list of the most reused passwords (>= 12 chars only matters here).
var common = map[string]struct{}{
	"password1234": {}, "123456789012": {}, "qwertyuiop12": {}, "iloveyou1234": {}, "administrator": {},
	"passwordpassword": {}, "1234567890123": {}, "letmein123456": {}, "welcome12345": {}, "changeme1234": {},
	"qwerty123456": {}, "password12345": {}, "abc123abc123": {}, "111111111111": {}, "000000000000": {},
	"correcthorsebatterystaple": {},
}

// ValidatePassword enforces: 12-128 characters, not a known-common password, not built from the e-mail address.
// No composition rules (NIST SP 800-63B): length and not-compromised matter more.
func ValidatePassword(pw, email string) error {
	n := utf8.RuneCountInString(pw)
	switch {
	case n < 12:
		return &PasswordError{"must be at least 12 characters"}
	case n > 128:
		return &PasswordError{"must be at most 128 characters"}
	}
	lower := strings.ToLower(pw)
	if _, bad := common[lower]; bad {
		return &PasswordError{"is too common"}
	}
	if local, _, ok := strings.Cut(strings.ToLower(email), "@"); ok && len(local) >= 4 && strings.Contains(lower, local) {
		return &PasswordError{"must not contain your e-mail name"}
	}
	if strings.Count(lower, string([]rune(lower)[0])) == n {
		return &PasswordError{"must not be a single repeated character"}
	}
	return nil
}
