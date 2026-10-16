package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

var fastParams = Params{MemoryKiB: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

func testHasher(t testing.TB) *Hasher {
	t.Helper()
	h, err := NewHasher(fastParams, 4)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestPasswordHashVerify(t *testing.T) {
	h := testHasher(t)
	ctx := context.Background()
	enc, err := h.Hash(ctx, "correct horse 12!")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("unexpected format %q", enc)
	}
	ok, rehash, err := h.Verify(ctx, "correct horse 12!", enc)
	if err != nil || !ok || rehash {
		t.Fatalf("verify ok=%v rehash=%v err=%v", ok, rehash, err)
	}
	if ok, _, _ := h.Verify(ctx, "wrong", enc); ok {
		t.Fatal("wrong password verified")
	}
	enc2, _ := h.Hash(ctx, "correct horse 12!")
	if enc == enc2 {
		t.Fatal("salts must differ")
	}
}

func TestUnicodeNormalisation(t *testing.T) {
	h := testHasher(t)
	ctx := context.Background()
	enc, _ := h.Hash(ctx, "pässwörd-with-ümlauts") // precomposed
	if ok, _, _ := h.Verify(ctx, "pässwörd-with-ümlauts", enc); !ok {
		t.Fatal("NFKC-equivalent passwords must match (macOS vs Windows input)")
	}
}

func TestRehashWhenParametersWeaker(t *testing.T) {
	weak, _ := NewHasher(Params{MemoryKiB: 32, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}, 1)
	enc, _ := weak.Hash(context.Background(), "some long password")
	_, rehash, err := testHasher(t).Verify(context.Background(), "some long password", enc)
	if err != nil || !rehash {
		t.Fatalf("expected needsRehash, got %v err=%v", rehash, err)
	}
}

func TestMaliciousStoredHashesAreRejectedWithoutWork(t *testing.T) {
	h := testHasher(t)
	for _, bad := range []string{
		"", "plaintext", "$argon2i$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=4294967295,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA", // memory bomb
		"$argon2id$v=19$m=64,t=4000000000,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=64,t=1,p=200$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=18$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=64,t=1,p=1$!!$aGFzaGhhc2hoYXNoaGFzaA",
	} {
		start := time.Now()
		if _, _, err := h.Verify(context.Background(), "x", bad); err == nil {
			t.Errorf("accepted malicious hash %q", bad)
		}
		if time.Since(start) > 500*time.Millisecond {
			t.Errorf("rejecting %q took %v: parameters were not bounded before hashing", bad, time.Since(start))
		}
	}
}

func TestHasherBoundsConcurrency(t *testing.T) {
	h, _ := NewHasher(fastParams, 1)
	h.sem <- struct{}{} // occupy the only slot
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := h.Hash(ctx, "x"); !errors.Is(err, ErrHasherBusy) {
		t.Fatalf("want ErrHasherBusy, got %v", err)
	}
	<-h.sem
}

func TestValidatePassword(t *testing.T) {
	cases := []struct {
		pw, email string
		ok        bool
	}{
		{"short", "a@b.test", false},
		{"exactly12chr", "a@b.test", true},
		{strings.Repeat("a", 129), "a@b.test", false},
		{"Password12345", "a@b.test", false},
		{"aaaaaaaaaaaaaa", "a@b.test", false},
		{"alice-is-great-2024", "alice@example.test", false},
		{"unrelated passphrase here", "alice@example.test", true},
		{"日本語のパスワードです長い", "x@y.test", true},
	}
	for _, c := range cases {
		err := ValidatePassword(c.pw, c.email)
		if (err == nil) != c.ok {
			t.Errorf("ValidatePassword(%q) = %v, want ok=%v", c.pw, err, c.ok)
		}
	}
}

// RFC 6238 appendix B test vectors (SHA-1, secret "12345678901234567890"), last six digits.
func TestTOTPRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	vectors := map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471",
		1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	}
	for ts, want := range vectors {
		if got := totpCode(secret, TOTPStep(time.Unix(ts, 0))); got != want {
			t.Errorf("T=%d: got %s want %s", ts, got, want)
		}
	}
}

func TestTOTPVerifyWindowAndReplay(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111109, 0)
	cur := TOTPStep(now)

	step, ok := VerifyTOTP(secret, totpCode(secret, cur), now, -1)
	if !ok || step != cur {
		t.Fatalf("current step rejected: %v %d", ok, step)
	}
	if _, ok := VerifyTOTP(secret, totpCode(secret, cur-1), now, -1); !ok {
		t.Fatal("previous step (clock skew) rejected")
	}
	if _, ok := VerifyTOTP(secret, totpCode(secret, cur+1), now, -1); !ok {
		t.Fatal("next step (clock skew) rejected")
	}
	if _, ok := VerifyTOTP(secret, totpCode(secret, cur+2), now, -1); ok {
		t.Fatal("code two steps ahead accepted")
	}
	if _, ok := VerifyTOTP(secret, totpCode(secret, cur-2), now, -1); ok {
		t.Fatal("code two steps behind accepted")
	}
	if _, ok := VerifyTOTP(secret, totpCode(secret, cur), now, cur); ok {
		t.Fatal("replay of an already-used step accepted")
	}
	if _, ok := VerifyTOTP(secret, totpCode(secret, cur-1), now, cur); ok {
		t.Fatal("older step accepted after a newer one was used")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "28708 "} {
		if _, ok := VerifyTOTP(secret, bad, now, -1); ok {
			t.Errorf("malformed code %q accepted", bad)
		}
	}
}

func TestTOTPURI(t *testing.T) {
	u := TOTPURI("Vel", "alice@example.test", []byte("12345678901234567890"))
	for _, want := range []string{"otpauth://totp/Vel:alice@example.test?", "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "issuer=Vel", "digits=6", "period=30"} {
		if !strings.Contains(u, want) {
			t.Errorf("%q missing %q", u, want)
		}
	}
}

func TestRecoveryCodes(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		c := newRecoveryCode()
		if len(c) != 11 || c[5] != '-' || seen[c] {
			t.Fatalf("bad or duplicate code %q", c)
		}
		seen[c] = true
		if strings.ContainsAny(c, "01OIL") {
			t.Fatalf("ambiguous character in %q", c)
		}
		if normalizeRecoveryCode(strings.ToLower(strings.ReplaceAll(c, "-", " "))) != c {
			t.Fatalf("loose input not normalised for %q", c)
		}
	}
	if normalizeRecoveryCode("short") != "" {
		t.Fatal("short code accepted")
	}
}

func TestCSRFTokenIsKeyedAndPerSession(t *testing.T) {
	k1, k2 := randomBytes(32), randomBytes(32)
	a := csrfToken(k1, "session-a")
	if a != csrfToken(k1, "session-a") {
		t.Fatal("must be deterministic")
	}
	if a == csrfToken(k1, "session-b") || a == csrfToken(k2, "session-a") {
		t.Fatal("must depend on session and key")
	}
}

func TestRandomStringUsesOnlyAlphabet(t *testing.T) {
	s := randomString(500, keyAlphabet)
	if len(s) != 500 || strings.Trim(s, keyAlphabet) != "" {
		t.Fatalf("bad string %q", s)
	}
}
