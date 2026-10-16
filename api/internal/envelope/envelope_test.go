package envelope_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/vel-app/vel/api/internal/envelope"
)

func key(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func ring(t *testing.T) *envelope.Keyring {
	t.Helper()
	r, err := envelope.NewKeyring("k1", map[string][]byte{"k1": key(t)})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSealOpenRoundTripAndAADBinding(t *testing.T) {
	r := ring(t)
	blob, err := r.Seal([]byte("totp-seed"), []byte("totp|user-1"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Open(blob, []byte("totp|user-1"))
	if err != nil || string(got) != "totp-seed" {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := r.Open(blob, []byte("totp|user-2")); !errors.Is(err, envelope.ErrDecrypt) {
		t.Fatalf("wrong AAD must fail, got %v", err)
	}
	if id, err := envelope.KeyIDOf(blob); err != nil || id != "k1" {
		t.Fatalf("key id: %q %v", id, err)
	}
}

func TestNoncesAreUnique(t *testing.T) {
	r := ring(t)
	a, _ := r.Seal([]byte("same"), nil)
	b, _ := r.Seal([]byte("same"), nil)
	if bytes.Equal(a, b) {
		t.Fatal("identical ciphertexts: nonce reuse")
	}
}

func TestTamperingAndTruncationFail(t *testing.T) {
	r := ring(t)
	blob, _ := r.Seal([]byte("secret"), []byte("aad"))
	for i := range blob {
		mut := append([]byte(nil), blob...)
		mut[i] ^= 0x01
		if _, err := r.Open(mut, []byte("aad")); err == nil {
			t.Fatalf("flipping byte %d went undetected", i)
		}
	}
	for _, n := range []int{0, 1, 2, 10, len(blob) - 1} {
		if _, err := r.Open(blob[:n], []byte("aad")); err == nil {
			t.Fatalf("truncation to %d accepted", n)
		}
	}
}

func TestRotationKeepsOldBlobsReadable(t *testing.T) {
	k1, k2 := key(t), key(t)
	old, _ := envelope.NewKeyring("k1", map[string][]byte{"k1": k1})
	blob, _ := old.Seal([]byte("v"), []byte("a"))

	rot, err := envelope.NewKeyring("k2", map[string][]byte{"k1": k1, "k2": k2})
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := rot.Open(blob, []byte("a")); err != nil || string(pt) != "v" {
		t.Fatalf("old blob unreadable after rotation: %v", err)
	}
	re, err := rot.Rewrap(blob, []byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := envelope.KeyIDOf(re); id != "k2" {
		t.Fatalf("rewrap used %q", id)
	}
	onlyNew, _ := envelope.NewKeyring("k2", map[string][]byte{"k2": k2})
	if _, err := onlyNew.Open(re, []byte("a")); err != nil {
		t.Fatalf("rewrapped blob should open with only the new key: %v", err)
	}
	if _, err := onlyNew.Open(blob, []byte("a")); err == nil {
		t.Fatal("retired key must no longer decrypt")
	}
}

func TestDEKLifecycleAndShredding(t *testing.T) {
	r := ring(t)
	dek, wrapped, err := r.NewDEK("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	row := []byte("tenant-a|alert_channels|config_enc|row-1")
	ct, err := dek.Seal([]byte(`{"url":"https://hooks.example.test/x"}`), row)
	if err != nil {
		t.Fatal(err)
	}

	again, err := r.UnwrapDEK("tenant-a", wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := again.Open(ct, row); err != nil || !strings.Contains(string(pt), "hooks.example.test") {
		t.Fatalf("unwrap+open: %v", err)
	}
	if _, err := r.UnwrapDEK("tenant-b", wrapped); err == nil {
		t.Fatal("a wrapped DEK must not unwrap for another tenant")
	}
	if _, err := again.Open(ct, []byte("tenant-a|alert_channels|config_enc|row-2")); err == nil {
		t.Fatal("ciphertext must not open under a different row's AAD")
	}

	dek.Destroy() // shredding zeroes memory; a fresh unwrap would still work until the wrapped key is deleted
	if _, err := dek.Open(ct, row); err == nil {
		t.Fatal("destroyed DEK must not decrypt")
	}
}

func TestKeyringValidation(t *testing.T) {
	if _, err := envelope.NewKeyring("k1", nil); err == nil {
		t.Error("empty keyring accepted")
	}
	if _, err := envelope.NewKeyring("k1", map[string][]byte{"k1": make([]byte, 16)}); err == nil {
		t.Error("short key accepted")
	}
	if _, err := envelope.NewKeyring("zz", map[string][]byte{"k1": key(t)}); err == nil {
		t.Error("missing active key accepted")
	}
	if _, err := envelope.NewKeyring("K 1", map[string][]byte{"K 1": key(t)}); err == nil {
		t.Error("bad key id accepted")
	}
	spec := "k1:" + hex.EncodeToString(key(t)) + ", k2:" + hex.EncodeToString(key(t))
	if _, err := envelope.ParseKeyring("k2", spec); err != nil {
		t.Errorf("valid spec rejected: %v", err)
	}
	for _, bad := range []string{"k1", "k1:zz", "k1:abcd"} {
		if _, err := envelope.ParseKeyring("k1", bad); err == nil {
			t.Errorf("bad spec %q accepted", bad)
		}
	}
}
