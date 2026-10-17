package auditlog

import (
	"encoding/hex"
	"strings"
	"testing"
)

// Test vectors from the RIPEMD-160 specification (https://homes.esat.kuleuven.be/~bosselae/ripemd160.html).
func TestRIPEMD160Vectors(t *testing.T) {
	for in, want := range map[string]string{
		"":                           "9c1185a5c5e9fc54612808977ee8f548b2258d31",
		"a":                          "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe",
		"abc":                        "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
		"message digest":             "5d0689ef49d2fae572b881b123a85ffa21595f36",
		"abcdefghijklmnopqrstuvwxyz": "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
		"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq":                         "12a053384a9c0c88e405a06c27dcf49ada62eb2b",
		"12345678901234567890123456789012345678901234567890123456789012345678901234567890": "9b752e45573d4b39f4dbd3323cab82bf63326bfb",
	} {
		got := ripemd160Sum([]byte(in))
		if hex.EncodeToString(got[:]) != want {
			t.Errorf("RIPEMD-160(%q) = %x, want %s", in, got, want)
		}
	}
	// One million 'a' (multi-block input).
	got := ripemd160Sum([]byte(strings.Repeat("a", 1000000)))
	if hex.EncodeToString(got[:]) != "52783243c1697bdbe16d37f97f68f08325dc1528" {
		t.Errorf("million a: %x", got)
	}
}
