// Package envelope implements envelope encryption (ADR-0008).
//
// A Keyring holds key-encryption keys (KEKs). Small user-level secrets (TOTP seeds) are sealed directly
// with a KEK; tenant data is sealed with a per-tenant data key (DEK) that is itself stored wrapped by a KEK.
// All sealing uses AES-256-GCM with a random 96-bit nonce and caller-supplied additional authenticated
// data (AAD), which binds a ciphertext to its tenant/table/column/row so it cannot be pasted elsewhere.
//
// Blob layout: version(1) | keyIDLen(1) | keyID | nonce(12) | ciphertext+tag.
package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	version   = 1
	keyLen    = 32
	nonceLen  = 12
	maxKeyIDs = 255
)

var keyIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

// ErrDecrypt is returned for any failure to open a blob; it deliberately carries no detail.
var ErrDecrypt = errors.New("envelope: decryption failed")

// Keyring maps key IDs to 256-bit KEKs; one is active for new encryptions.
type Keyring struct {
	active string
	keys   map[string][]byte
}

// NewKeyring validates and copies the keys.
func NewKeyring(active string, keys map[string][]byte) (*Keyring, error) {
	if len(keys) == 0 || len(keys) > maxKeyIDs {
		return nil, errors.New("envelope: need between 1 and 255 keys")
	}
	cp := make(map[string][]byte, len(keys))
	for id, k := range keys {
		if !keyIDPattern.MatchString(id) {
			return nil, fmt.Errorf("envelope: invalid key id %q", id)
		}
		if len(k) != keyLen {
			return nil, fmt.Errorf("envelope: key %q must be %d bytes", id, keyLen)
		}
		cp[id] = append([]byte(nil), k...)
	}
	if _, ok := cp[active]; !ok {
		return nil, fmt.Errorf("envelope: active key %q not in keyring", active)
	}
	return &Keyring{active: active, keys: cp}, nil
}

// ParseKeyring reads "id:hex,id:hex" (the format produced by deployment secrets).
func ParseKeyring(active, spec string) (*Keyring, error) {
	keys := map[string][]byte{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, h, ok := strings.Cut(part, ":")
		if !ok {
			return nil, errors.New("envelope: keyring entries must be id:hex")
		}
		k, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("envelope: key %q is not hex", id)
		}
		keys[id] = k
	}
	return NewKeyring(active, keys)
}

// ActiveKeyID returns the key ID used for new encryptions.
func (k *Keyring) ActiveKeyID() string { return k.active }

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(keyID string, key, plaintext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 2+len(keyID)+nonceLen+len(plaintext)+gcm.Overhead())
	out = append(out, version, byte(len(keyID))) // #nosec G115 -- key IDs are validated to <= 31 bytes
	out = append(out, keyID...)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, plaintext, aad), nil
}

func parse(blob []byte) (keyID string, nonce, ct []byte, err error) {
	if len(blob) < 2 || blob[0] != version {
		return "", nil, nil, ErrDecrypt
	}
	idLen := int(blob[1])
	if len(blob) < 2+idLen+nonceLen+16 {
		return "", nil, nil, ErrDecrypt
	}
	keyID = string(blob[2 : 2+idLen])
	nonce = blob[2+idLen : 2+idLen+nonceLen]
	ct = blob[2+idLen+nonceLen:]
	return keyID, nonce, ct, nil
}

// KeyIDOf returns the key ID recorded in a blob without decrypting it.
func KeyIDOf(blob []byte) (string, error) {
	id, _, _, err := parse(blob)
	return id, err
}

// Seal encrypts plaintext under the active KEK, binding aad.
func (k *Keyring) Seal(plaintext, aad []byte) ([]byte, error) {
	return seal(k.active, k.keys[k.active], plaintext, aad)
}

// Open decrypts a blob produced by Seal (under any key still in the ring).
func (k *Keyring) Open(blob, aad []byte) ([]byte, error) {
	id, nonce, ct, err := parse(blob)
	if err != nil {
		return nil, err
	}
	key, ok := k.keys[id]
	if !ok {
		return nil, ErrDecrypt
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, ErrDecrypt
	}
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// Rewrap re-encrypts a blob under the active key (KEK rotation); the plaintext is not exposed to callers.
func (k *Keyring) Rewrap(blob, aad []byte) ([]byte, error) {
	pt, err := k.Open(blob, aad)
	if err != nil {
		return nil, err
	}
	return k.Seal(pt, aad)
}

// RewrapDEK re-encrypts a tenant's wrapped data key under the active key. The data key itself is unchanged, so
// everything encrypted with it stays readable; only the wrapping moves to the new key.
func (k *Keyring) RewrapDEK(tenantID string, wrapped []byte) ([]byte, error) {
	return k.Rewrap(wrapped, dekAAD(tenantID))
}

// DEK is a per-tenant data key.
type DEK struct{ key []byte }

func dekAAD(tenantID string) []byte { return []byte("vel/dek/v1|" + tenantID) }

// NewDEK generates a data key for tenantID and returns it with its KEK-wrapped form for storage.
func (k *Keyring) NewDEK(tenantID string) (dek *DEK, wrapped []byte, err error) {
	key := make([]byte, keyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, err
	}
	wrapped, err = k.Seal(key, dekAAD(tenantID))
	if err != nil {
		return nil, nil, err
	}
	return &DEK{key: key}, wrapped, nil
}

// UnwrapDEK recovers a tenant's data key from its stored wrapped form.
func (k *Keyring) UnwrapDEK(tenantID string, wrapped []byte) (*DEK, error) {
	key, err := k.Open(wrapped, dekAAD(tenantID))
	if err != nil {
		return nil, err
	}
	if len(key) != keyLen {
		return nil, ErrDecrypt
	}
	return &DEK{key: key}, nil
}

// Seal encrypts under the data key. aad should identify tenant, table, column and row.
func (d *DEK) Seal(plaintext, aad []byte) ([]byte, error) { return seal("dek", d.key, plaintext, aad) }

// Open decrypts a blob produced by DEK.Seal.
func (d *DEK) Open(blob, aad []byte) ([]byte, error) {
	_, nonce, ct, err := parse(blob)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(d.key)
	if err != nil {
		return nil, ErrDecrypt
	}
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// Destroy zeroes the key material (used when a tenant is deleted: crypto-shredding).
func (d *DEK) Destroy() {
	for i := range d.key {
		d.key[i] = 0
	}
}
