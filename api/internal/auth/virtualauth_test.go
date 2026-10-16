package auth_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

var b64 = base64.RawURLEncoding

// virtualAuthenticator is a minimal software FIDO2 authenticator (ES256, "none" attestation, resident key,
// user-verifying) so the real go-webauthn verification runs end to end in tests.
type virtualAuthenticator struct {
	key        *ecdsa.PrivateKey
	credID     []byte
	userHandle []byte
	signCount  uint32
	rpID       string
	origin     string
}

func newVirtualAuthenticator(t *testing.T, rpID, origin string) *virtualAuthenticator {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &virtualAuthenticator{key: k, credID: id, rpID: rpID, origin: origin}
}

func (v *virtualAuthenticator) rpHash() []byte { h := sha256.Sum256([]byte(v.rpID)); return h[:] }

type creationOptions struct {
	Options struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			User      struct {
				ID string `json:"id"`
			} `json:"user"`
			AuthenticatorSelection struct {
				ResidentKey      string `json:"residentKey"`
				UserVerification string `json:"userVerification"`
			} `json:"authenticatorSelection"`
			ExcludeCredentials []struct {
				ID string `json:"id"`
			} `json:"excludeCredentials"`
		} `json:"publicKey"`
	} `json:"options"`
	CeremonyID string `json:"ceremony_id"`
}

type requestOptions struct {
	Options struct {
		PublicKey struct {
			Challenge        string `json:"challenge"`
			UserVerification string `json:"userVerification"`
		} `json:"publicKey"`
	} `json:"options"`
	CeremonyID string `json:"ceremony_id"`
}

func (v *virtualAuthenticator) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": v.origin, "crossOrigin": false})
	return b
}

// register builds the attestation response for creation options.
func (v *virtualAuthenticator) register(t *testing.T, opts creationOptions) []byte {
	t.Helper()
	handle, err := b64.DecodeString(opts.Options.PublicKey.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	v.userHandle = handle

	raw, err := v.key.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	x, y := raw[1:33], raw[33:65]
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		t.Fatal(err)
	}
	authData := append([]byte{}, v.rpHash()...)
	authData = append(authData, 0x45) // UP | UV | AT
	authData = binary.BigEndian.AppendUint32(authData, v.signCount)
	authData = append(authData, make([]byte, 16)...) // AAGUID
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(v.credID)))
	authData = append(authData, v.credID...)
	authData = append(authData, cose...)

	att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(v.credID), "rawId": b64.EncodeToString(v.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(v.clientData("webauthn.create", opts.Options.PublicKey.Challenge)),
			"attestationObject": b64.EncodeToString(att),
		},
	})
	return body
}

// assertWith builds an assertion; the tamper hooks let tests break individual parts.
func (v *virtualAuthenticator) assertWith(t *testing.T, opts requestOptions, mutate func(authData, clientData []byte) ([]byte, []byte)) []byte {
	t.Helper()
	v.signCount++
	authData := append([]byte{}, v.rpHash()...)
	authData = append(authData, 0x05) // UP | UV
	authData = binary.BigEndian.AppendUint32(authData, v.signCount)
	cd := v.clientData("webauthn.get", opts.Options.PublicKey.Challenge)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, authData...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, v.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		authData, cd = mutate(authData, cd)
	}
	body, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(v.credID), "rawId": b64.EncodeToString(v.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cd),
			"authenticatorData": b64.EncodeToString(authData),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(v.userHandle),
		},
	})
	return body
}

func (v *virtualAuthenticator) assert(t *testing.T, opts requestOptions) []byte {
	return v.assertWith(t, opts, nil)
}
