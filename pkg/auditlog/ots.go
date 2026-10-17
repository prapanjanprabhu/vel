package auditlog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
)

// A deliberately small reader/writer for the OpenTimestamps ".ots" detached timestamp format
// (https://github.com/opentimestamps/python-opentimestamps, opentimestamps/core/timestamp.py and serialize.py).
// It supports exactly what is needed to anchor a SHA-256 digest through public calendars and to check the result:
//
//	file   := magic 0x01(version) 0x08(sha256) digest[32] timestamp
//	item   := 0x00 attestation | op
//	op     := 0x08 (sha256) | 0x03 (ripemd160, legacy) | 0xf0 append varbytes | 0xf1 prepend varbytes
//	timestamp := ( 0xff item )* item           (every item but the last is preceded by 0xff)
//	attestation := tag[8] varbytes(payload)
//
// Any other operation (sha1, keccak, reverse, hexlify) or attestation type is reported as
// ErrUnsupported instead of being guessed at. Proofs are untrusted input: size, depth and fan-out are bounded.

var otsMagic = []byte("\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94")

var (
	tagPending = []byte{0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e}
	tagBitcoin = []byte{0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01}
)

const (
	opRIPEMD160 = 0x03
	opSHA256    = 0x08
	opAppend    = 0xf0
	opPrepend   = 0xf1

	maxProofBytes = 1 << 20
	maxDepth      = 512
	maxNodes      = 20000
	maxOpArg      = 4096
	maxAttPayload = 8192
)

// Errors.
var (
	ErrMalformed   = errors.New("auditlog: malformed OpenTimestamps proof")
	ErrUnsupported = errors.New("auditlog: unsupported OpenTimestamps feature")
)

// AttKind is the type of an attestation.
type AttKind int

// Attestation kinds.
const (
	AttPending AttKind = iota
	AttBitcoin
)

// Attestation is a claim attached to a point in the timestamp tree.
type Attestation struct {
	Kind   AttKind
	URI    string // calendar URL, for pending attestations
	Height uint64 // block height, for Bitcoin attestations
}

type edge struct {
	op   byte
	arg  []byte
	next *Timestamp
}

// Timestamp is a node of the proof tree: the message at this point, the attestations that vouch for it and the
// operations that derive further messages from it.
type Timestamp struct {
	Msg  []byte
	Atts []Attestation
	ops  []edge
}

// Proof is a parsed .ots file for a SHA-256 digest.
type Proof struct {
	Digest Hash
	Root   *Timestamp
}

// NewProof starts an empty proof for a digest.
func NewProof(digest Hash) *Proof {
	return &Proof{Digest: digest, Root: &Timestamp{Msg: append([]byte(nil), digest[:]...)}}
}

type reader struct {
	b     []byte
	pos   int
	nodes int
}

func (r *reader) byte() (byte, error) {
	if r.pos >= len(r.b) {
		return 0, fmt.Errorf("%w: unexpected end", ErrMalformed)
	}
	c := r.b[r.pos]
	r.pos++
	return c, nil
}

func (r *reader) bytes(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.b) {
		return nil, fmt.Errorf("%w: unexpected end", ErrMalformed)
	}
	out := r.b[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func (r *reader) uvarint() (uint64, error) {
	var v uint64
	for shift := uint(0); shift < 63; shift += 7 {
		c, err := r.byte()
		if err != nil {
			return 0, err
		}
		v |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			return v, nil
		}
	}
	return 0, fmt.Errorf("%w: varint too long", ErrMalformed)
}

func (r *reader) varbytes(max int) ([]byte, error) {
	n, err := r.uvarint()
	if err != nil {
		return nil, err
	}
	if n > math.MaxInt32 || int(n) > max {
		return nil, fmt.Errorf("%w: field too large", ErrMalformed)
	}
	return r.bytes(int(n))
}

// ParseProof reads a complete .ots file.
func ParseProof(data []byte) (*Proof, error) {
	if len(data) > maxProofBytes {
		return nil, fmt.Errorf("%w: file too large", ErrMalformed)
	}
	r := &reader{b: data}
	magic, err := r.bytes(len(otsMagic))
	if err != nil || !bytes.Equal(magic, otsMagic) {
		return nil, fmt.Errorf("%w: not an OpenTimestamps file", ErrMalformed)
	}
	if v, err := r.uvarint(); err != nil || v != 1 {
		return nil, fmt.Errorf("%w: unsupported major version", ErrUnsupported)
	}
	if t, err := r.byte(); err != nil || t != opSHA256 {
		return nil, fmt.Errorf("%w: only SHA-256 digests are supported", ErrUnsupported)
	}
	d, err := r.bytes(HashSize)
	if err != nil {
		return nil, err
	}
	p := &Proof{}
	copy(p.Digest[:], d)
	p.Root = &Timestamp{Msg: append([]byte(nil), d...)}
	if err := r.timestamp(p.Root, 0); err != nil {
		return nil, err
	}
	if r.pos != len(r.b) {
		return nil, fmt.Errorf("%w: trailing data", ErrMalformed)
	}
	return p, nil
}

// ParseTimestamp reads a bare serialized timestamp for msg (what a calendar returns) into a node.
func ParseTimestamp(msg, data []byte) (*Timestamp, error) {
	if len(data) > maxProofBytes {
		return nil, fmt.Errorf("%w: response too large", ErrMalformed)
	}
	r := &reader{b: data}
	t := &Timestamp{Msg: append([]byte(nil), msg...)}
	if err := r.timestamp(t, 0); err != nil {
		return nil, err
	}
	if r.pos != len(r.b) {
		return nil, fmt.Errorf("%w: trailing data", ErrMalformed)
	}
	return t, nil
}

func (r *reader) timestamp(t *Timestamp, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%w: nesting too deep", ErrMalformed)
	}
	for {
		tag, err := r.byte()
		if err != nil {
			return err
		}
		last := true
		if tag == 0xff {
			last = false
			if tag, err = r.byte(); err != nil {
				return err
			}
		}
		if err := r.item(t, tag, depth); err != nil {
			return err
		}
		if last {
			return nil
		}
	}
}

func (r *reader) item(t *Timestamp, tag byte, depth int) error {
	r.nodes++
	if r.nodes > maxNodes {
		return fmt.Errorf("%w: too many operations", ErrMalformed)
	}
	if tag == 0x00 {
		att, err := r.attestation()
		if err != nil {
			return err
		}
		t.Atts = append(t.Atts, att)
		return nil
	}
	var arg []byte
	var next []byte
	switch tag {
	case opSHA256:
		sum := sha256.Sum256(t.Msg)
		next = sum[:]
	case opRIPEMD160:
		// Early OpenTimestamps proofs (including the project's own example) start with RIPEMD-160. It is only used to
		// follow such proofs, never to create one.
		sum := ripemd160Sum(t.Msg)
		next = sum[:]
	case opAppend, opPrepend:
		var err error
		if arg, err = r.varbytes(maxOpArg); err != nil {
			return err
		}
		if tag == opAppend {
			next = append(append([]byte(nil), t.Msg...), arg...)
		} else {
			next = append(append([]byte(nil), arg...), t.Msg...)
		}
		if len(next) > maxProofBytes {
			return fmt.Errorf("%w: message too large", ErrMalformed)
		}
	default:
		return fmt.Errorf("%w: operation 0x%02x", ErrUnsupported, tag)
	}
	child := &Timestamp{Msg: next}
	t.ops = append(t.ops, edge{op: tag, arg: arg, next: child})
	return r.timestamp(child, depth+1)
}

func (r *reader) attestation() (Attestation, error) {
	tag, err := r.bytes(8)
	if err != nil {
		return Attestation{}, err
	}
	payload, err := r.varbytes(maxAttPayload)
	if err != nil {
		return Attestation{}, err
	}
	pr := &reader{b: payload}
	switch {
	case bytes.Equal(tag, tagPending):
		uri, err := pr.varbytes(1000)
		if err != nil || pr.pos != len(payload) {
			return Attestation{}, fmt.Errorf("%w: bad pending attestation", ErrMalformed)
		}
		return Attestation{Kind: AttPending, URI: string(uri)}, nil
	case bytes.Equal(tag, tagBitcoin):
		h, err := pr.uvarint()
		if err != nil || pr.pos != len(payload) {
			return Attestation{}, fmt.Errorf("%w: bad Bitcoin attestation", ErrMalformed)
		}
		return Attestation{Kind: AttBitcoin, Height: h}, nil
	}
	return Attestation{}, fmt.Errorf("%w: attestation type %s", ErrUnsupported, hex.EncodeToString(tag))
}

// ---- writing ----------------------------------------------------------------------------------

func putUvarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func putVarbytes(b, data []byte) []byte { return append(putUvarint(b, uint64(len(data))), data...) }

func (t *Timestamp) write(b []byte) []byte {
	type item func([]byte) []byte
	var items []item
	for _, a := range t.Atts {
		a := a
		items = append(items, func(b []byte) []byte {
			b = append(b, 0x00)
			switch a.Kind {
			case AttPending:
				b = append(b, tagPending...)
				return putVarbytes(b, putVarbytes(nil, []byte(a.URI)))
			default:
				b = append(b, tagBitcoin...)
				return putVarbytes(b, putUvarint(nil, a.Height))
			}
		})
	}
	for _, e := range t.ops {
		e := e
		items = append(items, func(b []byte) []byte {
			b = append(b, e.op)
			if e.op == opAppend || e.op == opPrepend {
				b = putVarbytes(b, e.arg)
			}
			return e.next.write(b)
		})
	}
	for i, it := range items {
		if i < len(items)-1 {
			b = append(b, 0xff)
		}
		b = it(b)
	}
	return b
}

// Marshal renders the proof as a .ots file.
func (p *Proof) Marshal() []byte {
	b := append([]byte(nil), otsMagic...)
	b = putUvarint(b, 1)
	b = append(b, opSHA256)
	b = append(b, p.Digest[:]...)
	return p.Root.write(b)
}

// ---- inspection and upgrade -------------------------------------------------------------------

// Leaf is an attestation together with the message it vouches for.
type Leaf struct {
	Att Attestation
	Msg []byte
}

// Leaves lists every attestation in the proof with the message it commits to.
func (p *Proof) Leaves() []Leaf {
	var out []Leaf
	var walk func(t *Timestamp)
	walk = func(t *Timestamp) {
		for _, a := range t.Atts {
			out = append(out, Leaf{Att: a, Msg: t.Msg})
		}
		for _, e := range t.ops {
			walk(e.next)
		}
	}
	walk(p.Root)
	return out
}

// Complete reports whether the proof carries at least one Bitcoin attestation.
func (p *Proof) Complete() bool {
	for _, l := range p.Leaves() {
		if l.Att.Kind == AttBitcoin {
			return true
		}
	}
	return false
}

// Merge adds the contents of another timestamp for the same message to the root, as a calendar response is
// added to a new proof.
func (p *Proof) Merge(t *Timestamp) error {
	if !bytes.Equal(p.Root.Msg, t.Msg) {
		return errors.New("auditlog: timestamp is for a different message")
	}
	p.Root.Atts = append(p.Root.Atts, t.Atts...)
	p.Root.ops = append(p.Root.ops, t.ops...)
	return nil
}

// replacePending swaps a pending attestation (identified by node message and URI) for the upgraded timestamp. It
// returns whether anything changed.
func (p *Proof) replacePending(msg []byte, uri string, with *Timestamp) bool {
	changed := false
	var walk func(t *Timestamp)
	walk = func(t *Timestamp) {
		if bytes.Equal(t.Msg, msg) {
			for i, a := range t.Atts {
				if a.Kind == AttPending && a.URI == uri {
					t.Atts = append(t.Atts[:i:i], t.Atts[i+1:]...)
					t.Atts = append(t.Atts, with.Atts...)
					t.ops = append(t.ops, with.ops...)
					changed = true
					break
				}
			}
		}
		for _, e := range t.ops {
			walk(e.next)
		}
	}
	walk(p.Root)
	return changed
}

// String summarises the proof for logs and the CLI.
func (p *Proof) String() string {
	var parts []string
	for _, l := range p.Leaves() {
		switch l.Att.Kind {
		case AttBitcoin:
			parts = append(parts, fmt.Sprintf("bitcoin block %d", l.Att.Height))
		default:
			parts = append(parts, "pending at "+l.Att.URI)
		}
	}
	return strings.Join(parts, ", ")
}
