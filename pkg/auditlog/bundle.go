package auditlog

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// BundleVersion is the version of the proof bundle format.
const BundleVersion = 1

// EntryJSON is the wire form of an Entry. At keeps microsecond precision as text (the exact string that goes into
// the hash), so no float or time-zone conversion can change a byte.
type EntryJSON struct {
	TenantID   string `json:"tenant_id"`
	Seq        int64  `json:"seq"`
	At         string `json:"at"`
	ActorKind  string `json:"actor_kind"`
	ActorID    string `json:"actor_id"`
	Action     string `json:"action"`
	Resource   string `json:"resource"`
	PayloadB64 string `json:"payload_b64,omitempty"`
	PrevHash   string `json:"prev_hash"`
	EntryHash  string `json:"entry_hash"`
}

// ToJSON converts an entry to its wire form.
func (e Entry) ToJSON() EntryJSON {
	j := EntryJSON{TenantID: e.TenantID.String(), Seq: e.Seq, At: e.At.UTC().Format(atFormat), ActorKind: e.ActorKind, ActorID: e.ActorID,
		Action: e.Action, Resource: e.Resource, PrevHash: hex.EncodeToString(e.PrevHash[:]), EntryHash: hex.EncodeToString(e.EntryHash[:])}
	if len(e.Payload) > 0 {
		j.PayloadB64 = base64.StdEncoding.EncodeToString(e.Payload)
	}
	return j
}

func parseHash(s string) (Hash, error) {
	var h Hash
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != HashSize {
		return h, errors.New("not a 32-byte hex hash")
	}
	copy(h[:], b)
	return h, nil
}

// Entry parses the wire form, rejecting anything that does not round-trip to the same text.
func (j EntryJSON) Entry() (Entry, error) {
	var e Entry
	var err error
	if e.TenantID, err = uuid.Parse(j.TenantID); err != nil || e.TenantID.String() != j.TenantID {
		return e, errors.New("tenant_id is not a canonical UUID")
	}
	if j.Seq < 1 {
		return e, errors.New("seq must be at least 1")
	}
	e.Seq = j.Seq
	if e.At, err = time.Parse(atFormat, j.At); err != nil || e.At.UTC().Format(atFormat) != j.At {
		return e, errors.New("at is not a UTC microsecond timestamp")
	}
	e.ActorKind, e.ActorID, e.Action, e.Resource = j.ActorKind, j.ActorID, j.Action, j.Resource
	if j.PayloadB64 != "" {
		if e.Payload, err = base64.StdEncoding.DecodeString(j.PayloadB64); err != nil {
			return e, errors.New("payload_b64 is not base64")
		}
	}
	if e.PrevHash, err = parseHash(j.PrevHash); err != nil {
		return e, fmt.Errorf("prev_hash: %w", err)
	}
	if e.EntryHash, err = parseHash(j.EntryHash); err != nil {
		return e, fmt.Errorf("entry_hash: %w", err)
	}
	return e, nil
}

// BatchProof places an entry inside an hourly Merkle batch.
type BatchProof struct {
	Hour      string   `json:"hour"` // RFC 3339, UTC, on the hour
	Root      string   `json:"root"`
	LeafCount int      `json:"leaf_count"`
	LeafIndex int      `json:"leaf_index"`
	Path      []string `json:"path"`
}

// Bundle is everything needed to check one audit entry without trusting Vel: the entry, its Merkle inclusion
// proof, and (once the batch has been stamped) the OpenTimestamps proof for the batch root.
type Bundle struct {
	Version int        `json:"version"`
	Entry   EntryJSON  `json:"entry"`
	Batch   BatchProof `json:"batch"`
	OTSB64  string     `json:"ots_base64,omitempty"`
}

// Check is the outcome of verifying a bundle offline.
type Check struct {
	EntryHashOK bool   // the entry's fields hash to entry_hash
	InBatchOK   bool   // the entry's leaf is included in the batch root
	Root        Hash   // the batch root the proof commits to
	OTS         *Proof // parsed OpenTimestamps proof, nil if none was supplied
	OTSMatches  bool   // the OpenTimestamps proof is for exactly this root
}

// Verify checks the entry hash and the Merkle inclusion and, when present, that the OpenTimestamps proof is for
// this batch root. It does not contact any server: confirming the Bitcoin attestation is a separate step
// (VerifyBitcoin) because it needs block headers.
func (b *Bundle) Verify() (*Check, error) {
	if b.Version != BundleVersion {
		return nil, fmt.Errorf("unsupported bundle version %d", b.Version)
	}
	e, err := b.Entry.Entry()
	if err != nil {
		return nil, err
	}
	c := &Check{EntryHashOK: ComputeHash(e.PrevHash, e) == e.EntryHash}
	if !c.EntryHashOK {
		return c, errors.New("the entry does not hash to its entry_hash: it was altered")
	}
	if c.Root, err = parseHash(b.Batch.Root); err != nil {
		return c, fmt.Errorf("root: %w", err)
	}
	if len(b.Batch.Path) > 64 {
		return c, errors.New("path is too long")
	}
	path := make([]Hash, len(b.Batch.Path))
	for i, p := range b.Batch.Path {
		if path[i], err = parseHash(p); err != nil {
			return c, fmt.Errorf("path[%d]: %w", i, err)
		}
	}
	if err := VerifyInclusion(LeafHash(e.TenantID, e.Seq, e.EntryHash), b.Batch.LeafIndex, b.Batch.LeafCount, path, c.Root); err != nil {
		return c, err
	}
	c.InBatchOK = true
	if b.OTSB64 != "" {
		raw, err := base64.StdEncoding.DecodeString(b.OTSB64)
		if err != nil {
			return c, errors.New("ots_base64 is not base64")
		}
		if c.OTS, err = ParseProof(raw); err != nil {
			return c, err
		}
		c.OTSMatches = bytes.Equal(c.OTS.Digest[:], c.Root[:])
		if !c.OTSMatches {
			return c, errors.New("the OpenTimestamps proof is for a different digest than the batch root")
		}
	}
	return c, nil
}

// ParseBundle decodes a bundle strictly (unknown fields are refused).
func ParseBundle(data []byte) (*Bundle, error) {
	if len(data) > 1<<20 {
		return nil, errors.New("bundle too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var b Bundle
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("not a valid proof bundle: %w", err)
	}
	return &b, nil
}

// NewBundle assembles a bundle for the entry at leafIndex of a batch.
func NewBundle(e Entry, hour time.Time, leaves []Hash, leafIndex int, ots []byte) (*Bundle, error) {
	path, err := InclusionPath(leaves, leafIndex)
	if err != nil {
		return nil, err
	}
	root := Root(leaves)
	b := &Bundle{Version: BundleVersion, Entry: e.ToJSON(), Batch: BatchProof{
		Hour: hour.UTC().Format(time.RFC3339), Root: hex.EncodeToString(root[:]), LeafCount: len(leaves), LeafIndex: leafIndex, Path: []string{},
	}}
	for _, p := range path {
		b.Batch.Path = append(b.Batch.Path, hex.EncodeToString(p[:]))
	}
	if len(ots) > 0 {
		b.OTSB64 = base64.StdEncoding.EncodeToString(ots)
	}
	return b, nil
}
