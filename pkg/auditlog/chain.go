// Package auditlog holds the pure, dependency-light parts of Vel's tamper-evident audit log so that the API, the
// offline verifier CLI and tests all use the same code:
//
//   - chain.go:  the per-tenant SHA-256 hash chain (mirrors the SQL function audit_append, migration 0007);
//   - merkle.go: RFC 6962 Merkle trees over each hour's entries, with inclusion proofs;
//   - ots.go:    the subset of the OpenTimestamps proof format needed to anchor and check those roots.
//
// None of this code touches the network or a database; calendar and Bitcoin lookups live in anchor.go behind small
// interfaces.
package auditlog

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
)

// HashSize is the size of every hash in the log.
const HashSize = sha256.Size

// Hash is a SHA-256 value.
type Hash [HashSize]byte

// Entry is one audit_log row. Payload is the opaque stored payload bytes (empty when unused).
type Entry struct {
	TenantID  uuid.UUID
	Seq       int64
	At        time.Time
	ActorKind string
	ActorID   string
	Action    string
	Resource  string
	Payload   []byte
	PrevHash  Hash
	EntryHash Hash
}

// atFormat is the timestamp rendering used inside the hash: UTC, microseconds, trailing Z.
const atFormat = "2006-01-02T15:04:05.000000Z"

// lp is the length-prefixed encoding used by the SQL function vel_lp: byte length, a colon, the text.
func lp(s string) string { return strconv.Itoa(len(s)) + ":" + s }

// ComputeHash returns the entry hash for the given fields:
//
//	SHA-256( prev_hash || UTF8( lp(tenant) lp(seq) lp(at) lp(actor_kind) lp(actor_id) lp(action) lp(resource) ) || payload )
//
// exactly as audit_append computes it.
func ComputeHash(prev Hash, e Entry) Hash {
	h := sha256.New()
	h.Write(prev[:])
	h.Write([]byte(lp(e.TenantID.String()) + lp(strconv.FormatInt(e.Seq, 10)) + lp(e.At.UTC().Format(atFormat)) +
		lp(e.ActorKind) + lp(e.ActorID) + lp(e.Action) + lp(e.Resource)))
	h.Write(e.Payload)
	var out Hash
	copy(out[:], h.Sum(nil))
	return out
}

// Problem describes where a chain stops being trustworthy.
type Problem struct {
	Seq    int64  `json:"seq"`
	Reason string `json:"reason"`
}

func (p *Problem) Error() string {
	return fmt.Sprintf("audit chain broken at seq %d: %s", p.Seq, p.Reason)
}

// Reason texts. They are stable so callers and tests can match on them.
const (
	ReasonGap       = "sequence gap or duplicate"
	ReasonPrevHash  = "prev_hash does not match the previous entry"
	ReasonEntryHash = "entry_hash does not match the entry's content"
	ReasonTenant    = "entry belongs to another tenant"
	ReasonStart     = "chain does not start where it should"
)

// Checkpoint is a known-good point in a chain: the last verified sequence number and its entry hash. The zero
// checkpoint (Seq 0, zero hash) is the start of every chain.
type Checkpoint struct {
	Seq  int64
	Hash Hash
}

// Verifier checks entries one at a time so callers can stream a very long chain without holding it in memory.
type Verifier struct {
	tenant  uuid.UUID
	last    Checkpoint
	checked int64
}

// NewVerifier starts verification of tenant's chain after the given checkpoint.
func NewVerifier(tenant uuid.UUID, from Checkpoint) *Verifier {
	return &Verifier{tenant: tenant, last: from}
}

// Add verifies the next entry. After an error the verifier must not be reused.
func (v *Verifier) Add(e Entry) *Problem {
	switch {
	case e.TenantID != v.tenant:
		return &Problem{Seq: e.Seq, Reason: ReasonTenant}
	case e.Seq != v.last.Seq+1:
		return &Problem{Seq: e.Seq, Reason: ReasonGap}
	case !bytes.Equal(e.PrevHash[:], v.last.Hash[:]):
		return &Problem{Seq: e.Seq, Reason: ReasonPrevHash}
	case ComputeHash(e.PrevHash, e) != e.EntryHash:
		return &Problem{Seq: e.Seq, Reason: ReasonEntryHash}
	}
	v.last = Checkpoint{Seq: e.Seq, Hash: e.EntryHash}
	v.checked++
	return nil
}

// Head is the last verified checkpoint.
func (v *Verifier) Head() Checkpoint { return v.last }

// Checked is how many entries were verified.
func (v *Verifier) Checked() int64 { return v.checked }

// VerifyChain verifies a complete slice that starts right after `from`.
func VerifyChain(tenant uuid.UUID, from Checkpoint, entries []Entry) (Checkpoint, *Problem) {
	v := NewVerifier(tenant, from)
	for _, e := range entries {
		if p := v.Add(e); p != nil {
			return v.Head(), p
		}
	}
	return v.Head(), nil
}

// LeafHash is the Merkle leaf for an entry: it binds the tenant and sequence number to the entry hash, so a leaf
// cannot be replayed as a different entry.
func LeafHash(tenant uuid.UUID, seq int64, entry Hash) Hash {
	buf := make([]byte, 0, 1+16+8+HashSize)
	buf = append(buf, 0x00)
	buf = append(buf, tenant[:]...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(seq)) // #nosec G115 -- seq is >= 1 by table constraint
	buf = append(buf, entry[:]...)
	return sha256.Sum256(buf)
}
