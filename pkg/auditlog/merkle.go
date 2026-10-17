package auditlog

import (
	"crypto/sha256"
	"errors"
	"math/bits"
)

// Merkle trees follow RFC 6962 section 2.1 (the Certificate Transparency construction): leaf hashes are
// SHA-256(0x00 || data), interior nodes SHA-256(0x01 || left || right), and the tree over n leaves splits at the
// largest power of two smaller than n. The prefixes make a leaf indistinguishable from a node, which closes the
// second-preimage trick that plain "hash the pair" trees allow. Inputs here are already leaf hashes (see LeafHash).

// ErrBadProof is returned when an inclusion proof does not match the claimed root.
var ErrBadProof = errors.New("auditlog: inclusion proof does not match the root")

func node(l, r Hash) Hash {
	buf := make([]byte, 0, 1+2*HashSize)
	buf = append(buf, 0x01)
	buf = append(buf, l[:]...)
	buf = append(buf, r[:]...)
	return sha256.Sum256(buf)
}

// split returns the size of the left subtree for n > 1 leaves: the largest power of two smaller than n.
func split(n int) int { return 1 << (bits.Len(uint(n-1)) - 1) }

// Root returns the Merkle tree hash of the leaves. The tree of zero leaves is SHA-256 of the empty string.
func Root(leaves []Hash) Hash {
	switch len(leaves) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return leaves[0]
	}
	k := split(len(leaves))
	return node(Root(leaves[:k]), Root(leaves[k:]))
}

// InclusionPath returns the audit path for leaf idx (RFC 6962 PATH): the sibling hashes from the leaf up to the
// root, bottom first.
func InclusionPath(leaves []Hash, idx int) ([]Hash, error) {
	if idx < 0 || idx >= len(leaves) {
		return nil, errors.New("auditlog: leaf index out of range")
	}
	return path(leaves, idx), nil
}

func path(leaves []Hash, idx int) []Hash {
	if len(leaves) <= 1 {
		return nil
	}
	k := split(len(leaves))
	if idx < k {
		return append(path(leaves[:k], idx), Root(leaves[k:]))
	}
	return append(path(leaves[k:], idx-k), Root(leaves[:k]))
}

// VerifyInclusion recomputes the root from a leaf, its index, the tree size and the audit path, following
// RFC 9162 section 2.1.3.2, and compares it with the expected root.
func VerifyInclusion(leaf Hash, idx, size int, proof []Hash, root Hash) error {
	if idx < 0 || size <= 0 || idx >= size {
		return ErrBadProof
	}
	fn, sn := idx, size-1
	r := leaf
	for _, p := range proof {
		if sn == 0 {
			return ErrBadProof
		}
		if fn&1 == 1 || fn == sn {
			r = node(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = node(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || r != root {
		return ErrBadProof
	}
	return nil
}
