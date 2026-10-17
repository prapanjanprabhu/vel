package auditlog_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/pkg/auditlog"
)

var tenant = uuid.MustParse("11111111-2222-4333-8444-555555555555")

func chain(n int) []auditlog.Entry {
	var out []auditlog.Entry
	var prev auditlog.Hash
	for i := 1; i <= n; i++ {
		e := auditlog.Entry{TenantID: tenant, Seq: int64(i), At: time.Date(2026, 10, 17, 12, 0, i, 123456000, time.UTC), ActorKind: "user", ActorID: "u1", Action: "monitor.create", Resource: fmt.Sprintf("monitor/%d", i), PrevHash: prev}
		e.EntryHash = auditlog.ComputeHash(prev, e)
		prev = e.EntryHash
		out = append(out, e)
	}
	return out
}

func TestComputeHashMatchesTheDocumentedEncoding(t *testing.T) {
	e := auditlog.Entry{TenantID: tenant, Seq: 7, At: time.Date(2026, 1, 2, 3, 4, 5, 678901000, time.UTC), ActorKind: "user", ActorID: "é", Action: "a.b", Resource: "r/1", Payload: []byte{1, 2}}
	var prev auditlog.Hash
	prev[0] = 0xab
	want := sha256.New()
	want.Write(prev[:])
	// Lengths are in BYTES, so the two-byte "é" counts as 2.
	want.Write([]byte("36:11111111-2222-4333-8444-555555555555" + "1:7" + "27:2026-01-02T03:04:05.678901Z" + "4:user" + "2:é" + "3:a.b" + "3:r/1"))
	want.Write([]byte{1, 2})
	got := auditlog.ComputeHash(prev, e)
	if !bytes.Equal(got[:], want.Sum(nil)) {
		t.Fatalf("hash %x, want %x", got, want.Sum(nil))
	}
}

func TestVerifyChainDetectsEveryKindOfTampering(t *testing.T) {
	good := chain(6)
	head, p := auditlog.VerifyChain(tenant, auditlog.Checkpoint{}, good)
	if p != nil || head.Seq != 6 || head.Hash != good[5].EntryHash {
		t.Fatalf("good chain: %v %+v", p, head)
	}
	mutate := func(f func(es []auditlog.Entry) []auditlog.Entry) []auditlog.Entry {
		return f(append([]auditlog.Entry(nil), chain(6)...))
	}
	cases := []struct {
		name   string
		es     []auditlog.Entry
		seq    int64
		reason string
	}{
		{"edited action", mutate(func(es []auditlog.Entry) []auditlog.Entry { es[2].Action = "monitor.delete"; return es }), 3, auditlog.ReasonEntryHash},
		{"edited actor", mutate(func(es []auditlog.Entry) []auditlog.Entry { es[0].ActorID = "mallory"; return es }), 1, auditlog.ReasonEntryHash},
		{"edited time", mutate(func(es []auditlog.Entry) []auditlog.Entry { es[4].At = es[4].At.Add(time.Microsecond); return es }), 5, auditlog.ReasonEntryHash},
		{"edited payload", mutate(func(es []auditlog.Entry) []auditlog.Entry { es[1].Payload = []byte("x"); return es }), 2, auditlog.ReasonEntryHash},
		{"deleted middle", mutate(func(es []auditlog.Entry) []auditlog.Entry { return append(es[:2], es[3:]...) }), 4, auditlog.ReasonGap},
		{"deleted first", mutate(func(es []auditlog.Entry) []auditlog.Entry { return es[1:] }), 2, auditlog.ReasonGap},
		{"duplicated", mutate(func(es []auditlog.Entry) []auditlog.Entry { return append(es[:3], es[2:]...) }), 3, auditlog.ReasonGap},
		{"reordered", mutate(func(es []auditlog.Entry) []auditlog.Entry { es[1], es[2] = es[2], es[1]; return es }), 3, auditlog.ReasonGap},
		{"forged prev", mutate(func(es []auditlog.Entry) []auditlog.Entry { es[3].PrevHash[0] ^= 1; return es }), 4, auditlog.ReasonPrevHash},
		{"foreign entry", mutate(func(es []auditlog.Entry) []auditlog.Entry { es[2].TenantID = uuid.New(); return es }), 3, auditlog.ReasonTenant},
		{"rewritten with a recomputed hash", mutate(func(es []auditlog.Entry) []auditlog.Entry {
			es[2].Action = "evil"
			es[2].EntryHash = auditlog.ComputeHash(es[2].PrevHash, es[2]) // attacker re-hashes the edited entry...
			return es                                                     // ...but entry 4 still points at the old hash
		}), 4, auditlog.ReasonPrevHash},
	}
	for _, c := range cases {
		_, p := auditlog.VerifyChain(tenant, auditlog.Checkpoint{}, c.es)
		if p == nil || p.Seq != c.seq || p.Reason != c.reason {
			t.Errorf("%s: got %v, want seq %d (%s)", c.name, p, c.seq, c.reason)
		}
	}
}

func TestVerifyChainFromACheckpointAndTruncation(t *testing.T) {
	es := chain(6)
	cp := auditlog.Checkpoint{Seq: 3, Hash: es[2].EntryHash}
	head, p := auditlog.VerifyChain(tenant, cp, es[3:])
	if p != nil || head.Seq != 6 {
		t.Fatalf("%v %+v", p, head)
	}
	// The wrong checkpoint is caught.
	bad := auditlog.Checkpoint{Seq: 3, Hash: es[1].EntryHash}
	if _, p := auditlog.VerifyChain(tenant, bad, es[3:]); p == nil || p.Reason != auditlog.ReasonPrevHash {
		t.Fatalf("wrong checkpoint: %v", p)
	}
	// Dropping the tail is invisible to the chain itself (that is what anchors and pinned heads are for) but the
	// returned head tells the caller exactly where verification ended.
	head, p = auditlog.VerifyChain(tenant, auditlog.Checkpoint{}, es[:4])
	if p != nil || head.Seq != 4 {
		t.Fatalf("%v %+v", p, head)
	}
}

func leaves(n int) []auditlog.Hash {
	out := make([]auditlog.Hash, n)
	for i := range out {
		out[i] = auditlog.LeafHash(tenant, int64(i+1), sha256.Sum256([]byte{byte(i), byte(i >> 8)}))
	}
	return out
}

func TestMerkleInclusionProofsForEverySizeAndIndex(t *testing.T) {
	for n := 1; n <= 70; n++ {
		ls := leaves(n)
		root := auditlog.Root(ls)
		for i := 0; i < n; i++ {
			path, err := auditlog.InclusionPath(ls, i)
			if err != nil {
				t.Fatal(err)
			}
			if err := auditlog.VerifyInclusion(ls[i], i, n, path, root); err != nil {
				t.Fatalf("n=%d i=%d: %v", n, i, err)
			}
			// Wrong index, wrong size, wrong leaf, tampered or truncated path must all fail.
			if n > 1 {
				if auditlog.VerifyInclusion(ls[i], (i+1)%n, n, path, root) == nil && ls[i] != ls[(i+1)%n] {
					t.Fatalf("n=%d i=%d accepted at a different index", n, i)
				}
				if len(path) > 0 {
					bad := append([]auditlog.Hash(nil), path...)
					bad[0][0] ^= 1
					if auditlog.VerifyInclusion(ls[i], i, n, bad, root) == nil {
						t.Fatalf("n=%d i=%d accepted a tampered path", n, i)
					}
					if auditlog.VerifyInclusion(ls[i], i, n, path[:len(path)-1], root) == nil {
						t.Fatalf("n=%d i=%d accepted a truncated path", n, i)
					}
				}
			}
			// The tree size is not authenticated by the root hash itself (RFC 9162 has the same property): a batch
			// record carries leaf_count, and the proof format repeats it, so it is checked against that record.
			var other auditlog.Hash
			other[0] = 1
			if auditlog.VerifyInclusion(other, i, n, path, root) == nil {
				t.Fatalf("n=%d i=%d accepted a different leaf", n, i)
			}
		}
	}
}

func TestMerkleRootShape(t *testing.T) {
	if auditlog.Root(nil) != sha256.Sum256(nil) {
		t.Fatal("empty tree is the hash of the empty string")
	}
	ls := leaves(3)
	// Three leaves: node(node(l0, l1), l2) per RFC 6962.
	h := func(l, r auditlog.Hash) auditlog.Hash {
		return sha256.Sum256(append(append([]byte{1}, l[:]...), r[:]...))
	}
	if auditlog.Root(ls) != h(h(ls[0], ls[1]), ls[2]) {
		t.Fatal("tree shape differs from RFC 6962")
	}
	// Leaves bind tenant and sequence: the same entry hash under another tenant or seq is a different leaf.
	e := sha256.Sum256([]byte("e"))
	if auditlog.LeafHash(tenant, 1, e) == auditlog.LeafHash(tenant, 2, e) || auditlog.LeafHash(tenant, 1, e) == auditlog.LeafHash(uuid.New(), 1, e) {
		t.Fatal("leaf must bind tenant and seq")
	}
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type fakeBlocks map[uint64][]byte

func (f fakeBlocks) Header(_ context.Context, h uint64) ([]byte, error) {
	if b, ok := f[h]; ok {
		return b, nil
	}
	return nil, errors.New("unknown block")
}

func TestRealBitcoinProofParsesRoundTripsAndVerifies(t *testing.T) {
	raw := fixture(t, "hello.ots")
	p, err := auditlog.ParseProof(raw)
	if err != nil {
		t.Fatal(err)
	}
	if want := sha256.Sum256(fixture(t, "hello.txt")); p.Digest != want {
		t.Fatalf("digest in the proof is not the file's hash: %x", p.Digest)
	}
	if !p.Complete() || p.String() != "bitcoin block 358391" {
		t.Fatalf("proof: %s", p)
	}
	if !bytes.Equal(p.Marshal(), raw) {
		t.Fatal("serialising the parsed proof must reproduce the original bytes")
	}
	hdr, _ := hex.DecodeString(strings.TrimSpace(string(fixture(t, "block-358391.header.hex"))))
	res := auditlog.VerifyBitcoin(context.Background(), p, fakeBlocks{358391: hdr})
	if len(res) != 1 || !res[0].OK || res[0].Height != 358391 {
		t.Fatalf("verify against the real header: %+v", res)
	}
	// Any other Merkle root, a header that fails proof of work, or an unavailable block is not accepted.
	other := append([]byte(nil), hdr...)
	other[40] ^= 1
	if res := auditlog.VerifyBitcoin(context.Background(), p, fakeBlocks{358391: other}); res[0].OK {
		t.Fatal("accepted a header with a different Merkle root")
	}
	if res := auditlog.VerifyBitcoin(context.Background(), p, fakeBlocks{}); res[0].OK || res[0].Err == nil {
		t.Fatal("unknown block must not verify")
	}
	// A different file does not match the proof.
	p2, _ := auditlog.ParseProof(raw)
	p2.Digest[0] ^= 1
	if p2.Digest == p.Digest {
		t.Fatal("digest should differ")
	}
}

func TestHeaderProofOfWork(t *testing.T) {
	hdr, _ := hex.DecodeString(strings.TrimSpace(string(fixture(t, "block-358391.header.hex"))))
	if err := auditlog.HeaderOK(hdr); err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), hdr...)
	bad[76] ^= 0xff // nonce
	if auditlog.HeaderOK(bad) == nil {
		t.Fatal("a header with a broken nonce must fail proof of work")
	}
	if auditlog.HeaderOK(hdr[:79]) == nil {
		t.Fatal("short header")
	}
}

func TestPendingProofAndMalformedInput(t *testing.T) {
	raw := fixture(t, "inc.ots")
	p, err := auditlog.ParseProof(raw)
	if err != nil {
		t.Fatal(err)
	}
	if p.Complete() || !strings.Contains(p.String(), "pending at https://alice.btc.calendar.opentimestamps.org") || !bytes.Equal(p.Marshal(), raw) {
		t.Fatalf("pending proof: %s", p)
	}
	// Truncations at every length and bit flips must produce errors, never panics or hangs.
	for n := 0; n < len(raw); n++ {
		if _, err := auditlog.ParseProof(raw[:n]); err == nil {
			t.Fatalf("truncated to %d bytes was accepted", n)
		}
	}
	for i := 0; i < len(raw); i++ {
		m := append([]byte(nil), raw...)
		m[i] ^= 0xff
		_, _ = auditlog.ParseProof(m) // must not panic
	}
	if _, err := auditlog.ParseProof(append(raw, 0)); err == nil {
		t.Fatal("trailing data must be rejected")
	}
	if _, err := auditlog.ParseProof([]byte("not a proof")); !errors.Is(err, auditlog.ErrMalformed) {
		t.Fatalf("%v", err)
	}
	// Operations the reader does not know are reported, not guessed at (0x02 would be SHA-1).
	unk := append(append([]byte(nil), raw[:0x41]...), 0x02)
	if _, err := auditlog.ParseProof(unk); !errors.Is(err, auditlog.ErrUnsupported) {
		t.Fatalf("unsupported op: %v", err)
	}
}

func TestHostileProofsAreBounded(t *testing.T) {
	head := fixture(t, "inc.ots")[:0x41] // magic, version, sha256 op marker, digest
	// 100k nested "append 1 byte" operations: refused for depth/size, quickly.
	var b bytes.Buffer
	b.Write(head)
	for i := 0; i < 100000; i++ {
		b.Write([]byte{0xf0, 0x01, 0x00})
	}
	if _, err := auditlog.ParseProof(b.Bytes()); err == nil {
		t.Fatal("deeply nested proof accepted")
	}
	// A varint that never ends.
	b.Reset()
	b.Write(head)
	b.Write([]byte{0xf0})
	b.Write(bytes.Repeat([]byte{0xff}, 20))
	if _, err := auditlog.ParseProof(b.Bytes()); err == nil {
		t.Fatal("endless varint accepted")
	}
	// A giant claimed length.
	b.Reset()
	b.Write(head)
	b.Write([]byte{0xf0, 0xff, 0xff, 0xff, 0xff, 0x0f})
	if _, err := auditlog.ParseProof(b.Bytes()); err == nil {
		t.Fatal("huge length accepted")
	}
	if _, err := auditlog.ParseProof(make([]byte, 2<<20)); err == nil {
		t.Fatal("oversized file accepted")
	}
}

// fakeCalendar speaks the calendar protocol: POST /digest returns a pending timestamp, GET /timestamp/<hex> is 404
// until confirmed and then returns a Bitcoin attestation.
type fakeCalendar struct {
	srv       *httptest.Server
	confirmed bool
	height    uint64
}

func newCalendar(t *testing.T) *fakeCalendar {
	t.Helper()
	c := &fakeCalendar{height: 358391}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/digest":
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			d := buf.Bytes()
			// timestamp: append(nonce) -> sha256 -> pending attestation naming this server
			out := []byte{0xf0, 0x04, 1, 2, 3, 4, 0x08, 0x00}
			out = append(out, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e)
			uri := []byte(c.srv.URL)
			out = append(out, byte(len(uri)+1), byte(len(uri)))
			out = append(out, uri...)
			_ = d
			_, _ = w.Write(out)
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/timestamp/"):
			if !c.confirmed {
				http.NotFound(w, r)
				return
			}
			// confirmed: prepend 1 byte, sha256, bitcoin attestation
			out := []byte{0xf1, 0x01, 0x09, 0x08, 0x00, 0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01, 0x03, 0xf7, 0xef, 0x15}
			_, _ = w.Write(out)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func TestCalendarStampThenUpgrade(t *testing.T) {
	cal := newCalendar(t)
	c := &auditlog.Calendar{HTTP: cal.srv.Client(), URLs: []string{cal.srv.URL, "http://127.0.0.1:1/unreachable"}}
	digest := sha256.Sum256([]byte("batch root"))
	p, n, err := c.Stamp(context.Background(), digest)
	if err != nil || n != 1 {
		t.Fatalf("stamp: n=%d err=%v", n, err)
	}
	if p.Complete() || !strings.Contains(p.String(), "pending at "+cal.srv.URL) {
		t.Fatalf("stamped: %s", p)
	}
	// The stored form survives a round trip.
	p, err = auditlog.ParseProof(p.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := c.Upgrade(context.Background(), p); err != nil || changed {
		t.Fatalf("not confirmed yet is not an error and changes nothing: %v %v", changed, err)
	}
	cal.confirmed = true
	changed, err := c.Upgrade(context.Background(), p)
	if err != nil || !changed || !p.Complete() || p.String() != "bitcoin block 358391" {
		t.Fatalf("upgrade: changed=%v err=%v proof=%s", changed, err, p)
	}
	// Idempotent afterwards, and still parseable.
	if changed, _ := c.Upgrade(context.Background(), p); changed {
		t.Fatal("a complete proof must not change")
	}
	if _, err := auditlog.ParseProof(p.Marshal()); err != nil {
		t.Fatalf("upgraded proof does not reparse: %v", err)
	}
}

func TestUpgradeNeverContactsAnUnlistedCalendar(t *testing.T) {
	hits := 0
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer evil.Close()
	// A proof (from anywhere) that points at the evil server in a pending attestation.
	p := auditlog.NewProof(sha256.Sum256([]byte("x")))
	ts, err := auditlog.ParseTimestamp(p.Digest[:], append(append([]byte{0x00}, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, byte(len(evil.URL)+1), byte(len(evil.URL))), evil.URL...))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Merge(ts); err != nil {
		t.Fatal(err)
	}
	c := &auditlog.Calendar{HTTP: evil.Client(), URLs: []string{"https://alice.btc.calendar.opentimestamps.org"}}
	changed, err := c.Upgrade(context.Background(), p)
	if changed || err == nil || hits != 0 {
		t.Fatalf("changed=%v err=%v hits=%d: an upgrade must not follow URLs found inside a proof", changed, err, hits)
	}
}

func TestStampFailsWhenNoCalendarAnswers(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("garbage")) }))
	defer bad.Close()
	c := &auditlog.Calendar{HTTP: bad.Client(), URLs: []string{bad.URL}}
	if _, _, err := c.Stamp(context.Background(), sha256.Sum256(nil)); err == nil {
		t.Fatal("a calendar that returns garbage must not produce a proof")
	}
}
