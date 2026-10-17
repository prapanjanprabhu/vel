package auditlog_test

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/pkg/auditlog"
)

// goldenBundle builds a fixed batch of entries from two tenants so other implementations (the dashboard's
// verify page) can be tested against bytes produced by this one.
func goldenBundle(t *testing.T) *auditlog.Bundle {
	t.Helper()
	other := uuid.MustParse("99999999-8888-4777-8666-555555555555")
	var entries []auditlog.Entry
	for _, tn := range []uuid.UUID{tenant, other} {
		var prev auditlog.Hash
		for i := 1; i <= 3; i++ {
			e := auditlog.Entry{TenantID: tn, Seq: int64(i), At: time.Date(2026, 10, 17, 12, 10*i, 0, 987654000, time.UTC), ActorKind: "user", ActorID: "u-é", Action: "monitor.create", Resource: "monitor/x", PrevHash: prev}
			e.EntryHash = auditlog.ComputeHash(prev, e)
			prev = e.EntryHash
			entries = append(entries, e)
		}
	}
	leaves := make([]auditlog.Hash, len(entries))
	for i, e := range entries {
		leaves[i] = auditlog.LeafHash(e.TenantID, e.Seq, e.EntryHash)
	}
	b, err := auditlog.NewBundle(entries[1], time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC), leaves, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBundleVerifiesAndMatchesTheGoldenFile(t *testing.T) {
	b := goldenBundle(t)
	c, err := b.Verify()
	if err != nil || !c.EntryHashOK || !c.InBatchOK {
		t.Fatalf("%+v %v", c, err)
	}
	raw, _ := json.MarshalIndent(b, "", "  ")
	raw = append(raw, '\n')
	const path = "testdata/bundle_vector.json"
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, raw, 0o644); err != nil { // #nosec G306 -- test fixture
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(raw) {
		t.Fatalf("golden vector changed; if intentional run UPDATE_GOLDEN=1 go test ./auditlog and update the dashboard test")
	}
	parsed, err := auditlog.ParseBundle(want)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestBundleRejectsEverySortOfTampering(t *testing.T) {
	mut := func(f func(b *auditlog.Bundle)) error {
		b := goldenBundle(t)
		f(b)
		_, err := b.Verify()
		return err
	}
	for name, f := range map[string]func(b *auditlog.Bundle){
		"action":         func(b *auditlog.Bundle) { b.Entry.Action = "monitor.delete" },
		"actor":          func(b *auditlog.Bundle) { b.Entry.ActorID = "mallory" },
		"time":           func(b *auditlog.Bundle) { b.Entry.At = "2026-10-17T12:20:00.987655Z" },
		"seq":            func(b *auditlog.Bundle) { b.Entry.Seq = 2 + 1 },
		"tenant":         func(b *auditlog.Bundle) { b.Entry.TenantID = uuid.NewString() },
		"entry hash":     func(b *auditlog.Bundle) { b.Entry.EntryHash = strings.Repeat("0", 64) },
		"payload":        func(b *auditlog.Bundle) { b.Entry.PayloadB64 = base64.StdEncoding.EncodeToString([]byte("x")) },
		"root":           func(b *auditlog.Bundle) { b.Batch.Root = strings.Repeat("1", 64) },
		"index":          func(b *auditlog.Bundle) { b.Batch.LeafIndex = 2 },
		"path":           func(b *auditlog.Bundle) { b.Batch.Path[0] = strings.Repeat("2", 64) },
		"short path":     func(b *auditlog.Bundle) { b.Batch.Path = b.Batch.Path[:1] },
		"bad hex":        func(b *auditlog.Bundle) { b.Batch.Path[0] = "zz" },
		"huge path":      func(b *auditlog.Bundle) { b.Batch.Path = make([]string, 65) },
		"version":        func(b *auditlog.Bundle) { b.Version = 2 },
		"non-canonical":  func(b *auditlog.Bundle) { b.Entry.TenantID = "{" + b.Entry.TenantID + "}" },
		"loose time":     func(b *auditlog.Bundle) { b.Entry.At = "2026-10-17T12:20:00.987654+00:00" },
		"zero seq":       func(b *auditlog.Bundle) { b.Entry.Seq = 0 },
		"ots wrong root": func(b *auditlog.Bundle) { b.OTSB64 = base64.StdEncoding.EncodeToString(mustFixture(t, "hello.ots")) },
		"ots garbage":    func(b *auditlog.Bundle) { b.OTSB64 = "!!" },
	} {
		if err := mut(f); err == nil {
			t.Errorf("%s: tampering was accepted", name)
		}
	}
	// A bundle whose OpenTimestamps proof is for exactly its root is accepted.
	b := goldenBundle(t)
	root, _ := hexHash(b.Batch.Root)
	p := auditlog.NewProof(root)
	ts, _ := auditlog.ParseTimestamp(root[:], []byte{0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, 0x04, 0x03, 'a', '.', 'b'})
	_ = p.Merge(ts)
	b.OTSB64 = base64.StdEncoding.EncodeToString(p.Marshal())
	if c, err := b.Verify(); err != nil || !c.OTSMatches || c.OTS.Complete() {
		t.Fatalf("matching pending proof: %+v %v", c, err)
	}
}

func mustFixture(t *testing.T, name string) []byte { t.Helper(); return fixture(t, name) }

func hexHash(s string) (auditlog.Hash, error) {
	var h auditlog.Hash
	raw, err := hex.DecodeString(s)
	copy(h[:], raw)
	return h, err
}

func TestParseBundleIsStrict(t *testing.T) {
	if _, err := auditlog.ParseBundle([]byte(`{"version":1,"extra":1}`)); err == nil {
		t.Fatal("unknown fields must be refused")
	}
	if _, err := auditlog.ParseBundle([]byte(`nope`)); err == nil {
		t.Fatal("garbage")
	}
	if _, err := auditlog.ParseBundle(make([]byte, 2<<20)); err == nil {
		t.Fatal("oversized")
	}
}
