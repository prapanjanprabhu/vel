package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/pkg/auditlog"
)

const fixtures = "../../../pkg/auditlog/testdata/"

type fakeBlocks map[uint64][]byte

func (f fakeBlocks) Header(_ context.Context, h uint64) ([]byte, error) {
	if b, ok := f[h]; ok {
		return b, nil
	}
	return nil, errors.New("unknown block")
}

func realBlocks(t *testing.T) blockFactory {
	t.Helper()
	raw, err := os.ReadFile(fixtures + "block-358391.header.hex")
	if err != nil {
		t.Fatal(err)
	}
	hdr, _ := hex.DecodeString(strings.TrimSpace(string(raw)))
	return func(string) auditlog.BlockSource { return fakeBlocks{358391: hdr} }
}

func cli(t *testing.T, blocks blockFactory, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var o, e bytes.Buffer
	code = run(args, strings.NewReader(stdin), &o, &e, blocks)
	return code, o.String(), e.String()
}

func TestOTSVerifiesTheRealBitcoinProof(t *testing.T) {
	code, out, errs := cli(t, realBlocks(t), "", "ots", "-file", fixtures+"hello.txt", fixtures+"hello.ots")
	if code != 0 || !strings.Contains(out, "block 358391") || !strings.Contains(out, "file matches") {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	// A different file, a header from the wrong block, and an unreachable explorer all fail.
	other := filepath.Join(t.TempDir(), "other.txt")
	_ = os.WriteFile(other, []byte("not hello world"), 0o600)
	if code, _, errs := cli(t, realBlocks(t), "", "ots", "-file", other, fixtures+"hello.ots"); code != 1 || !strings.Contains(errs, "FAILED") {
		t.Fatalf("wrong file: %d %s", code, errs)
	}
	if code, out, _ := cli(t, func(string) auditlog.BlockSource { return fakeBlocks{} }, "", "ots", fixtures+"hello.ots"); code != 1 || !strings.Contains(out, "FAILED") {
		t.Fatalf("unknown block: %d %s", code, out)
	}
	if code, out, _ := cli(t, nil, "", "ots", "-bitcoin", "off", fixtures+"hello.ots"); code != 0 || !strings.Contains(out, "NOT CHECKED") {
		t.Fatalf("offline: %d %s", code, out)
	}
	// Pending proofs are reported as such, not as verified.
	if code, out, _ := cli(t, realBlocks(t), "", "ots", fixtures+"inc.ots"); code != 0 || !strings.Contains(out, "PENDING") || strings.Contains(out, "OK: the digest") {
		t.Fatalf("pending: %d %s", code, out)
	}
	if code, _, errs := cli(t, realBlocks(t), "", "ots", fixtures+"hello.txt"); code != 1 || !strings.Contains(errs, "FAILED") {
		t.Fatalf("not a proof: %d %s", code, errs)
	}
}

func chainFile(t *testing.T, n int) (lines []string, tenant uuid.UUID) {
	t.Helper()
	tenant = uuid.New()
	var prev auditlog.Hash
	for i := 1; i <= n; i++ {
		e := auditlog.Entry{TenantID: tenant, Seq: int64(i), At: time.Date(2026, 10, 17, 12, i, 0, 0, time.UTC), ActorKind: "user", ActorID: "u", Action: "a.b", PrevHash: prev}
		e.EntryHash = auditlog.ComputeHash(prev, e)
		prev = e.EntryHash
		raw, _ := json.Marshal(e.ToJSON())
		lines = append(lines, string(raw))
	}
	return lines, tenant
}

func TestChainCommand(t *testing.T) {
	lines, tenant := chainFile(t, 5)
	good := strings.Join(lines, "\n") + "\n"
	if code, out, errs := cli(t, nil, good, "chain", "-"); code != 0 || !strings.Contains(out, "5 entries") {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if code, _, _ := cli(t, nil, good, "chain", "-tenant", tenant.String(), "-"); code != 0 {
		t.Fatal("explicit tenant")
	}
	if code, _, errs := cli(t, nil, good, "chain", "-tenant", uuid.NewString(), "-"); code != 1 || !strings.Contains(errs, "another tenant") {
		t.Fatalf("wrong tenant: %d %s", code, errs)
	}
	edited := strings.Replace(good, `"action":"a.b"`, `"action":"x.y"`, 1)
	if code, _, errs := cli(t, nil, edited, "chain", "-"); code != 1 || !strings.Contains(errs, "seq 1") {
		t.Fatalf("edited: %d %s", code, errs)
	}
	deleted := strings.Join(append(append([]string{}, lines[:2]...), lines[3:]...), "\n")
	if code, _, errs := cli(t, nil, deleted, "chain", "-"); code != 1 || !strings.Contains(errs, "seq 4") {
		t.Fatalf("deleted: %d %s", code, errs)
	}
	for name, in := range map[string]string{"empty": "", "garbage": "not json\n", "bad entry": `{"tenant_id":"x"}` + "\n"} {
		if code, _, _ := cli(t, nil, in, "chain", "-"); code != 1 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, _, _ := cli(t, nil, "", "chain", "/no/such/file"); code != 2 {
		t.Error("missing file is a usage/IO error")
	}
}

func TestProofCommand(t *testing.T) {
	golden, err := os.ReadFile(fixtures + "bundle_vector.json")
	if err != nil {
		t.Fatal(err)
	}
	code, out, errs := cli(t, realBlocks(t), string(golden), "proof", "-")
	if code != 0 || !strings.Contains(out, "leaf 1 of 6") || !strings.Contains(out, "PENDING: this batch has not been stamped") {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	bad := strings.Replace(string(golden), `"monitor.create"`, `"monitor.delete"`, 1)
	if code, _, errs := cli(t, realBlocks(t), bad, "proof", "-"); code != 1 || !strings.Contains(errs, "altered") {
		t.Fatalf("tampered: %d %s", code, errs)
	}
	// An OpenTimestamps file for some other digest is refused.
	if code, _, errs := cli(t, realBlocks(t), string(golden), "proof", "-ots", fixtures+"hello.ots", "-"); code != 1 || !strings.Contains(errs, "different digest") {
		t.Fatalf("wrong ots: %d %s", code, errs)
	}
	if code, _, _ := cli(t, nil, "nope", "proof", "-"); code != 1 {
		t.Fatal("garbage bundle")
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"bogus"}, {"chain"}, {"proof"}, {"ots"}, {"chain", "a", "b"}} {
		if code, _, _ := cli(t, nil, "", args...); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
	if code, out, _ := cli(t, nil, "", "version"); code != 0 || out == "" {
		t.Error("version")
	}
}
