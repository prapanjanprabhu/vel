package audit_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
	"github.com/vel-app/vel/pkg/auditlog"
)

var ctx = context.Background()

// seed makes a team and generates audit entries by doing real work (every create writes to the chain).
func seed(t *testing.T, h *apitest.Harness, email string, monitors int) (*apitest.Client, uuid.UUID) {
	t.Helper()
	c := h.User(email, "Team "+email)
	for i := 0; i < monitors; i++ {
		if r := c.Do("POST", "/v1/monitors", map[string]any{"name": "m" + strconv.Itoa(i), "type": "http", "target": "https://example.com/" + strconv.Itoa(i)}); r.Code != 201 {
			t.Fatalf("monitor: %d %s", r.Code, r.Body)
		}
	}
	_, tenantID := c.IDs()
	return c, tenantID
}

// overHour moves the harness clock far enough that every entry written so far belongs to a finished hour.
func overHour(h *apitest.Harness) { h.Clock.Advance(2*time.Hour + 10*time.Minute) }

func entries(t *testing.T, c *apitest.Client) []map[string]any {
	t.Helper()
	r := c.Do("GET", "/v1/audit?limit=500", nil)
	if r.Code != 200 {
		t.Fatalf("list: %d %s", r.Code, r.Body)
	}
	var out []map[string]any
	for _, e := range r.JSON()["entries"].([]any) {
		out = append(out, e.(map[string]any))
	}
	return out
}

func TestBatchesAreBuiltOnlyAfterTheHourAndGracePeriod(t *testing.T) {
	h := apitest.New(t)
	seed(t, h, "owner@example.test", 2)

	// Right now the current hour is still open: nothing to build.
	st, err := h.Batcher.Run(ctx)
	if err != nil || st.Built != 0 {
		t.Fatalf("open hour: %+v %v", st, err)
	}
	overHour(h)
	st, err = h.Batcher.Run(ctx)
	if err != nil || st.Built < 1 {
		t.Fatalf("after the hour: %+v %v", st, err)
	}
	// Idempotent, and two instances running together never duplicate or fail.
	if st, err := h.Batcher.Run(ctx); err != nil || st.Built != 0 {
		t.Fatalf("second run: %+v %v", st, err)
	}
	h.Clock.Advance(3 * time.Hour)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := h.Batcher.Run(ctx); err != nil {
				t.Errorf("concurrent run: %v", err)
			}
		}()
	}
	wg.Wait()
	var n, distinct int
	if err := h.Env.Admin.QueryRow(ctx, `SELECT count(*), count(DISTINCT hour) FROM audit_batches`).Scan(&n, &distinct); err != nil || n != distinct {
		t.Fatalf("batches: %d rows, %d distinct hours (%v)", n, distinct, err)
	}
	// Consecutive hours, no gaps (empty hours get an empty batch so a gap is itself suspicious).
	var gaps int
	if err := h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM (SELECT hour - lag(hour) OVER (ORDER BY hour) AS d FROM audit_batches) x WHERE d IS NOT NULL AND d <> interval '1 hour'`).Scan(&gaps); err != nil || gaps != 0 {
		t.Fatalf("gaps: %d %v", gaps, err)
	}
}

func TestProofBundleVerifiesOfflineAndLeavesAreOpaque(t *testing.T) {
	h := apitest.New(t)
	a, _ := seed(t, h, "a@example.test", 3)
	b, _ := seed(t, h, "b@example.test", 2)

	// Before batching, the honest answer is "not yet".
	if r := a.Do("GET", "/v1/audit/1/proof", nil); r.Code != 409 || r.ErrCode() != "not_anchored_yet" {
		t.Fatalf("before batching: %d %s", r.Code, r.Body)
	}
	overHour(h)
	if _, err := h.Batcher.Run(ctx); err != nil {
		t.Fatal(err)
	}

	seen := map[int]bool{}
	for _, c := range []*apitest.Client{a, b} {
		for _, e := range entries(t, c) {
			seq := int(e["seq"].(float64))
			r := c.Do("GET", "/v1/audit/"+strconv.Itoa(seq)+"/proof", nil)
			if r.Code != 200 {
				t.Fatalf("proof %d: %d %s", seq, r.Code, r.Body)
			}
			bundle, err := auditlog.ParseBundle(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			chk, err := bundle.Verify()
			if err != nil || !chk.InBatchOK || !chk.EntryHashOK {
				t.Fatalf("seq %d: %+v %v", seq, chk, err)
			}
			if bundle.Entry.EntryHash != e["entry_hash"] {
				t.Fatalf("bundle is for a different entry")
			}
			if bundle.Batch.LeafCount < 2 {
				t.Fatalf("both teams' entries share a batch: %d leaves", bundle.Batch.LeafCount)
			}
			// The root is the same for everyone in the hour, and public.
			seen[bundle.Batch.LeafIndex] = true
			if strings.Contains(string(r.Body), "tenant_id") && !strings.Contains(string(r.Body), bundle.Entry.TenantID) {
				t.Fatal("unexpected tenant data")
			}
		}
	}
	if len(seen) < 3 {
		t.Fatalf("leaf indexes should differ: %v", seen)
	}
	// Unknown entries and bad input.
	for path, want := range map[string]int{"/v1/audit/99999/proof": 404, "/v1/audit/0/proof": 404, "/v1/audit/x/proof": 404, "/v1/audit/-1/proof": 404} {
		if r := a.Do("GET", path, nil); r.Code != want {
			t.Errorf("%s: %d", path, r.Code)
		}
	}
}

func TestVerifyDetectsEditsDeletionsAndConsistentRewrites(t *testing.T) {
	h := apitest.New(t)
	c, tenantID := seed(t, h, "owner@example.test", 4)
	overHour(h)
	if _, err := h.Batcher.Run(ctx); err != nil {
		t.Fatal(err)
	}
	rep := c.Do("GET", "/v1/audit/verify", nil).JSON()
	if rep["ok"] != true || rep["entries"].(float64) < 5 {
		t.Fatalf("clean verify: %v", rep)
	}
	anchors := rep["anchors"].(map[string]any)
	if anchors["hours_checked"].(float64) < 1 || len(anchors["issues"].([]any)) != 0 {
		t.Fatalf("anchors: %v", anchors)
	}

	// The attacker is the database owner: disable the append-only triggers and rewrite history.
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := h.Env.Admin.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	exec(`ALTER TABLE audit_log DISABLE TRIGGER USER`)

	// 1. Edit one entry without re-hashing: the chain itself breaks right there.
	exec(`UPDATE audit_log SET action = 'monitor.delete' WHERE tenant_id = $1 AND seq = 3`, tenantID)
	r := c.Do("GET", "/v1/audit/verify", nil).JSON()
	prob, _ := r["problem"].(map[string]any)
	if r["ok"] != false || prob == nil || prob["seq"] != float64(3) || prob["reason"] != auditlog.ReasonEntryHash {
		t.Fatalf("edit: %v", r)
	}

	// 2. A clever attacker re-computes every hash from the edit onwards, so the chain is internally consistent.
	rows, err := h.Env.Admin.Query(ctx, `SELECT seq, at, actor_kind, actor_id, action, resource, payload_enc FROM audit_log WHERE tenant_id = $1 ORDER BY seq`, tenantID)
	if err != nil {
		t.Fatal(err)
	}
	var all []auditlog.Entry
	for rows.Next() {
		e := auditlog.Entry{TenantID: tenantID}
		if err := rows.Scan(&e.Seq, &e.At, &e.ActorKind, &e.ActorID, &e.Action, &e.Resource, &e.Payload); err != nil {
			t.Fatal(err)
		}
		e.At = e.At.UTC()
		all = append(all, e)
	}
	rows.Close()
	var prev auditlog.Hash
	for _, e := range all {
		e.PrevHash = prev
		e.EntryHash = auditlog.ComputeHash(prev, e)
		prev = e.EntryHash
		exec(`UPDATE audit_log SET prev_hash = $3, entry_hash = $4 WHERE tenant_id = $1 AND seq = $2`, tenantID, e.Seq, e.PrevHash[:], e.EntryHash[:])
	}
	r = c.Do("GET", "/v1/audit/verify", nil).JSON()
	if r["problem"] != nil {
		t.Fatalf("a consistently rewritten chain is internally valid by construction: %v", r)
	}
	issues := r["anchors"].(map[string]any)["issues"].([]any)
	if r["ok"] != false || len(issues) == 0 || issues[0].(map[string]any)["kind"] != "history_changed" {
		t.Fatalf("the anchored summary must expose the rewrite: %v", r)
	}

	// 3. The proof an auditor saved earlier no longer matches the live chain: the batch still has the old leaf.
	if p := c.Do("GET", "/v1/audit/3/proof", nil); p.Code != 409 || p.ErrCode() != "batch_inconsistent" {
		t.Fatalf("proof for a rewritten entry: %d %s", p.Code, p.Body)
	}

	// 4. Dropping the tail (the chain stays valid) is caught the same way.
	exec(`DELETE FROM audit_log WHERE tenant_id = $1 AND seq > 4`, tenantID)
	r = c.Do("GET", "/v1/audit/verify", nil).JSON()
	if r["ok"] != false || r["problem"] != nil || len(r["anchors"].(map[string]any)["issues"].([]any)) == 0 {
		t.Fatalf("tail truncation: %v", r)
	}
	exec(`ALTER TABLE audit_log ENABLE TRIGGER USER`)
}

func TestEntriesAddedToAnAnchoredHourAreFlagged(t *testing.T) {
	h := apitest.New(t)
	seed(t, h, "first@example.test", 2)
	overHour(h)
	if _, err := h.Batcher.Run(ctx); err != nil {
		t.Fatal(err)
	}
	// A second team starts acting "in" an hour that has already been anchored (the database clock is real time,
	// the harness clock is ahead): its entries are not in that hour's batch.
	late, _ := seed(t, h, "late@example.test", 1)
	rep := late.Do("GET", "/v1/audit/verify", nil).JSON()
	issues := rep["anchors"].(map[string]any)["issues"].([]any)
	if rep["ok"] != false || len(issues) == 0 || issues[0].(map[string]any)["kind"] != "added_after_anchor" {
		t.Fatalf("late entries: %v", rep)
	}
}

func TestBatchesAreAppendOnly(t *testing.T) {
	h := apitest.New(t)
	seed(t, h, "owner@example.test", 1)
	overHour(h)
	if _, err := h.Batcher.Run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE audit_batches SET merkle_root = decode(repeat('00', 32), 'hex')`,
		`UPDATE audit_batches SET leaves = '\x'`,
		`UPDATE audit_batches SET leaf_count = 0`,
		`DELETE FROM audit_batches`,
		`TRUNCATE audit_batches CASCADE`,
		`UPDATE audit_batch_tenants SET entry_count = 99`,
		`DELETE FROM audit_batch_tenants`,
	} {
		if _, err := h.Env.System.Exec(ctx, q); err == nil {
			t.Errorf("system role ran %q", q)
		}
		if _, err := h.Env.API.Exec(ctx, q); err == nil {
			t.Errorf("api role ran %q", q)
		}
		if _, err := h.Env.StatusPage.Exec(ctx, q); err == nil {
			t.Errorf("status page role ran %q", q)
		}
	}
	// Even the table owner cannot alter evidence columns (the proof columns are the only mutable ones).
	if _, err := h.Env.Admin.Exec(ctx, `UPDATE audit_batches SET merkle_root = decode(repeat('00', 32), 'hex')`); err == nil {
		t.Error("owner changed a merkle root")
	}
	if _, err := h.Env.System.Exec(ctx, `UPDATE audit_batches SET ots_checked_at = now()`); err != nil {
		t.Errorf("bookkeeping columns must stay writable: %v", err)
	}
	// Per-tenant summaries are tenant-scoped.
	other := h.User("other@example.test", "Other")
	if r := other.Do("GET", "/v1/audit/verify", nil).JSON(); r["anchors"].(map[string]any)["hours_checked"].(float64) != 0 {
		t.Fatalf("another team must not see anchor summaries: %v", r)
	}
}

func TestAccessControlAndInput(t *testing.T) {
	h := apitest.New(t)
	owner, _ := seed(t, h, "owner@example.test", 1)
	member := h.Member(owner, "member@example.test", "member")
	viewer := h.APIKey(owner, "viewer")
	admin := h.APIKey(owner, "admin")

	for _, path := range []string{"/v1/audit", "/v1/audit/verify", "/v1/audit/export", "/v1/audit/1/proof"} {
		if r := owner.Do("GET", path, nil); r.Code == 403 || r.Code == 401 {
			t.Errorf("owner %s: %d", path, r.Code)
		}
		if r := admin.Do("GET", path, nil); r.Code == 403 || r.Code == 401 {
			t.Errorf("admin key %s: %d", path, r.Code)
		}
		for name, c := range map[string]*apitest.Client{"member": member, "viewer key": viewer} {
			if r := c.Do("GET", path, nil); r.Code != 403 {
				t.Errorf("%s %s: %d", name, path, r.Code)
			}
		}
		if r := h.NewClient().Do("GET", path, nil); r.Code != 401 {
			t.Errorf("anonymous %s: %d", path, r.Code)
		}
	}
	for _, bad := range []string{"limit=0", "limit=501", "limit=x", "after=-1", "after=x"} {
		if r := owner.Do("GET", "/v1/audit?"+bad, nil); r.Code != 400 {
			t.Errorf("%s: %d", bad, r.Code)
		}
	}
	// Paging.
	first := owner.Do("GET", "/v1/audit?limit=1", nil).JSON()
	if first["next_after"] != float64(1) {
		t.Fatalf("paging: %v", first)
	}
	next := owner.Do("GET", "/v1/audit?limit=1&after=1", nil).JSON()["entries"].([]any)
	if len(next) == 1 && next[0].(map[string]any)["seq"] != float64(2) {
		t.Fatalf("second page: %v", next)
	}
	// Another team sees only its own chain.
	other := h.User("other@example.test", "Other")
	for _, e := range entries(t, other) {
		if e["tenant_id"] == entries(t, owner)[0]["tenant_id"] {
			t.Fatal("another team's entries are visible")
		}
	}
}

func TestExportIsAVerifiableNDJSONChain(t *testing.T) {
	h := apitest.New(t)
	c, tenantID := seed(t, h, "owner@example.test", 4)
	r := c.Do("GET", "/v1/audit/export", nil)
	if r.Code != 200 || r.Header.Get("Content-Type") != "application/x-ndjson" || !strings.Contains(r.Header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("%d %v", r.Code, r.Header)
	}
	var es []auditlog.Entry
	sc := bufio.NewScanner(bytes.NewReader(r.Body))
	for sc.Scan() {
		var j auditlog.EntryJSON
		if err := json.Unmarshal(sc.Bytes(), &j); err != nil {
			t.Fatal(err)
		}
		e, err := j.Entry()
		if err != nil {
			t.Fatal(err)
		}
		es = append(es, e)
	}
	if len(es) < 6 {
		t.Fatalf("%d entries", len(es))
	}
	if head, p := auditlog.VerifyChain(tenantID, auditlog.Checkpoint{}, es); p != nil || head.Seq != int64(len(es)) {
		t.Fatalf("export does not verify offline: %v", p)
	}
}

// fakeCalendar speaks the calendar protocol like the real servers do.
type fakeCalendar struct {
	srv       *httptest.Server
	confirmed bool
}

func newCalendar(t *testing.T) *fakeCalendar {
	t.Helper()
	c := &fakeCalendar{}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/digest":
			out := []byte{0xf0, 0x04, 1, 2, 3, 4, 0x08, 0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e}
			uri := []byte(c.srv.URL)
			out = append(out, byte(len(uri)+1), byte(len(uri)))
			out = append(out, uri...)
			_, _ = w.Write(out)
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/timestamp/") && c.confirmed:
			_, _ = w.Write([]byte{0xf1, 0x01, 0x09, 0x08, 0x00, 0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01, 0x03, 0xf7, 0xef, 0x15})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(c.srv.Close)
	return c
}

type blocks map[uint64][]byte

func (b blocks) Header(_ context.Context, h uint64) ([]byte, error) {
	if v, ok := b[h]; ok {
		return v, nil
	}
	return nil, os.ErrNotExist
}

func TestStampingAndAnchoring(t *testing.T) {
	h := apitest.New(t)
	c, _ := seed(t, h, "owner@example.test", 2)
	cal := newCalendar(t)
	h.Batcher.Calendar = &auditlog.Calendar{HTTP: cal.srv.Client(), URLs: []string{cal.srv.URL}}

	overHour(h)
	st, err := h.Batcher.Run(ctx)
	if err != nil || st.Stamped < 1 || st.Anchored != 0 {
		t.Fatalf("stamp: %+v %v", st, err)
	}
	// The proof bundle now carries the pending OpenTimestamps proof, and it is for exactly the batch root.
	bundle := func() (*auditlog.Bundle, *auditlog.Check) {
		r := c.Do("GET", "/v1/audit/1/proof", nil)
		if r.Code != 200 {
			t.Fatalf("proof: %d %s", r.Code, r.Body)
		}
		b, err := auditlog.ParseBundle(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		chk, err := b.Verify()
		if err != nil {
			t.Fatal(err)
		}
		return b, chk
	}
	_, chk := bundle()
	if chk.OTS == nil || !chk.OTSMatches || chk.OTS.Complete() {
		t.Fatalf("pending proof: %+v", chk)
	}

	// Not confirmed yet: checking again soon does nothing (and does not hammer the calendar).
	h.Clock.Advance(11 * time.Minute)
	if st, err := h.Batcher.Run(ctx); err != nil || st.Upgraded != 0 {
		t.Fatalf("not confirmed: %+v %v", st, err)
	}

	// Confirmed, but a block source that disagrees with the calendar's claim prevents an anchor being recorded.
	cal.confirmed = true
	hdr, _ := hex.DecodeString(strings.TrimSpace(mustRead(t, "../../../pkg/auditlog/testdata/block-358391.header.hex")))
	h.Batcher.Blocks = blocks{358391: hdr}
	h.Clock.Advance(11 * time.Minute)
	st, err = h.Batcher.Run(ctx)
	if err != nil || st.Anchored != 0 {
		t.Fatalf("a Bitcoin attestation that does not match the block header must not anchor: %+v %v", st, err)
	}
	var anchored int
	if err := h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_batches WHERE anchored_at IS NOT NULL`).Scan(&anchored); err != nil || anchored != 0 {
		t.Fatalf("anchored rows: %d %v", anchored, err)
	}

	// Without a block source the calendar's attestation is accepted (documented trade-off).
	h.Batcher.Blocks = nil
	h.Clock.Advance(11 * time.Minute)
	st, err = h.Batcher.Run(ctx)
	if err != nil || st.Anchored < 1 {
		t.Fatalf("anchor: %+v %v", st, err)
	}
	var height int64
	if err := h.Env.Admin.QueryRow(ctx, `SELECT bitcoin_height FROM audit_batches WHERE anchored_at IS NOT NULL LIMIT 1`).Scan(&height); err != nil || height != 358391 {
		t.Fatalf("height: %d %v", height, err)
	}
	b, chk := bundle()
	if chk.OTS == nil || !chk.OTS.Complete() || b.OTSB64 == "" {
		t.Fatalf("upgraded proof in the bundle: %+v", chk)
	}
	rep := c.Do("GET", "/v1/audit/verify", nil).JSON()
	if rep["ok"] != true || rep["anchors"].(map[string]any)["hours_anchored_in_bitcoin"].(float64) < 1 {
		t.Fatalf("verify reports Bitcoin anchoring: %v", rep)
	}

	// Public listing and download, no login.
	anon := h.NewClient()
	pub := anon.Do("GET", "/v1/public/audit/batches?limit=10", nil)
	if pub.Code != 200 {
		t.Fatalf("public: %d %s", pub.Code, pub.Body)
	}
	list := pub.JSON()["batches"].([]any)
	if len(list) == 0 || list[0].(map[string]any)["root"] == nil {
		t.Fatalf("public batches: %s", pub.Body)
	}
	var stamped map[string]any
	for _, b := range list {
		if b.(map[string]any)["stamped"] == true {
			stamped = b.(map[string]any)
		}
	}
	if stamped == nil || stamped["bitcoin_height"] != float64(358391) {
		t.Fatalf("no stamped batch listed: %s", pub.Body)
	}
	dl := anon.Do("GET", "/v1/public/audit/batches/"+stamped["hour"].(string)+"/ots", nil)
	if dl.Code != 200 || dl.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("download: %d", dl.Code)
	}
	if _, err := auditlog.ParseProof(dl.Body); err != nil {
		t.Fatalf("downloaded proof does not parse: %v", err)
	}
	if hex.EncodeToString(mustProof(t, dl.Body).Digest[:]) != stamped["root"] {
		t.Fatal("the downloaded .ots is for a different digest than the published root")
	}
	// Input checks.
	for path, want := range map[string]int{
		"/v1/public/audit/batches?limit=0":                  400,
		"/v1/public/audit/batches?limit=201":                400,
		"/v1/public/audit/batches?before=yesterday":         400,
		"/v1/public/audit/batches/2026-10-17T12:30:00Z/ots": 404, // not on the hour
		"/v1/public/audit/batches/garbage/ots":              404,
		"/v1/public/audit/batches/2001-01-01T00:00:00Z/ots": 404,
	} {
		if r := anon.Do("GET", path, nil); r.Code != want {
			t.Errorf("%s: %d want %d", path, r.Code, want)
		}
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mustProof(t *testing.T, raw []byte) *auditlog.Proof {
	t.Helper()
	p, err := auditlog.ParseProof(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPublicEndpointsAreRateLimited(t *testing.T) {
	h := apitest.New(t)
	anon := h.NewClient()
	limited := false
	for i := 0; i < 60 && !limited; i++ {
		limited = anon.Do("GET", "/v1/public/audit/batches", nil).Code == 429
	}
	if !limited {
		t.Fatal("public endpoints must be rate limited per client address")
	}
}
