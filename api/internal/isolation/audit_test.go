package isolation_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/vel-app/vel/api/internal/dbtest"
	"github.com/vel-app/vel/api/internal/tenant"
)

type auditRow struct {
	Seq        int64
	At         time.Time
	ActorKind  string
	ActorID    string
	Action     string
	Resource   string
	Payload    []byte
	PrevHash   []byte
	EntryHash  []byte
	TenantUUID uuid.UUID
}

// lp mirrors vel_lp(): byte length, colon, value.
func lp(s string) string { return fmt.Sprintf("%d:%s", len(s), s) }

// expectedHash mirrors audit_append(); the Step 12 verifier must implement exactly this.
func expectedHash(r auditRow) []byte {
	msg := lp(r.TenantUUID.String()) + lp(fmt.Sprint(r.Seq)) +
		lp(r.At.UTC().Format("2006-01-02T15:04:05.000000Z")) +
		lp(r.ActorKind) + lp(r.ActorID) + lp(r.Action) + lp(r.Resource)
	h := sha256.New()
	h.Write(r.PrevHash)
	h.Write([]byte(msg))
	h.Write(r.Payload)
	return h.Sum(nil)
}

func appendAudit(env *dbtest.Env, tenantID uuid.UUID, action string, payload []byte) (int64, error) {
	var seq int64
	err := tenant.ForTenant(context.Background(), env.API, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(),
			`SELECT seq FROM audit_append($1, 'user', 'u-1', $2, 'monitor/1', $3)`, tenantID, action, payload).Scan(&seq)
	})
	return seq, err
}

func readChain(t *testing.T, env *dbtest.Env, tenantID uuid.UUID) []auditRow {
	t.Helper()
	rows, err := env.Admin.Query(context.Background(),
		`SELECT seq, at, actor_kind, actor_id, action, resource, payload_enc, prev_hash, entry_hash
		   FROM audit_log WHERE tenant_id = $1 ORDER BY seq`, tenantID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		r := auditRow{TenantUUID: tenantID}
		if err := rows.Scan(&r.Seq, &r.At, &r.ActorKind, &r.ActorID, &r.Action, &r.Resource, &r.Payload, &r.PrevHash, &r.EntryHash); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func verifyChain(t *testing.T, chain []auditRow) {
	t.Helper()
	genesis := make([]byte, 32)
	for i, r := range chain {
		if r.Seq != int64(i+1) {
			t.Fatalf("seq gap: row %d has seq %d", i, r.Seq)
		}
		wantPrev := genesis
		if i > 0 {
			wantPrev = chain[i-1].EntryHash
		}
		if !bytes.Equal(r.PrevHash, wantPrev) {
			t.Fatalf("seq %d: prev_hash does not link to previous entry", r.Seq)
		}
		if got := expectedHash(r); !bytes.Equal(got, r.EntryHash) {
			t.Fatalf("seq %d: entry_hash mismatch (Go and SQL disagree)", r.Seq)
		}
	}
}

func TestAuditChainLinksAndMatchesIndependentComputation(t *testing.T) {
	w := newWorld(t)
	for i, payload := range [][]byte{nil, []byte("ciphertext-1"), []byte("päyload ✓ with unicode")} {
		seq, err := appendAudit(w.env, w.a.tenant, fmt.Sprintf("monitor.update.%d", i), payload)
		if err != nil || seq != int64(i+1) {
			t.Fatalf("append %d: seq=%d err=%v", i, seq, err)
		}
	}
	if _, err := appendAudit(w.env, w.b.tenant, "login", nil); err != nil {
		t.Fatal(err)
	}

	chainA := readChain(t, w.env, w.a.tenant)
	if len(chainA) != 3 {
		t.Fatalf("chain A has %d entries", len(chainA))
	}
	verifyChain(t, chainA)
	verifyChain(t, readChain(t, w.env, w.b.tenant)) // independent chain starting at seq 1
}

func TestAuditChainSurvivesConcurrentWriters(t *testing.T) {
	w := newWorld(t)
	const writers, each = 8, 6
	var wg sync.WaitGroup
	errs := make(chan error, writers*each)
	for g := 0; g < writers; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				if _, err := appendAudit(w.env, w.a.tenant, "concurrent", nil); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	chain := readChain(t, w.env, w.a.tenant)
	if len(chain) != writers*each {
		t.Fatalf("got %d entries, want %d", len(chain), writers*each)
	}
	verifyChain(t, chain)
}

func TestAuditAppendRequiresMatchingTenantContext(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()

	// Acting as A, writing into B's chain.
	err := tenant.ForTenant(ctx, w.env.API, w.a.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT audit_append($1, 'user', 'u', 'forged', '', NULL)`, w.b.tenant)
		return err
	})
	expectCode(t, err, sqlstateInsufficientPrivilege, "writing into another tenant's chain")

	// No context at all.
	_, err = w.env.API.Exec(ctx, `SELECT audit_append($1, 'user', 'u', 'forged', '', NULL)`, w.a.tenant)
	expectCode(t, err, sqlstateInsufficientPrivilege, "audit_append without context")

	// Status page role has no EXECUTE.
	_, err = w.env.StatusPage.Exec(ctx, `SELECT audit_append($1, 'user', 'u', 'forged', '', NULL)`, w.a.tenant)
	expectCode(t, err, sqlstateInsufficientPrivilege, "status page role calling audit_append")

	if n := len(readChain(t, w.env, w.b.tenant)); n != 0 {
		t.Fatalf("tenant B chain was written to: %d entries", n)
	}
}

func TestAuditLogIsAppendOnly(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	if _, err := appendAudit(w.env, w.a.tenant, "seed", nil); err != nil {
		t.Fatal(err)
	}

	// Application roles: no direct writes of any kind.
	_, err := exec(w.env.API, asTenant(w.a.tenant), `INSERT INTO audit_log (tenant_id, seq, at, actor_kind, action, prev_hash, entry_hash)
		VALUES ($1, 99, now(), 'user', 'x', decode(repeat('00',32),'hex'), decode(repeat('00',32),'hex'))`, w.a.tenant)
	expectCode(t, err, sqlstateInsufficientPrivilege, "api inserting into audit_log directly")
	for _, q := range []string{`UPDATE audit_log SET action = 'tampered'`, `DELETE FROM audit_log`, `TRUNCATE audit_log`} {
		_, err := exec(w.env.API, asTenant(w.a.tenant), q)
		expectCode(t, err, sqlstateInsufficientPrivilege, "api running "+q)
	}

	// Even the owner/superuser is stopped by the immutability triggers.
	for _, q := range []string{`UPDATE audit_log SET action = 'tampered'`, `DELETE FROM audit_log`, `TRUNCATE audit_log`} {
		_, err := w.env.Admin.Exec(ctx, q)
		if code(err) != sqlstateInsufficientPrivilege {
			t.Errorf("owner %q returned %v, want append-only error", q, err)
		}
	}

	// Tenant B cannot read tenant A's log; system role can read but not write.
	if n := count(t, w.env.API, asTenant(w.b.tenant), `SELECT count(*) FROM audit_log`); n != 0 {
		t.Errorf("tenant B reads %d of A's audit rows", n)
	}
	if n := count(t, w.env.API, asTenant(w.a.tenant), `SELECT count(*) FROM audit_log`); n != 1 {
		t.Errorf("tenant A should read its 1 audit row, saw %d", n)
	}
	var sysRows int
	if err := w.env.System.QueryRow(ctx, `SELECT count(*) FROM audit_log`).Scan(&sysRows); err != nil || sysRows != 1 {
		t.Errorf("system role read: n=%d err=%v", sysRows, err)
	}
}

func TestAuditRowsSurviveTenantDeletion(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	if _, err := appendAudit(w.env, w.a.tenant, "seed", nil); err != nil {
		t.Fatal(err)
	}
	// Hard-delete is a system-role operation; the chain must remain (payload is crypto-shredded elsewhere).
	if _, err := w.env.System.Exec(ctx, `DELETE FROM tenants WHERE id = $1`, w.a.tenant); err != nil {
		t.Fatalf("system delete tenant: %v", err)
	}
	if n := len(readChain(t, w.env, w.a.tenant)); n != 1 {
		t.Fatalf("audit chain lost after tenant deletion: %d", n)
	}
	var left int
	if err := w.env.Admin.QueryRow(ctx, `SELECT count(*) FROM monitors WHERE tenant_id = $1`, w.a.tenant).Scan(&left); err != nil || left != 0 {
		t.Fatalf("tenant data not cascaded: %d %v", left, err)
	}
}
