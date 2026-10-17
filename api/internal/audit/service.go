package audit

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
	"github.com/vel-app/vel/pkg/auditlog"
)

// Errors.
var (
	ErrNotFound      = errors.New("audit entry not found")
	ErrNotAnchored   = errors.New("this entry is not in a Merkle batch yet")
	ErrInconsistent  = errors.New("the stored batch does not contain this entry")
	ErrInvalidParams = errors.New("invalid parameters")
)

const (
	pageSize     = 1000
	maxListLimit = 500
)

// Service reads a tenant's audit evidence on the tenant-scoped pool.
type Service struct{ pool *pgxpool.Pool }

// NewService creates a Service.
func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

const entryCols = `seq, at, actor_kind, actor_id, action, resource, payload_enc, prev_hash, entry_hash`

func scanEntry(row pgx.Row, tenantID uuid.UUID) (auditlog.Entry, error) {
	e := auditlog.Entry{TenantID: tenantID}
	var prev, hash []byte
	if err := row.Scan(&e.Seq, &e.At, &e.ActorKind, &e.ActorID, &e.Action, &e.Resource, &e.Payload, &prev, &hash); err != nil {
		return e, err
	}
	if len(prev) != auditlog.HashSize || len(hash) != auditlog.HashSize {
		return e, errors.New("audit_log holds a hash of the wrong size")
	}
	copy(e.PrevHash[:], prev)
	copy(e.EntryHash[:], hash)
	e.At = e.At.UTC()
	return e, nil
}

// page returns up to limit entries with seq > after, oldest first.
func (s *Service) page(ctx context.Context, tenantID uuid.UUID, after int64, limit int) ([]auditlog.Entry, error) {
	var out []auditlog.Entry
	err := tenant.ForTenant(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+entryCols+` FROM audit_log WHERE tenant_id = $1 AND seq > $2 ORDER BY seq LIMIT $3`, tenantID, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanEntry(rows, tenantID)
			if err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// List returns entries after a sequence number, oldest first.
func (s *Service) List(ctx context.Context, p *auth.Principal, after int64, limit int) ([]auditlog.EntryJSON, error) {
	if !p.Can(rbac.AuditRead) {
		return nil, auth.ErrForbidden
	}
	if after < 0 || limit < 1 || limit > maxListLimit {
		return nil, fmt.Errorf("%w: after must be >= 0 and limit 1-%d", ErrInvalidParams, maxListLimit)
	}
	es, err := s.page(ctx, p.TenantID, after, limit)
	out := make([]auditlog.EntryJSON, 0, len(es))
	for _, e := range es {
		out = append(out, e.ToJSON())
	}
	return out, err
}

// Export streams every entry, oldest first, calling fn for each. It never holds more than one page in memory.
func (s *Service) Export(ctx context.Context, p *auth.Principal, fn func(auditlog.EntryJSON) error) error {
	if !p.Can(rbac.AuditRead) {
		return auth.ErrForbidden
	}
	var after int64
	for {
		es, err := s.page(ctx, p.TenantID, after, pageSize)
		if err != nil {
			return err
		}
		for _, e := range es {
			if err := fn(e.ToJSON()); err != nil {
				return err
			}
			after = e.Seq
		}
		if len(es) < pageSize {
			return nil
		}
	}
}

// AnchorIssue is a disagreement between the chain and what was recorded when its hour was anchored.
type AnchorIssue struct {
	Hour   string `json:"hour"`
	Kind   string `json:"kind"` // history_changed | added_after_anchor
	Detail string `json:"detail"`
}

// Report is the result of re-verifying a tenant's whole chain.
type Report struct {
	OK      bool              `json:"ok"`
	Entries int64             `json:"entries"`
	Head    HeadJSON          `json:"head"`
	Problem *auditlog.Problem `json:"problem,omitempty"`
	Anchors AnchorReport      `json:"anchors"`
}

// HeadJSON is the last verified entry.
type HeadJSON struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

// AnchorReport covers the cross-check against hourly batches.
type AnchorReport struct {
	HoursChecked int           `json:"hours_checked"`
	Anchored     int           `json:"hours_anchored_in_bitcoin"`
	Issues       []AnchorIssue `json:"issues"`
}

type hourStat struct {
	count       int
	first, last int64
	lastHash    auditlog.Hash
}

// Verify walks the tenant's chain from the first entry, recomputing every hash, then compares each hour with the
// summary recorded by the batcher. A deleted, altered or late-inserted entry in an anchored hour is reported even
// if the whole chain was rewritten consistently, because the recorded summary (and the Merkle root behind it)
// was fixed at anchor time.
func (s *Service) Verify(ctx context.Context, p *auth.Principal) (*Report, error) {
	if !p.Can(rbac.AuditRead) {
		return nil, auth.ErrForbidden
	}
	v := auditlog.NewVerifier(p.TenantID, auditlog.Checkpoint{})
	stats := map[time.Time]*hourStat{}
	rep := &Report{OK: true}
	var after int64
walk:
	for {
		es, err := s.page(ctx, p.TenantID, after, pageSize)
		if err != nil {
			return nil, err
		}
		for _, e := range es {
			if prob := v.Add(e); prob != nil {
				rep.OK, rep.Problem = false, prob
				break walk
			}
			h := e.At.UTC().Truncate(time.Hour)
			st := stats[h]
			if st == nil {
				st = &hourStat{first: e.Seq}
				stats[h] = st
			}
			st.count++
			st.last, st.lastHash = e.Seq, e.EntryHash
			after = e.Seq
		}
		if len(es) < pageSize {
			break
		}
	}
	head := v.Head()
	rep.Entries = v.Checked()
	rep.Head = HeadJSON{Seq: head.Seq, Hash: hex.EncodeToString(head.Hash[:])}
	rep.Anchors.Issues = []AnchorIssue{}

	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		recorded := map[time.Time]hourStat{}
		rows, err := tx.Query(ctx, `SELECT hour, first_seq, last_seq, entry_count, last_hash FROM audit_batch_tenants WHERE tenant_id = $1 ORDER BY hour`, p.TenantID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var hour time.Time
			var st hourStat
			var h []byte
			if err := rows.Scan(&hour, &st.first, &st.last, &st.count, &h); err != nil {
				rows.Close()
				return err
			}
			copy(st.lastHash[:], h)
			recorded[hour.UTC()] = st
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT hour, anchored_at IS NOT NULL FROM audit_batches WHERE hour >= $1`, firstHour(stats, recorded))
		if err != nil {
			return err
		}
		batched := map[time.Time]bool{}
		for rows.Next() {
			var hour time.Time
			var anchored bool
			if err := rows.Scan(&hour, &anchored); err != nil {
				rows.Close()
				return err
			}
			batched[hour.UTC()] = true
			if anchored {
				if _, ok := recorded[hour.UTC()]; ok {
					rep.Anchors.Anchored++
				}
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for hour, want := range recorded {
			rep.Anchors.HoursChecked++
			got, ok := stats[hour]
			switch {
			case !ok:
				rep.Anchors.Issues = append(rep.Anchors.Issues, AnchorIssue{Hour: hour.Format(time.RFC3339), Kind: "history_changed",
					Detail: fmt.Sprintf("%d entries (seq %d-%d) were anchored for this hour but none are present", want.count, want.first, want.last)})
			case got.count != want.count || got.first != want.first || got.last != want.last || got.lastHash != want.lastHash:
				rep.Anchors.Issues = append(rep.Anchors.Issues, AnchorIssue{Hour: hour.Format(time.RFC3339), Kind: "history_changed",
					Detail: fmt.Sprintf("anchored: %d entries, seq %d-%d; now: %d entries, seq %d-%d", want.count, want.first, want.last, got.count, got.first, got.last)})
			}
		}
		for hour, got := range stats {
			if _, ok := recorded[hour]; !ok && batched[hour] {
				rep.Anchors.Issues = append(rep.Anchors.Issues, AnchorIssue{Hour: hour.Format(time.RFC3339), Kind: "added_after_anchor",
					Detail: fmt.Sprintf("%d entries exist for an hour whose batch recorded none of them", got.count)})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(rep.Anchors.Issues) > 0 {
		rep.OK = false
		sortIssues(rep.Anchors.Issues)
	}
	return rep, nil
}

func firstHour(a map[time.Time]*hourStat, b map[time.Time]hourStat) time.Time {
	first := time.Now().UTC().Add(24 * time.Hour)
	for h := range a {
		if h.Before(first) {
			first = h
		}
	}
	for h := range b {
		if h.Before(first) {
			first = h
		}
	}
	return first
}

func sortIssues(is []AnchorIssue) {
	for i := 1; i < len(is); i++ {
		for j := i; j > 0 && (is[j].Hour < is[j-1].Hour || is[j].Hour == is[j-1].Hour && is[j].Kind < is[j-1].Kind); j-- {
			is[j], is[j-1] = is[j-1], is[j]
		}
	}
}

// Proof builds the offline-verifiable bundle for one entry.
func (s *Service) Proof(ctx context.Context, p *auth.Principal, seq int64) (*auditlog.Bundle, error) {
	if !p.Can(rbac.AuditRead) {
		return nil, auth.ErrForbidden
	}
	if seq < 1 {
		return nil, ErrNotFound
	}
	var out *auditlog.Bundle
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		e, err := scanEntry(tx.QueryRow(ctx, `SELECT `+entryCols+` FROM audit_log WHERE tenant_id = $1 AND seq = $2`, p.TenantID, seq), p.TenantID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		hour := e.At.UTC().Truncate(time.Hour)
		var flat, ots []byte
		var count int
		err = tx.QueryRow(ctx, `SELECT leaf_count, leaves, ots_proof FROM audit_batches WHERE hour = $1`, hour).Scan(&count, &flat, &ots)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotAnchored
		}
		if err != nil {
			return err
		}
		leaves := make([]auditlog.Hash, count)
		for i := range leaves {
			copy(leaves[i][:], flat[i*auditlog.HashSize:])
		}
		want := auditlog.LeafHash(p.TenantID, e.Seq, e.EntryHash)
		idx := -1
		for i, l := range leaves {
			if l == want {
				idx = i
				break
			}
		}
		if idx < 0 {
			return ErrInconsistent
		}
		out, err = auditlog.NewBundle(e, hour, leaves, idx, ots)
		return err
	})
	return out, err
}

// PublicBatch is what anyone may see about a batch: no tenant data, only the root and its anchoring state.
type PublicBatch struct {
	Hour          string  `json:"hour"`
	Root          string  `json:"root"`
	LeafCount     int     `json:"leaf_count"`
	Stamped       bool    `json:"stamped"`
	AnchoredAt    *string `json:"anchored_at"`
	BitcoinHeight *int64  `json:"bitcoin_height"`
}

// PublicBatches lists batches newest first. Roots are public so that anyone can check a proof bundle's root
// against what the service published at the time.
func PublicBatches(ctx context.Context, pool *pgxpool.Pool, before *time.Time, limit int) ([]PublicBatch, error) {
	if limit < 1 || limit > 200 {
		return nil, fmt.Errorf("%w: limit must be 1-200", ErrInvalidParams)
	}
	if before == nil {
		far := time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
		before = &far
	}
	rows, err := pool.Query(ctx, `SELECT hour, merkle_root, leaf_count, ots_proof IS NOT NULL, anchored_at, bitcoin_height FROM audit_batches WHERE hour < $1 ORDER BY hour DESC LIMIT $2`, *before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PublicBatch{}
	for rows.Next() {
		var b PublicBatch
		var hour time.Time
		var root []byte
		var anchored *time.Time
		if err := rows.Scan(&hour, &root, &b.LeafCount, &b.Stamped, &anchored, &b.BitcoinHeight); err != nil {
			return nil, err
		}
		b.Hour, b.Root = hour.UTC().Format(time.RFC3339), hex.EncodeToString(root)
		if anchored != nil {
			s := anchored.UTC().Format(time.RFC3339)
			b.AnchoredAt = &s
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// PublicProofFile returns the raw .ots file of one batch.
func PublicProofFile(ctx context.Context, pool *pgxpool.Pool, hour time.Time) ([]byte, error) {
	var ots []byte
	err := pool.QueryRow(ctx, `SELECT ots_proof FROM audit_batches WHERE hour = $1`, hour).Scan(&ots)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && len(ots) == 0 {
		return nil, ErrNotFound
	}
	return ots, err
}
