// Package audit builds and serves Vel's tamper-evident audit log evidence.
//
// audit_append (migration 0007) already chains every tenant's entries with SHA-256. This package adds the part that
// stops the database owner from quietly rewriting history: every hour, all entries written in that hour (from every
// tenant) are hashed into one RFC 6962 Merkle tree and the root is stamped with OpenTimestamps, which ties it to a
// Bitcoin block. After that, changing, deleting or inserting an entry changes the root, and the stamped root can no
// longer be made to match.
package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/pkg/auditlog"
)

// batchLockKey serialises batch builders running in several API instances.
const batchLockKey int64 = 0x76656c6175646974

const (
	// DefaultGrace is how long after an hour ends the batch is built, so entries whose transactions were still open
	// at the boundary are included.
	DefaultGrace = 5 * time.Minute
	// upgradeEvery bounds how often one pending proof asks the calendars for its Bitcoin attestation.
	upgradeEvery    = 10 * time.Minute
	maxHoursPerRun  = 72
	maxStampsPerRun = 20
)

// Stats reports what one Run did.
type Stats struct {
	Built, Stamped, Upgraded, Anchored int
}

// Batcher builds hourly batches and drives their OpenTimestamps proofs. It runs on the system (cross-tenant) pool.
type Batcher struct {
	pool     *pgxpool.Pool
	log      *slog.Logger
	now      func() time.Time
	Grace    time.Duration
	Calendar *auditlog.Calendar   // nil: batches are built but not stamped
	Blocks   auditlog.BlockSource // nil: a calendar's Bitcoin attestation is accepted without checking the block header
}

// NewBatcher creates a Batcher.
func NewBatcher(pool *pgxpool.Pool, log *slog.Logger) *Batcher {
	return &Batcher{pool: pool, log: log, now: time.Now, Grace: DefaultGrace}
}

// SetClock replaces the time source (tests).
func (b *Batcher) SetClock(now func() time.Time) { b.now = now }

// Run builds every due batch, stamps new ones and upgrades pending proofs. Errors from the network steps are
// logged and returned together, but never prevent the batches themselves from being built.
func (b *Batcher) Run(ctx context.Context) (Stats, error) {
	var st Stats
	var errs []error
	n, err := b.build(ctx)
	st.Built = n
	if err != nil {
		return st, err
	}
	if b.Calendar != nil {
		var e error
		if st.Stamped, e = b.stamp(ctx); e != nil {
			errs = append(errs, e)
		}
		if st.Upgraded, st.Anchored, e = b.upgrade(ctx); e != nil {
			errs = append(errs, e)
		}
	}
	return st, errors.Join(errs...)
}

func (b *Batcher) nextHour(ctx context.Context) (time.Time, bool, error) {
	var last *time.Time
	if err := b.pool.QueryRow(ctx, `SELECT max(hour) FROM audit_batches`).Scan(&last); err != nil {
		return time.Time{}, false, err
	}
	if last != nil {
		return last.UTC().Add(time.Hour), true, nil
	}
	var first *time.Time
	if err := b.pool.QueryRow(ctx, `SELECT (date_trunc('hour', min(at) AT TIME ZONE 'UTC')) AT TIME ZONE 'UTC' FROM audit_log`).Scan(&first); err != nil {
		return time.Time{}, false, err
	}
	if first == nil {
		return time.Time{}, false, nil // nothing has ever been audited
	}
	return first.UTC(), true, nil
}

func (b *Batcher) build(ctx context.Context) (int, error) {
	built := 0
	for built < maxHoursPerRun {
		h, ok, err := b.nextHour(ctx)
		if err != nil || !ok {
			return built, err
		}
		if h.Add(time.Hour).Add(b.Grace).After(b.now()) {
			return built, nil // that hour is not over yet
		}
		made, err := b.buildHour(ctx, h)
		if err != nil {
			return built, fmt.Errorf("batch %s: %w", h.Format(time.RFC3339), err)
		}
		if made {
			built++
		} else {
			// Another instance built it between nextHour and the lock; look again.
			continue
		}
	}
	return built, nil
}

type summary struct {
	tenant        uuid.UUID
	first, last   int64
	count         int
	lastEntryHash auditlog.Hash
}

func (b *Batcher) buildHour(ctx context.Context, hour time.Time) (bool, error) {
	made := false
	err := pgx.BeginFunc(ctx, b.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, batchLockKey); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit_batches WHERE hour = $1)`, hour).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT tenant_id, seq, entry_hash FROM audit_log WHERE at >= $1 AND at < $2 ORDER BY tenant_id, seq`, hour, hour.Add(time.Hour))
		if err != nil {
			return err
		}
		var leaves []auditlog.Hash
		var sums []summary
		for rows.Next() {
			var tenant uuid.UUID
			var seq int64
			var raw []byte
			if err := rows.Scan(&tenant, &seq, &raw); err != nil {
				rows.Close()
				return err
			}
			var eh auditlog.Hash
			if len(raw) != auditlog.HashSize {
				rows.Close()
				return errors.New("audit_log holds an entry hash of the wrong size")
			}
			copy(eh[:], raw)
			leaves = append(leaves, auditlog.LeafHash(tenant, seq, eh))
			if n := len(sums); n > 0 && sums[n-1].tenant == tenant {
				sums[n-1].last, sums[n-1].count, sums[n-1].lastEntryHash = seq, sums[n-1].count+1, eh
			} else {
				sums = append(sums, summary{tenant: tenant, first: seq, last: seq, count: 1, lastEntryHash: eh})
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		root := auditlog.Root(leaves)
		flat := make([]byte, 0, len(leaves)*auditlog.HashSize)
		for _, l := range leaves {
			flat = append(flat, l[:]...)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO audit_batches (hour, merkle_root, leaf_count, leaves) VALUES ($1, $2, $3, $4)`, hour, root[:], len(leaves), flat); err != nil {
			return err
		}
		for _, s := range sums {
			if _, err := tx.Exec(ctx, `INSERT INTO audit_batch_tenants (hour, tenant_id, first_seq, last_seq, entry_count, last_hash) VALUES ($1, $2, $3, $4, $5, $6)`,
				hour, s.tenant, s.first, s.last, s.count, s.lastEntryHash[:]); err != nil {
				return err
			}
		}
		made = true
		return nil
	})
	return made, err
}

func (b *Batcher) stamp(ctx context.Context) (int, error) {
	rows, err := b.pool.Query(ctx, `SELECT hour, merkle_root FROM audit_batches WHERE leaf_count > 0 AND ots_proof IS NULL ORDER BY hour LIMIT $1`, maxStampsPerRun)
	if err != nil {
		return 0, err
	}
	type todo struct {
		hour time.Time
		root auditlog.Hash
	}
	var work []todo
	for rows.Next() {
		var t todo
		var raw []byte
		if err := rows.Scan(&t.hour, &raw); err != nil {
			rows.Close()
			return 0, err
		}
		copy(t.root[:], raw)
		work = append(work, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, t := range work {
		proof, answered, err := b.Calendar.Stamp(ctx, t.root)
		if err != nil {
			errs = append(errs, fmt.Errorf("stamp %s: %w", t.hour.UTC().Format(time.RFC3339), err))
			continue
		}
		if _, err := b.pool.Exec(ctx, `UPDATE audit_batches SET ots_proof = $2, ots_checked_at = $3 WHERE hour = $1 AND ots_proof IS NULL`, t.hour, proof.Marshal(), b.now()); err != nil {
			errs = append(errs, err)
			continue
		}
		b.log.Info("audit batch stamped", "hour", t.hour.UTC().Format(time.RFC3339), "calendars", answered)
		n++
	}
	return n, errors.Join(errs...)
}

func (b *Batcher) upgrade(ctx context.Context) (upgraded, anchored int, err error) {
	rows, err := b.pool.Query(ctx, `SELECT hour, ots_proof FROM audit_batches WHERE ots_proof IS NOT NULL AND anchored_at IS NULL
		AND (ots_checked_at IS NULL OR ots_checked_at < $1) ORDER BY hour LIMIT $2`, b.now().Add(-upgradeEvery), maxStampsPerRun)
	if err != nil {
		return 0, 0, err
	}
	type todo struct {
		hour time.Time
		raw  []byte
	}
	var work []todo
	for rows.Next() {
		var t todo
		if err := rows.Scan(&t.hour, &t.raw); err != nil {
			rows.Close()
			return 0, 0, err
		}
		work = append(work, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	var errs []error
	for _, t := range work {
		proof, perr := auditlog.ParseProof(t.raw)
		if perr != nil {
			errs = append(errs, fmt.Errorf("stored proof for %s is unreadable: %w", t.hour.UTC().Format(time.RFC3339), perr))
			continue
		}
		changed, uerr := b.Calendar.Upgrade(ctx, proof)
		if uerr != nil {
			errs = append(errs, uerr)
		}
		var height *uint64
		var at *time.Time
		if proof.Complete() && b.confirmed(ctx, proof, &height) {
			n := b.now()
			at = &n
		}
		if !changed && at == nil {
			if _, err := b.pool.Exec(ctx, `UPDATE audit_batches SET ots_checked_at = $2 WHERE hour = $1`, t.hour, b.now()); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if changed {
			upgraded++
		}
		var h any
		if height != nil {
			h = int64(*height) // #nosec G115 -- block heights are far below 2^63
		}
		if _, err := b.pool.Exec(ctx, `UPDATE audit_batches SET ots_proof = $2, anchored_at = $3, bitcoin_height = $4, ots_checked_at = $5 WHERE hour = $1`,
			t.hour, proof.Marshal(), at, h, b.now()); err != nil {
			errs = append(errs, err)
			continue
		}
		if at != nil {
			anchored++
			b.log.Info("audit batch anchored in Bitcoin", "hour", t.hour.UTC().Format(time.RFC3339), "block", *height)
		}
	}
	return upgraded, anchored, errors.Join(errs...)
}

// confirmed reports whether the proof's Bitcoin attestation may be recorded as an anchor, and its lowest block
// height. With a block source configured the header is checked; without one the calendar's word is accepted.
func (b *Batcher) confirmed(ctx context.Context, p *auditlog.Proof, height **uint64) bool {
	var best *uint64
	if b.Blocks == nil {
		for _, l := range p.Leaves() {
			if l.Att.Kind == auditlog.AttBitcoin && (best == nil || l.Att.Height < *best) {
				h := l.Att.Height
				best = &h
			}
		}
	} else {
		for _, r := range auditlog.VerifyBitcoin(ctx, p, b.Blocks) {
			if r.OK && (best == nil || r.Height < *best) {
				h := r.Height
				best = &h
			} else if !r.OK {
				b.log.Warn("bitcoin attestation did not verify", "block", r.Height, "err", r.Err)
			}
		}
	}
	*height = best
	return best != nil
}
