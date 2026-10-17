// Package monitorstate is the single place that changes a monitor's confirmed status. Both the quorum
// evaluator (active checks) and the heartbeat tracker (passive checks) go through it, so every confirmed
// change takes the same row lock and leaves the same outbox record for incidents and alerts.
package monitorstate

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Lock creates the state row if needed and locks it for the rest of the transaction, returning the
// current status ("up", "down" or "unknown").
func Lock(ctx context.Context, tx pgx.Tx, tenantID, monitorID uuid.UUID, now time.Time) (string, error) {
	if _, err := tx.Exec(ctx, `INSERT INTO monitor_state (monitor_id, tenant_id, status, since) VALUES ($1, $2, 'unknown', $3) ON CONFLICT (monitor_id) DO NOTHING`,
		monitorID, tenantID, now); err != nil {
		return "", err
	}
	var prev string
	err := tx.QueryRow(ctx, `SELECT status FROM monitor_state WHERE monitor_id = $1 FOR UPDATE`, monitorID).Scan(&prev)
	return prev, err
}

// Apply records the outcome of an evaluation. If next differs from prev it updates the state, stamps
// `since` and appends a monitor_events row (the transactional outbox); otherwise it only refreshes the
// per-region snapshot. snapshot must be valid JSON.
func Apply(ctx context.Context, tx pgx.Tx, tenantID, monitorID uuid.UUID, prev, next string, now time.Time, snapshot []byte) (changed bool, err error) {
	if next == prev {
		_, err = tx.Exec(ctx, `UPDATE monitor_state SET region_results = $2, updated_at = $3 WHERE monitor_id = $1`, monitorID, snapshot, now)
		return false, err
	}
	if _, err = tx.Exec(ctx, `UPDATE monitor_state SET status = $2, since = $3, region_results = $4, updated_at = $3 WHERE monitor_id = $1`,
		monitorID, next, now, snapshot); err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO monitor_events (tenant_id, monitor_id, from_status, to_status, at, region_results) VALUES ($1, $2, $3, $4, $5, $6)`,
		tenantID, monitorID, prev, next, now, snapshot)
	return true, err
}
