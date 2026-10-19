package alerting

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/vel-app/vel/api/internal/alerting/send"
)

// Security-watch notifications reuse the incident delivery pipeline (retries, backoff, hourly caps, suppression for
// unverified channels, delivery log). Only the fan-out differs: it reads the tenant's security settings and
// explicit security channel list instead of incident routes.

var findingRank = map[string]int{"low": 1, "medium": 2, "high": 3}

// FanoutSecurity routes new open findings to the tenant's security channels and returns how many deliveries it
// created. A finding is claimed (notified_at set) in the same transaction as its deliveries, so it is announced
// once per detection even with several API instances; a finding that reopens gets a fresh announcement.
func (d *Dispatcher) FanoutSecurity(ctx context.Context) (int, error) {
	now := d.now()
	rows, err := d.pool.Query(ctx, `SELECT id, tenant_id FROM security_findings
		WHERE status = 'open' AND notified_at IS NULL ORDER BY last_seen_at LIMIT 100`)
	if err != nil {
		return 0, err
	}
	type cand struct{ id, tenant uuid.UUID }
	var cands []cand
	for rows.Next() {
		var c cand
		if err := rows.Scan(&c.id, &c.tenant); err != nil {
			rows.Close()
			return 0, err
		}
		cands = append(cands, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	created := 0
	for _, c := range cands {
		n, err := d.fanoutFinding(ctx, c.id, c.tenant, now)
		if err != nil {
			return created, err
		}
		created += n
	}
	return created, nil
}

type securityTarget struct {
	channel  uuid.UUID
	verified bool
}

func (d *Dispatcher) securityTargets(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) ([]securityTarget, error) {
	rows, err := tx.Query(ctx, `SELECT c.id, c.verified_at IS NOT NULL
		FROM security_notify_channels n JOIN alert_channels c ON c.id = n.channel_id AND c.tenant_id = n.tenant_id
		WHERE n.tenant_id = $1`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []securityTarget
	for rows.Next() {
		var t securityTarget
		if err := rows.Scan(&t.channel, &t.verified); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// enqueueSecurity inserts one delivery per target applying the same caps and suppression as incident alerts.
func (d *Dispatcher) enqueueSecurity(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, targets []securityTarget, kind, column string, ref uuid.UUID, now time.Time) (int, error) {
	var tenantRecent int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE tenant_id = $1 AND created_at > $2 AND status <> 'suppressed'`, tenantID, now.Add(-time.Hour)).Scan(&tenantRecent); err != nil {
		return 0, err
	}
	created := 0
	for _, t := range targets {
		status, reason := "pending", any(nil)
		var channelRecent int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE channel_id = $1 AND created_at > $2 AND status <> 'suppressed'`, t.channel, now.Add(-time.Hour)).Scan(&channelRecent); err != nil {
			return 0, err
		}
		switch {
		case !t.verified:
			status, reason = "suppressed", "channel not verified"
		case tenantRecent >= tenantHourlyCap || channelRecent >= channelHourlyCap:
			status, reason = "suppressed", "hourly notification limit reached"
		}
		// column is one of two fixed identifiers chosen by this package, never user input.
		q := fmt.Sprintf(`INSERT INTO notification_deliveries (tenant_id, %s, channel_id, kind, dedup_key, status, last_error, next_attempt_at, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8) ON CONFLICT (tenant_id, dedup_key) DO NOTHING`, column)
		tag, err := tx.Exec(ctx, q, tenantID, ref, t.channel, kind, fmt.Sprintf("%s:%s:%d:%s", kind, ref, now.Unix(), t.channel), status, reason, now)
		if err != nil {
			return 0, err
		}
		if tag.RowsAffected() == 1 {
			created++
			if status == "pending" {
				tenantRecent++
			}
		}
	}
	return created, nil
}

func (d *Dispatcher) fanoutFinding(ctx context.Context, id, tenantID uuid.UUID, now time.Time) (int, error) {
	created := 0
	err := pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		var severity string
		err := tx.QueryRow(ctx, `UPDATE security_findings SET notified_at = $2 WHERE id = $1 AND status = 'open' AND notified_at IS NULL RETURNING severity`, id, now).Scan(&severity)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // another instance claimed it, or it was triaged meanwhile
		}
		if err != nil {
			return err
		}
		min := "medium"
		if err := tx.QueryRow(ctx, `SELECT min_severity FROM security_settings WHERE tenant_id = $1`, tenantID).Scan(&min); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if findingRank[severity] < findingRank[min] {
			return nil // below the tenant's threshold: visible in the dashboard and the digest only
		}
		targets, err := d.securityTargets(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		created, err = d.enqueueSecurity(ctx, tx, tenantID, targets, send.SecurityFinding, "finding_id", id, now)
		return err
	})
	return created, err
}

// FanoutDigests routes freshly created weekly digests to the tenant's security channels.
func (d *Dispatcher) FanoutDigests(ctx context.Context) (int, error) {
	now := d.now()
	rows, err := d.pool.Query(ctx, `SELECT id, tenant_id FROM weekly_digests WHERE routed_at IS NULL AND sent_at IS NULL ORDER BY period_start LIMIT 50`)
	if err != nil {
		return 0, err
	}
	type cand struct{ id, tenant uuid.UUID }
	var cands []cand
	for rows.Next() {
		var c cand
		if err := rows.Scan(&c.id, &c.tenant); err != nil {
			rows.Close()
			return 0, err
		}
		cands = append(cands, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	created := 0
	for _, c := range cands {
		err := pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE weekly_digests SET routed_at = $2 WHERE id = $1 AND routed_at IS NULL`, c.id, now)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return nil
			}
			targets, err := d.securityTargets(ctx, tx, c.tenant)
			if err != nil {
				return err
			}
			n, err := d.enqueueSecurity(ctx, tx, c.tenant, targets, send.SecurityDigest, "digest_id", c.id, now)
			created += n
			return err
		})
		if err != nil {
			return created, err
		}
	}
	return created, nil
}

// loadSecurity fills a message for a finding or digest delivery.
func (d *Dispatcher) loadSecurity(ctx context.Context, tx pgx.Tx, c claimed, m *send.Message) error {
	m.Link = d.baseURL + "/security"
	switch c.kind {
	case send.SecurityFinding:
		if c.finding == nil {
			return errors.New("finding delivery without finding")
		}
		var detail *string
		var at time.Time
		if err := tx.QueryRow(ctx, `SELECT f.title, f.severity, d.hostname, f.last_seen_at, f.evidence->>'detail'
			FROM security_findings f JOIN watched_domains d ON d.id = f.domain_id AND d.tenant_id = f.tenant_id WHERE f.id = $1`, *c.finding).
			Scan(&m.Title, &m.Severity, &m.Domain, &at, &detail); err != nil {
			return err
		}
		m.At = at
		if detail != nil {
			m.Detail = *detail
		}
	case send.SecurityDigest:
		if c.digest == nil {
			return errors.New("digest delivery without digest")
		}
		var start time.Time
		var summary *string
		if err := tx.QueryRow(ctx, `SELECT period_start::timestamptz, body->>'summary' FROM weekly_digests WHERE id = $1`, *c.digest).Scan(&start, &summary); err != nil {
			return err
		}
		m.Title = "Week of " + start.UTC().Format("2006-01-02")
		if summary != nil {
			m.Detail = *summary
		}
	}
	return nil
}
