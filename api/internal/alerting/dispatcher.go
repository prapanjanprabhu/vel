package alerting

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"math/big"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/alerting/send"
	"github.com/vel-app/vel/api/internal/envelope"
)

// Delivery tuning.
const (
	MaxAttempts      = 5
	claimLease       = 5 * time.Minute // a claimed delivery that never reports becomes due again after this
	tenantHourlyCap  = 300
	channelHourlyCap = 60
	staleAfter       = 2 * time.Hour // never announce an outage hours late
)

// backoff is the wait after the nth failed attempt (n starts at 1).
var backoff = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute, 30 * time.Minute}

func retryDelay(attempts int) time.Duration {
	d := backoff[min(max(attempts, 1)-1, len(backoff)-1)]
	n, err := rand.Int(rand.Reader, big.NewInt(int64(d)/5*2+1))
	if err != nil {
		return d
	}
	return d - d/5 + time.Duration(n.Int64()) // spread by ±20% so retries of many deliveries do not align
}

// Dispatcher turns incident events into deliveries (Fanout) and sends them (Deliver). It runs as the system
// role; both methods are safe to run on several API instances at once.
type Dispatcher struct {
	pool        *pgxpool.Pool
	keys        *envelope.Keyring
	out         send.Deliverer
	baseURL     string
	links       LinkIssuer
	log         *slog.Logger
	now         func() time.Time
	Concurrency int
}

// NewDispatcher creates a Dispatcher. baseURL is the dashboard origin used for incident links.
func NewDispatcher(pool *pgxpool.Pool, keys *envelope.Keyring, out send.Deliverer, baseURL string, log *slog.Logger) *Dispatcher {
	return &Dispatcher{pool: pool, keys: keys, out: out, baseURL: baseURL, log: log, now: time.Now, Concurrency: 8}
}

// SetClock replaces the time source (tests).
func (d *Dispatcher) SetClock(now func() time.Time) { d.now = now }

// LinkIssuer creates signed acknowledge/resolve links for a delivery (implemented by links.Service).
type LinkIssuer interface {
	Issue(ctx context.Context, tx pgx.Tx, tenantID, incidentID, deliveryID uuid.UUID, action, recipient string, issuedAt time.Time) (string, error)
}

// SetLinks enables signed acknowledge/resolve links in incident notifications.
func (d *Dispatcher) SetLinks(l LinkIssuer) { d.links = l }

var severityRank = map[string]int{"minor": 1, "major": 2, "critical": 3}

var notifyKinds = map[string]string{
	"opened": send.Opened, "acknowledged": send.Acknowledged, "mitigated": send.Mitigated,
	"resolved": send.Resolved, "auto_resolved": send.Resolved,
}

// Fanout creates deliveries for incident events that have not been routed yet and returns how many it created.
func (d *Dispatcher) Fanout(ctx context.Context) (int, error) {
	now := d.now()
	rows, err := d.pool.Query(ctx, `
		SELECT e.id, e.tenant_id, e.incident_id, e.kind
		  FROM incident_events e
		 WHERE e.kind IN ('opened', 'acknowledged', 'mitigated', 'resolved', 'auto_resolved')
		   AND e.at > $1
		   AND NOT EXISTS (SELECT 1 FROM incident_event_fanout f WHERE f.event_id = e.id)
		 ORDER BY e.at LIMIT 100`, now.Add(-24*time.Hour))
	if err != nil {
		return 0, err
	}
	type cand struct {
		id, tenant, incident uuid.UUID
		kind                 string
	}
	var cands []cand
	for rows.Next() {
		var c cand
		if err := rows.Scan(&c.id, &c.tenant, &c.incident, &c.kind); err != nil {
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
		n, err := d.fanoutOne(ctx, c.id, c.tenant, c.incident, notifyKinds[c.kind], now)
		if err != nil {
			return created, err
		}
		created += n
	}
	return created, nil
}

func (d *Dispatcher) fanoutOne(ctx context.Context, eventID, tenantID, incidentID uuid.UUID, kind string, now time.Time) (int, error) {
	created := 0
	err := pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		// Claim: whoever inserts the row owns this event. A concurrent instance gets zero rows and moves on.
		tag, err := tx.Exec(ctx, `INSERT INTO incident_event_fanout (event_id, tenant_id, claimed_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, eventID, tenantID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil
		}
		var severity string
		var monitor *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT severity, monitor_id FROM incidents WHERE id = $1`, incidentID).Scan(&severity, &monitor); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT c.id, c.verified_at IS NOT NULL
			  FROM alert_routes r
			  JOIN alert_channels c ON c.id = r.channel_id AND c.tenant_id = r.tenant_id
			 WHERE r.tenant_id = $1 AND r.channel_id IS NOT NULL
			   AND (r.monitor_id IS NULL OR r.monitor_id = $2)
			   AND CASE r.min_severity WHEN 'minor' THEN 1 WHEN 'major' THEN 2 ELSE 3 END <= $3`,
			tenantID, monitor, severityRank[severity])
		if err != nil {
			return err
		}
		type target struct {
			channel  uuid.UUID
			verified bool
		}
		var targets []target
		for rows.Next() {
			var t target
			if err := rows.Scan(&t.channel, &t.verified); err != nil {
				rows.Close()
				return err
			}
			targets = append(targets, t)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var tenantRecent int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE tenant_id = $1 AND created_at > $2 AND status <> 'suppressed'`, tenantID, now.Add(-time.Hour)).Scan(&tenantRecent); err != nil {
			return err
		}
		for _, t := range targets {
			status, reason := "pending", any(nil)
			var channelRecent int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE channel_id = $1 AND created_at > $2 AND status <> 'suppressed'`, t.channel, now.Add(-time.Hour)).Scan(&channelRecent); err != nil {
				return err
			}
			switch {
			case !t.verified:
				status, reason = "suppressed", "channel not verified"
			case tenantRecent >= tenantHourlyCap || channelRecent >= channelHourlyCap:
				status, reason = "suppressed", "hourly notification limit reached"
			}
			tag, err := tx.Exec(ctx, `INSERT INTO notification_deliveries (tenant_id, incident_id, channel_id, event_id, kind, dedup_key, status, last_error, next_attempt_at, created_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9) ON CONFLICT (tenant_id, dedup_key) DO NOTHING`,
				tenantID, incidentID, t.channel, eventID, kind, eventID.String()+":"+t.channel.String(), status, reason, now)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				created++
				if status == "pending" {
					tenantRecent++
				}
			}
		}
		// A new incident also starts the escalation policies its routes point at; the escalation engine takes
		// over from here (and stops as soon as someone acknowledges).
		if kind == send.Opened {
			tag, err := tx.Exec(ctx, `
				INSERT INTO incident_escalations (tenant_id, incident_id, policy_id, next_at)
				SELECT DISTINCT r.tenant_id, $2::uuid, r.policy_id, $3::timestamptz
				  FROM alert_routes r
				 WHERE r.tenant_id = $1 AND r.policy_id IS NOT NULL
				   AND (r.monitor_id IS NULL OR r.monitor_id = $4)
				   AND CASE r.min_severity WHEN 'minor' THEN 1 WHEN 'major' THEN 2 ELSE 3 END <= $5
				ON CONFLICT (incident_id, policy_id) DO NOTHING`, tenantID, incidentID, now, monitor, severityRank[severity])
			if err != nil {
				return err
			}
			created += int(tag.RowsAffected())
		}
		_, err = tx.Exec(ctx, `UPDATE incident_event_fanout SET routed = $2 WHERE event_id = $1`, eventID, created)
		return err
	})
	return created, err
}

type claimed struct {
	id, tenant, channel uuid.UUID
	incident, event     *uuid.UUID
	finding, digest     *uuid.UUID
	kind                string
	attempts            int
}

// Deliver sends due deliveries and records the outcomes.
func (d *Dispatcher) Deliver(ctx context.Context) (sent, failed, retried int, err error) {
	now := d.now()
	// Old notifications are worse than none.
	if _, err := d.pool.Exec(ctx, `UPDATE notification_deliveries SET status = 'failed', last_error = 'expired'
		WHERE status = 'pending' AND created_at <= $1 AND next_attempt_at <= $2`, now.Add(-staleAfter), now); err != nil {
		return 0, 0, 0, err
	}
	rows, err := d.pool.Query(ctx, `
		WITH picked AS (
		  SELECT id FROM notification_deliveries
		   WHERE status = 'pending' AND next_attempt_at <= $1
		   ORDER BY next_attempt_at LIMIT $2 FOR UPDATE SKIP LOCKED
		)
		UPDATE notification_deliveries n SET attempts = n.attempts + 1, next_attempt_at = $3
		  FROM picked WHERE n.id = picked.id
		RETURNING n.id, n.tenant_id, n.channel_id, n.incident_id, n.event_id, n.kind, n.attempts, n.finding_id, n.digest_id`,
		now, 50, now.Add(claimLease))
	if err != nil {
		return 0, 0, 0, err
	}
	var batch []claimed
	for rows.Next() {
		var c claimed
		if err := rows.Scan(&c.id, &c.tenant, &c.channel, &c.incident, &c.event, &c.kind, &c.attempts, &c.finding, &c.digest); err != nil {
			rows.Close()
			return 0, 0, 0, err
		}
		batch = append(batch, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, 0, err
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(d.Concurrency, 1))
	for _, c := range batch {
		wg.Add(1)
		sem <- struct{}{}
		go func(c claimed) {
			defer func() { <-sem; wg.Done() }()
			outcome := d.deliverOne(ctx, c)
			mu.Lock()
			switch outcome {
			case "sent":
				sent++
			case "failed":
				failed++
			case "retry":
				retried++
			}
			mu.Unlock()
		}(c)
	}
	wg.Wait()
	return sent, failed, retried, nil
}

// load gathers everything needed to render and send one delivery.
func (d *Dispatcher) load(ctx context.Context, c claimed) (kind string, cfg []byte, m send.Message, err error) {
	err = pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		var blob []byte
		if err := tx.QueryRow(ctx, `SELECT kind, config_enc FROM alert_channels WHERE id = $1`, c.channel).Scan(&kind, &blob); err != nil {
			return err
		}
		dek, _, err := loadDEK(ctx, tx, d.keys, c.tenant)
		if err != nil {
			return err
		}
		if cfg, err = dek.Open(blob, aad("alert_channels", "config_enc", c.tenant, c.channel)); err != nil {
			return err
		}
		m = send.Message{Kind: c.kind, DeliveryID: c.id, At: d.now()}
		switch c.kind {
		case send.Verification:
			var code []byte
			if err := tx.QueryRow(ctx, `SELECT code_enc FROM channel_verifications WHERE channel_id = $1`, c.channel).Scan(&code); err != nil {
				return err
			}
			plain, err := dek.Open(code, aad("channel_verifications", "code_enc", c.tenant, c.channel))
			if err != nil {
				return err
			}
			m.Code = string(plain)
		case send.Test:
			m.Title = "This is a test notification from Vel"
		case send.SecurityFinding, send.SecurityDigest:
			if err := d.loadSecurity(ctx, tx, c, &m); err != nil {
				return err
			}
		default:
			if c.incident == nil {
				return errors.New("incident delivery without incident")
			}
			var monitor *uuid.UUID
			if err := tx.QueryRow(ctx, `SELECT title, severity, state, monitor_id FROM incidents WHERE id = $1`, *c.incident).Scan(&m.Title, &m.Severity, &m.State, &monitor); err != nil {
				return err
			}
			m.IncidentID = *c.incident
			if monitor != nil {
				_ = tx.QueryRow(ctx, `SELECT name FROM monitors WHERE id = $1`, *monitor).Scan(&m.MonitorName)
			}
			if c.event != nil {
				_ = tx.QueryRow(ctx, `SELECT at, body FROM incident_events WHERE id = $1`, *c.event).Scan(&m.At, &m.Detail)
			}
			m.Link = d.baseURL + "/incidents/" + c.incident.String()
			if err := d.attachLinks(ctx, tx, c, &m); err != nil {
				return err
			}
		}
		return nil
	})
	return kind, cfg, m, err
}

// deliverOne sends one claimed delivery and records the result. It never returns the raw error: only a class
// is stored, because transport errors can embed secrets (bot tokens, webhook paths).
func (d *Dispatcher) deliverOne(ctx context.Context, c claimed) string {
	kind, cfg, msg, err := d.load(ctx, c)
	if err == nil {
		sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err = d.out.Send(sctx, kind, cfg, msg)
		cancel()
	} else if errors.Is(err, pgx.ErrNoRows) {
		return "gone" // channel, code or incident deleted while queued
	} else {
		d.log.Error("cannot prepare delivery", "delivery", c.id)
		err = &send.Error{Class: "bad_config"}
	}

	now := d.now()
	if err == nil {
		d.record(ctx, c.id, `UPDATE notification_deliveries SET status = 'sent', sent_at = $2, last_error = NULL WHERE id = $1`, now)
		return "sent"
	}
	var se *send.Error
	if !errors.As(err, &se) {
		se = &send.Error{Class: "internal"}
	}
	if se.Retryable && c.attempts < MaxAttempts {
		d.record(ctx, c.id, `UPDATE notification_deliveries SET status = 'pending', next_attempt_at = $2, last_error = $3 WHERE id = $1`, now.Add(retryDelay(c.attempts)), se.Class)
		return "retry"
	}
	d.record(ctx, c.id, `UPDATE notification_deliveries SET status = 'failed', last_error = $2 WHERE id = $1`, se.Class)
	d.log.Warn("notification delivery failed permanently", "delivery", c.id, "class", se.Class, "attempts", c.attempts)
	return "failed"
}

func (d *Dispatcher) record(ctx context.Context, id uuid.UUID, sql string, args ...any) {
	if _, err := d.pool.Exec(context.WithoutCancel(ctx), sql, append([]any{id}, args...)...); err != nil {
		d.log.Error("cannot record delivery outcome", "delivery", id, "err", err)
	}
}

// attachLinks adds single-use links to incident notifications: acknowledge + resolve while the incident is
// open, resolve only once somebody has acknowledged it. Links are keyed by delivery, so retries reuse them.
func (d *Dispatcher) attachLinks(ctx context.Context, tx pgx.Tx, c claimed, m *send.Message) error {
	if d.links == nil || c.incident == nil || m.State == "resolved" {
		return nil
	}
	recipient := "channel:" + c.channel.String()
	var issuedAt time.Time
	if err := tx.QueryRow(ctx, `SELECT created_at FROM notification_deliveries WHERE id = $1`, c.id).Scan(&issuedAt); err != nil {
		return err
	}
	if c.kind == send.Opened && m.State == "open" {
		tok, err := d.links.Issue(ctx, tx, c.tenant, *c.incident, c.id, "acknowledge", recipient, issuedAt)
		if err != nil {
			return err
		}
		m.AckLink = d.baseURL + "/l/" + tok
	}
	if c.kind == send.Opened || c.kind == send.Acknowledged || c.kind == send.Mitigated {
		tok, err := d.links.Issue(ctx, tx, c.tenant, *c.incident, c.id, "resolve", recipient, issuedAt)
		if err != nil {
			return err
		}
		m.ResolveLink = d.baseURL + "/l/" + tok
	}
	return nil
}
