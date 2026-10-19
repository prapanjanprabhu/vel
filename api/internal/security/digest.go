package security

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Digester writes one weekly digest per tenant for the last completed ISO week (Monday 00:00 UTC to Monday
// 00:00 UTC). The unique (tenant_id, period_start) key makes it idempotent across instances and restarts; the
// alerting dispatcher then routes new digests to the tenant's security channels.
type Digester struct {
	pool *pgxpool.Pool
	log  *slog.Logger
	now  func() time.Time
}

// NewDigester creates a Digester. pool must connect as the system role.
func NewDigester(pool *pgxpool.Pool, log *slog.Logger) *Digester {
	return &Digester{pool: pool, log: log, now: time.Now}
}

// SetClock replaces the time source (tests).
func (d *Digester) SetClock(now func() time.Time) { d.now = now }

// WeekStart returns the Monday 00:00 UTC on or before t.
func WeekStart(t time.Time) time.Time {
	t = t.UTC()
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	return day.AddDate(0, 0, -((int(day.Weekday()) + 6) % 7))
}

// DigestDomain is one domain's line in a digest.
type DigestDomain struct {
	Hostname        string     `json:"hostname"`
	Verified        bool       `json:"verified"`
	OpenFindings    int        `json:"open_findings"`
	NewFindings     int        `json:"new_findings"`
	Resolved        int        `json:"resolved_findings"`
	HeaderScore     *int       `json:"header_score"`
	TLSGrade        *string    `json:"tls_grade"`
	DomainExpiresAt *time.Time `json:"domain_expires_at"`
}

// Run creates any missing digests and returns how many it created.
func (d *Digester) Run(ctx context.Context) (int, error) {
	end := WeekStart(d.now())
	start := end.AddDate(0, 0, -7)
	rows, err := d.pool.Query(ctx, `SELECT DISTINCT w.tenant_id FROM watched_domains w
		LEFT JOIN security_settings s ON s.tenant_id = w.tenant_id
		WHERE w.created_at < $1 AND COALESCE(s.digest_enabled, true)
		  AND NOT EXISTS (SELECT 1 FROM weekly_digests g WHERE g.tenant_id = w.tenant_id AND g.period_start = $2::date)`, end, start)
	if err != nil {
		return 0, err
	}
	var tenants []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		tenants = append(tenants, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	created := 0
	for _, t := range tenants {
		ok, err := d.one(ctx, t, start, end)
		if err != nil {
			return created, err
		}
		if ok {
			created++
		}
	}
	return created, nil
}

func (d *Digester) one(ctx context.Context, tenantID uuid.UUID, start, end time.Time) (bool, error) {
	created := false
	err := pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT d.hostname, d.verified_at IS NOT NULL,
			(SELECT count(*) FROM security_findings f WHERE f.domain_id = d.id AND f.status = 'open'),
			(SELECT count(*) FROM security_findings f WHERE f.domain_id = d.id AND f.first_seen_at >= $2 AND f.first_seen_at < $3),
			(SELECT count(*) FROM security_findings f WHERE f.domain_id = d.id AND f.status = 'resolved' AND f.resolved_at >= $2 AND f.resolved_at < $3),
			(SELECT score FROM header_scans h WHERE h.domain_id = d.id ORDER BY taken_at DESC LIMIT 1),
			(SELECT grade FROM tls_grades g WHERE g.domain_id = d.id ORDER BY taken_at DESC LIMIT 1),
			(SELECT expires_at FROM domain_expiry e WHERE e.domain_id = d.id)
			FROM watched_domains d WHERE d.tenant_id = $1 AND d.created_at < $3 ORDER BY d.hostname`, tenantID, start, end)
		if err != nil {
			return err
		}
		var doms []DigestDomain
		for rows.Next() {
			var x DigestDomain
			if err := rows.Scan(&x.Hostname, &x.Verified, &x.OpenFindings, &x.NewFindings, &x.Resolved, &x.HeaderScore, &x.TLSGrade, &x.DomainExpiresAt); err != nil {
				rows.Close()
				return err
			}
			doms = append(doms, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(doms) == 0 {
			return nil
		}
		var high []string
		hr, err := tx.Query(ctx, `SELECT d.hostname, f.title FROM security_findings f JOIN watched_domains d ON d.id = f.domain_id AND d.tenant_id = f.tenant_id
			WHERE f.tenant_id = $1 AND f.status = 'open' AND f.severity = 'high' ORDER BY f.last_seen_at DESC LIMIT 5`, tenantID)
		if err != nil {
			return err
		}
		for hr.Next() {
			var host, title string
			if err := hr.Scan(&host, &title); err != nil {
				hr.Close()
				return err
			}
			high = append(high, host+": "+title)
		}
		hr.Close()
		if err := hr.Err(); err != nil {
			return err
		}
		body, _ := json.Marshal(map[string]any{
			"period_start": start.Format("2006-01-02"), "period_end": end.AddDate(0, 0, -1).Format("2006-01-02"),
			"summary": summarize(doms, high), "domains": doms, "high_findings": high,
		})
		tag, err := tx.Exec(ctx, `INSERT INTO weekly_digests (tenant_id, period_start, body) VALUES ($1, $2::date, $3) ON CONFLICT (tenant_id, period_start) DO NOTHING`, tenantID, start, body)
		created = err == nil && tag.RowsAffected() == 1
		return err
	})
	return created, err
}

func summarize(doms []DigestDomain, high []string) string {
	var b strings.Builder
	open, fresh, done := 0, 0, 0
	for _, x := range doms {
		open += x.OpenFindings
		fresh += x.NewFindings
		done += x.Resolved
	}
	fmt.Fprintf(&b, "%d domain(s): %d open finding(s), %d new this week, %d resolved.\n", len(doms), open, fresh, done)
	for _, x := range doms {
		fmt.Fprintf(&b, "- %s", x.Hostname)
		if !x.Verified {
			b.WriteString(" (ownership not verified: not scanned)\n")
			continue
		}
		fmt.Fprintf(&b, ": %d open", x.OpenFindings)
		if x.TLSGrade != nil {
			fmt.Fprintf(&b, ", TLS %s", *x.TLSGrade)
		}
		if x.HeaderScore != nil {
			fmt.Fprintf(&b, ", headers %d/100", *x.HeaderScore)
		}
		if x.DomainExpiresAt != nil {
			fmt.Fprintf(&b, ", registration expires %s", x.DomainExpiresAt.UTC().Format("2006-01-02"))
		}
		b.WriteByte('\n')
	}
	if len(high) > 0 {
		b.WriteString("High severity right now:\n")
		for _, h := range high {
			b.WriteString("- " + h + "\n")
		}
	}
	return truncateStr(b.String(), 900)
}
