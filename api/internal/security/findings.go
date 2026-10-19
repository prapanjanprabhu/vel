package security

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
)

// ---- domain detail -------------------------------------------------------------------------------

// Detail is everything the scanner has learned about one domain.
type Detail struct {
	Domain       *Domain        `json:"domain"`
	DNS          *DNSView       `json:"dns"`
	TLS          *ScanView      `json:"tls"`
	Headers      *ScanView      `json:"headers"`
	Expiry       *ExpiryView    `json:"expiry"`
	Certificates []CertView     `json:"certificates"`
	Ports        *PortsView     `json:"ports"`
	URLs         []URLView      `json:"urls"`
	Schedule     []ScheduleView `json:"schedule"`
}

// DNSView is the latest DNS snapshot.
type DNSView struct {
	TakenAt time.Time       `json:"taken_at"`
	Records json.RawMessage `json:"records"`
}

// ScanView is a graded scan: for TLS the grade and for headers the score, plus the explaining rules.
type ScanView struct {
	TakenAt time.Time       `json:"taken_at"`
	Grade   *string         `json:"grade,omitempty"`
	Score   *int            `json:"score,omitempty"`
	Details json.RawMessage `json:"details"`
}

// ExpiryView is the registry expiry date.
type ExpiryView struct {
	Registrable string    `json:"registrable"`
	ExpiresAt   time.Time `json:"expires_at"`
	Registrar   *string   `json:"registrar"`
	CheckedAt   time.Time `json:"checked_at"`
}

// CertView is one certificate seen in Certificate Transparency logs.
type CertView struct {
	Serial    string     `json:"serial"`
	Issuer    string     `json:"issuer"`
	NotBefore *time.Time `json:"not_before"`
	NotAfter  *time.Time `json:"not_after"`
	Names     []string   `json:"names"`
	SeenAt    time.Time  `json:"seen_at"`
	Baseline  bool       `json:"baseline"`
}

// PortsView is the latest port check.
type PortsView struct {
	TakenAt time.Time `json:"taken_at"`
	Open    []int32   `json:"open"`
}

// URLView is a watched path with its latest fingerprint.
type URLView struct {
	ID     uuid.UUID  `json:"id"`
	Path   string     `json:"path"`
	Mode   string     `json:"mode"`
	Status *int       `json:"status"`
	Size   *int       `json:"size_bytes"`
	Title  *string    `json:"title"`
	SeenAt *time.Time `json:"seen_at"`
}

// ScheduleView says when each check last ran and when it runs next.
type ScheduleView struct {
	Check     string     `json:"check"`
	LastRunAt *time.Time `json:"last_run_at"`
	LastOK    *bool      `json:"last_ok"`
	LastError *string    `json:"last_error"`
	NextRunAt time.Time  `json:"next_run_at"`
}

// Detail returns the latest results for a domain.
func (s *Service) Detail(ctx context.Context, p *auth.Principal, id uuid.UUID) (*Detail, error) {
	if !p.Can(rbac.SecurityRead) {
		return nil, auth.ErrForbidden
	}
	out := &Detail{Certificates: []CertView{}, URLs: []URLView{}, Schedule: []ScheduleView{}}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		d, err := getDomain(ctx, tx, id)
		if err != nil {
			return err
		}
		out.Domain = d
		var dns DNSView
		if err := tx.QueryRow(ctx, `SELECT taken_at, records FROM dns_snapshots WHERE domain_id = $1 ORDER BY taken_at DESC LIMIT 1`, id).Scan(&dns.TakenAt, &dns.Records); err == nil {
			out.DNS = &dns
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var tls ScanView
		if err := tx.QueryRow(ctx, `SELECT taken_at, grade, details FROM tls_grades WHERE domain_id = $1 ORDER BY taken_at DESC LIMIT 1`, id).Scan(&tls.TakenAt, &tls.Grade, &tls.Details); err == nil {
			out.TLS = &tls
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var hd ScanView
		if err := tx.QueryRow(ctx, `SELECT taken_at, score, findings FROM header_scans WHERE domain_id = $1 ORDER BY taken_at DESC LIMIT 1`, id).Scan(&hd.TakenAt, &hd.Score, &hd.Details); err == nil {
			out.Headers = &hd
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var ex ExpiryView
		if err := tx.QueryRow(ctx, `SELECT registrable, expires_at, registrar, checked_at FROM domain_expiry WHERE domain_id = $1`, id).Scan(&ex.Registrable, &ex.ExpiresAt, &ex.Registrar, &ex.CheckedAt); err == nil {
			out.Expiry = &ex
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT cert_serial, issuer, not_before, not_after, names, seen_at, baseline FROM ct_findings WHERE domain_id = $1 ORDER BY not_before DESC NULLS LAST LIMIT 20`, id)
		if err != nil {
			return err
		}
		for rows.Next() {
			var c CertView
			if err := rows.Scan(&c.Serial, &c.Issuer, &c.NotBefore, &c.NotAfter, &c.Names, &c.SeenAt, &c.Baseline); err != nil {
				rows.Close()
				return err
			}
			out.Certificates = append(out.Certificates, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var pv PortsView
		if err := tx.QueryRow(ctx, `SELECT taken_at, open_ports FROM port_snapshots WHERE domain_id = $1 ORDER BY taken_at DESC LIMIT 1`, id).Scan(&pv.TakenAt, &pv.Open); err == nil {
			out.Ports = &pv
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		urows, err := tx.Query(ctx, `SELECT u.id, u.path, u.mode, h.status_code, h.size_bytes, h.title, h.taken_at
			FROM watched_urls u LEFT JOIN LATERAL (SELECT * FROM content_hashes c WHERE c.domain_id = u.domain_id AND c.url = u.path ORDER BY taken_at DESC LIMIT 1) h ON true
			WHERE u.domain_id = $1 ORDER BY u.path`, id)
		if err != nil {
			return err
		}
		for urows.Next() {
			var u URLView
			if err := urows.Scan(&u.ID, &u.Path, &u.Mode, &u.Status, &u.Size, &u.Title, &u.SeenAt); err != nil {
				urows.Close()
				return err
			}
			out.URLs = append(out.URLs, u)
		}
		urows.Close()
		if err := urows.Err(); err != nil {
			return err
		}
		srows, err := tx.Query(ctx, `SELECT check_name, last_run_at, last_ok, last_error, next_run_at FROM watch_schedule WHERE domain_id = $1 ORDER BY check_name`, id)
		if err != nil {
			return err
		}
		defer srows.Close()
		for srows.Next() {
			var v ScheduleView
			if err := srows.Scan(&v.Check, &v.LastRunAt, &v.LastOK, &v.LastError, &v.NextRunAt); err != nil {
				return err
			}
			out.Schedule = append(out.Schedule, v)
		}
		return srows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ---- findings --------------------------------------------------------------------------------------

// Finding is one thing the watch noticed, with the evidence for it.
type Finding struct {
	ID          uuid.UUID       `json:"id"`
	DomainID    uuid.UUID       `json:"domain_id"`
	Hostname    string          `json:"hostname"`
	Source      string          `json:"source"`
	Rule        string          `json:"rule"`
	Severity    string          `json:"severity"`
	Title       string          `json:"title"`
	Evidence    json.RawMessage `json:"evidence"`
	AutoResolve bool            `json:"auto_resolve"`
	Status      string          `json:"status"`
	FirstSeenAt time.Time       `json:"first_seen_at"`
	LastSeenAt  time.Time       `json:"last_seen_at"`
	ResolvedAt  *time.Time      `json:"resolved_at"`
	StatusNote  *string         `json:"status_note"`
}

// FindingFilter narrows a listing.
type FindingFilter struct {
	Status   string // "" = open and acknowledged
	DomainID uuid.UUID
	Severity string
	Limit    int
	Before   time.Time // cursor: last_seen_at of the previous page's last item
}

var validStatus = map[string]bool{"open": true, "acknowledged": true, "resolved": true, "false_positive": true}

// ListFindings returns findings, most recently seen first.
func (s *Service) ListFindings(ctx context.Context, p *auth.Principal, f FindingFilter) ([]Finding, *time.Time, error) {
	if !p.Can(rbac.SecurityRead) {
		return nil, nil, auth.ErrForbidden
	}
	if f.Status != "" && f.Status != "all" && !validStatus[f.Status] {
		return nil, nil, invalid("unknown status filter")
	}
	if f.Severity != "" && f.Severity != "low" && f.Severity != "medium" && f.Severity != "high" {
		return nil, nil, invalid("unknown severity filter")
	}
	if f.Limit <= 0 {
		f.Limit = 50
	}
	f.Limit = min(f.Limit, 100)
	nilUUID := func(id uuid.UUID) any {
		if id == uuid.Nil {
			return nil
		}
		return id
	}
	var before any
	if !f.Before.IsZero() {
		before = f.Before
	}
	out := []Finding{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT f.id, f.domain_id, d.hostname, f.source, f.rule, f.severity, f.title, f.evidence, f.auto_resolve, f.status,
				f.first_seen_at, f.last_seen_at, f.resolved_at, f.status_note
			FROM security_findings f JOIN watched_domains d ON d.id = f.domain_id AND d.tenant_id = f.tenant_id
			WHERE (CASE WHEN $1 = '' THEN f.status IN ('open', 'acknowledged') WHEN $1 = 'all' THEN true ELSE f.status = $1 END)
			  AND ($2::uuid IS NULL OR f.domain_id = $2) AND ($3 = '' OR f.severity = $3) AND ($4::timestamptz IS NULL OR f.last_seen_at < $4)
			ORDER BY f.last_seen_at DESC, f.id LIMIT $5`, f.Status, nilUUID(f.DomainID), f.Severity, before, f.Limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x Finding
			if err := rows.Scan(&x.ID, &x.DomainID, &x.Hostname, &x.Source, &x.Rule, &x.Severity, &x.Title, &x.Evidence, &x.AutoResolve, &x.Status,
				&x.FirstSeenAt, &x.LastSeenAt, &x.ResolvedAt, &x.StatusNote); err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, nil, err
	}
	var next *time.Time
	if len(out) > f.Limit {
		out = out[:f.Limit]
		t := out[f.Limit-1].LastSeenAt
		next = &t
	}
	return out, next, nil
}

// SetFindingStatus triages a finding. false_positive stops it from reopening when the scanner sees it again;
// resolved closes an event finding by hand; open reopens one.
func (s *Service) SetFindingStatus(ctx context.Context, p *auth.Principal, id uuid.UUID, status, note string) (*Finding, error) {
	if !p.Can(rbac.SecurityWrite) {
		return nil, auth.ErrForbidden
	}
	if !validStatus[status] {
		return nil, invalid("status must be open, acknowledged, resolved or false_positive")
	}
	if len([]rune(note)) > 500 {
		return nil, invalid("the note is limited to 500 characters")
	}
	_, by := actorOf(p)
	var out *Finding
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		// Reopening clears notified_at so the reopened finding is announced again.
		tag, err := tx.Exec(ctx, `UPDATE security_findings SET status = $2, status_by = $3, status_note = NULLIF($4, ''),
			resolved_at = CASE WHEN $2 IN ('resolved', 'false_positive') THEN $5::timestamptz ELSE NULL END
			WHERE id = $1`, id, status, by, note, s.now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		if err := audit(ctx, tx, p, "security.finding."+status, "finding/"+id.String()); err != nil {
			return err
		}
		var x Finding
		err = tx.QueryRow(ctx, `SELECT f.id, f.domain_id, d.hostname, f.source, f.rule, f.severity, f.title, f.evidence, f.auto_resolve, f.status,
				f.first_seen_at, f.last_seen_at, f.resolved_at, f.status_note
			FROM security_findings f JOIN watched_domains d ON d.id = f.domain_id AND d.tenant_id = f.tenant_id WHERE f.id = $1`, id).
			Scan(&x.ID, &x.DomainID, &x.Hostname, &x.Source, &x.Rule, &x.Severity, &x.Title, &x.Evidence, &x.AutoResolve, &x.Status,
				&x.FirstSeenAt, &x.LastSeenAt, &x.ResolvedAt, &x.StatusNote)
		out = &x
		return err
	})
	return out, err
}

// ---- settings and digests ----------------------------------------------------------------------------

// Settings are the tenant's security notification preferences.
type Settings struct {
	MinSeverity   string      `json:"min_severity"`
	DigestEnabled bool        `json:"digest_enabled"`
	ChannelIDs    []uuid.UUID `json:"channel_ids"`
}

// GetSettings returns the preferences (defaults when never saved: medium and above, digest on, no channels).
func (s *Service) GetSettings(ctx context.Context, p *auth.Principal) (*Settings, error) {
	if !p.Can(rbac.SecurityRead) {
		return nil, auth.ErrForbidden
	}
	out := &Settings{MinSeverity: "medium", DigestEnabled: true, ChannelIDs: []uuid.UUID{}}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT min_severity, digest_enabled FROM security_settings`).Scan(&out.MinSeverity, &out.DigestEnabled); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT channel_id FROM security_notify_channels ORDER BY channel_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out.ChannelIDs = append(out.ChannelIDs, id)
		}
		return rows.Err()
	})
	return out, err
}

// PutSettings replaces the preferences.
func (s *Service) PutSettings(ctx context.Context, p *auth.Principal, in Settings) (*Settings, error) {
	if !p.Can(rbac.SecurityManage) {
		return nil, auth.ErrForbidden
	}
	if in.MinSeverity != "low" && in.MinSeverity != "medium" && in.MinSeverity != "high" {
		return nil, invalid("min_severity must be low, medium or high")
	}
	if len(in.ChannelIDs) > 25 {
		return nil, invalid("too many channels")
	}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO security_settings (tenant_id, min_severity, digest_enabled, updated_at) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id) DO UPDATE SET min_severity = EXCLUDED.min_severity, digest_enabled = EXCLUDED.digest_enabled, updated_at = EXCLUDED.updated_at`,
			p.TenantID, in.MinSeverity, in.DigestEnabled, s.now()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM security_notify_channels`); err != nil {
			return err
		}
		for _, id := range in.ChannelIDs {
			if _, err := tx.Exec(ctx, `INSERT INTO security_notify_channels (tenant_id, channel_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, p.TenantID, id); err != nil {
				if pgCode(err) == "23503" {
					return invalid("unknown notification channel")
				}
				return err
			}
		}
		return audit(ctx, tx, p, "security.settings.update", "settings")
	})
	if err != nil {
		return nil, err
	}
	return s.GetSettings(ctx, p)
}

// Digest is a weekly security summary.
type Digest struct {
	ID          uuid.UUID       `json:"id"`
	PeriodStart string          `json:"period_start"`
	Body        json.RawMessage `json:"body"`
	CreatedAt   *time.Time      `json:"-"`
}

// ListDigests returns the most recent digests, newest first.
func (s *Service) ListDigests(ctx context.Context, p *auth.Principal) ([]Digest, error) {
	if !p.Can(rbac.SecurityRead) {
		return nil, auth.ErrForbidden
	}
	out := []Digest{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, to_char(period_start, 'YYYY-MM-DD'), body FROM weekly_digests ORDER BY period_start DESC LIMIT 12`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Digest
			if err := rows.Scan(&d.ID, &d.PeriodStart, &d.Body); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}
