// Package security implements the domain and website security watch: domain ownership verification, scheduled
// scans of verified domains, findings with triage, notification settings and weekly digests (ADR-0024).
//
// Two roles use it. Service runs with the tenant-scoped API role on behalf of a signed-in principal. Scanner and
// Digester run with the system role in the background. Nothing is ever scanned for a domain whose verified_at is
// empty, and the scanner re-checks that in the same query that claims work.
package security

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
	"github.com/vel-app/vel/pkg/watch"
)

// Errors mapped to HTTP statuses by the handler.
var (
	ErrInvalid       = errors.New("invalid request")
	ErrNotFound      = errors.New("not found")
	ErrNotVerified   = errors.New("ownership not verified")
	ErrCheckTooSoon  = errors.New("checked too recently")
	ErrNeedsVerified = errors.New("the domain must be verified first")
	ErrLimit         = errors.New("plan limit reached")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Limits and spacing.
const (
	MaxURLsPerDomain = 5
	verifyGap        = 10 * time.Second
	scanGap          = 10 * time.Minute
)

// Prober is everything the service and scanner need from the network. *watch.Client implements it; tests
// substitute a fake so no test touches the internet.
type Prober interface {
	ProofDNS(ctx context.Context, host, token string) watch.Outcome
	ProofHTTP(ctx context.Context, host, token string) watch.Outcome
	Records(ctx context.Context, host string, types []string) (watch.Records, error)
	TLS(ctx context.Context, host string) (*watch.TLSReport, error)
	Headers(ctx context.Context, host string) (*watch.HeaderResult, error)
	Page(ctx context.Context, host, path string) (*watch.Page, error)
	Certificates(ctx context.Context, host string) ([]watch.CTCert, error)
	Expiry(ctx context.Context, host string) (*watch.Expiry, error)
	Ports(ctx context.Context, host string) (*watch.PortResult, error)
}

// Service is the tenant-facing API.
type Service struct {
	pool     *pgxpool.Pool // API role
	prober   Prober
	reserved []string
	now      func() time.Time
}

// NewService creates a Service. pool must connect as the API role.
func NewService(pool *pgxpool.Pool, prober Prober) *Service {
	return &Service{pool: pool, prober: prober, now: time.Now}
}

// SetClock replaces the time source (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// SetReservedHosts refuses domains under the platform's own hosts.
func (s *Service) SetReservedHosts(hosts ...string) { s.reserved = hosts }

func pgCode(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func actorOf(p *auth.Principal) (kind string, id uuid.UUID) {
	if p.Kind == "apikey" {
		return "api_key", p.KeyID
	}
	return "user", p.UserID
}

func audit(ctx context.Context, tx pgx.Tx, p *auth.Principal, action, resource string) error {
	kind, id := actorOf(p)
	_, err := tx.Exec(ctx, `SELECT audit_append($1, $2, $3, $4, $5, NULL)`, p.TenantID, kind, id.String(), action, resource)
	return err
}

// ---- domains ---------------------------------------------------------------------------------

// Verification tells the owner how to prove control of a domain.
type Verification struct {
	Method     string `json:"method"`
	RecordType string `json:"record_type,omitempty"` // dns_txt
	Name       string `json:"name,omitempty"`
	Value      string `json:"value"`
	Path       string `json:"path,omitempty"` // http_file: https://<host><path>
}

// Domain is a watched domain with a short status summary.
type Domain struct {
	ID                 uuid.UUID     `json:"id"`
	Hostname           string        `json:"hostname"`
	Method             string        `json:"method"`
	Verified           bool          `json:"verified"`
	VerifiedAt         *time.Time    `json:"verified_at"`
	LastCheckedAt      *time.Time    `json:"last_checked_at"`
	CreatedAt          time.Time     `json:"created_at"`
	DNSRecordTypes     []string      `json:"dns_record_types"`
	PortCheckEnabled   bool          `json:"port_check_enabled"`
	OpenFindings       int           `json:"open_findings"`
	HeaderScore        *int          `json:"header_score"`
	TLSGrade           *string       `json:"tls_grade"`
	DomainExpiresAt    *time.Time    `json:"domain_expires_at"`
	Verification       *Verification `json:"verification,omitempty"` // only while unverified
	verificationSecret string
}

const domainCols = `d.id, d.hostname, d.verification_method, d.verified_at, d.last_checked_at, d.created_at, d.dns_record_types,
	d.port_scan_authorized_at IS NOT NULL, d.verification_token,
	(SELECT count(*) FROM security_findings f WHERE f.domain_id = d.id AND f.status = 'open'),
	(SELECT score FROM header_scans h WHERE h.domain_id = d.id ORDER BY taken_at DESC LIMIT 1),
	(SELECT grade FROM tls_grades g WHERE g.domain_id = d.id ORDER BY taken_at DESC LIMIT 1),
	(SELECT expires_at FROM domain_expiry e WHERE e.domain_id = d.id)`

func scanDomain(row pgx.Row) (*Domain, error) {
	var d Domain
	if err := row.Scan(&d.ID, &d.Hostname, &d.Method, &d.VerifiedAt, &d.LastCheckedAt, &d.CreatedAt, &d.DNSRecordTypes,
		&d.PortCheckEnabled, &d.verificationSecret, &d.OpenFindings, &d.HeaderScore, &d.TLSGrade, &d.DomainExpiresAt); err != nil {
		return nil, err
	}
	d.Verified = d.VerifiedAt != nil
	if !d.Verified {
		d.Verification = verificationFor(d.Method, d.Hostname, d.verificationSecret)
	}
	return &d, nil
}

func verificationFor(method, host, token string) *Verification {
	v := &Verification{Method: method, Value: watch.ProofValue(token)}
	if method == watch.MethodHTTP {
		v.Path = watch.ProofPath
	} else {
		v.RecordType, v.Name = "TXT", watch.DNSProofName(host)
	}
	return v
}

// AddDomain registers a domain and returns the proof the owner must publish. Nothing is scanned yet.
func (s *Service) AddDomain(ctx context.Context, p *auth.Principal, hostname, method string) (*Domain, error) {
	if !p.Can(rbac.SecurityManage) {
		return nil, auth.ErrForbidden
	}
	if method == "" {
		method = watch.MethodDNS
	}
	if method != watch.MethodDNS && method != watch.MethodHTTP {
		return nil, invalid("method must be dns_txt or http_file")
	}
	host, err := watch.NormalizeHostname(hostname, s.reserved)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, strings.TrimPrefix(err.Error(), watch.ErrInvalidHost.Error()+": "))
	}
	token, err := watch.NewToken()
	if err != nil {
		return nil, err
	}
	var out *Domain
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		// Serialise concurrent adds for the tenant so the limit cannot be raced past.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, p.TenantID); err != nil {
			return err
		}
		var limit int
		if err := tx.QueryRow(ctx, `SELECT COALESCE((p.limits->>'security_domains')::int, 0) FROM tenants t JOIN plans p ON p.id = t.plan_id WHERE t.id = $1`, p.TenantID).Scan(&limit); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM watched_domains`).Scan(&n); err != nil {
			return err
		}
		if n >= limit {
			return fmt.Errorf("%w: your plan allows %d watched domain(s)", ErrLimit, limit)
		}
		id := uuid.Must(uuid.NewV7())
		_, err := tx.Exec(ctx, `INSERT INTO watched_domains (id, tenant_id, hostname, verification_method, verification_token, created_at) VALUES ($1, $2, $3, $4, $5, $6)`,
			id, p.TenantID, host, method, token, s.now())
		if err != nil {
			if pgCode(err) == "23505" {
				return invalid("that domain is already on your list")
			}
			return err
		}
		if out, err = scanDomain(tx.QueryRow(ctx, `SELECT `+domainCols+` FROM watched_domains d WHERE d.id = $1`, id)); err != nil {
			return err
		}
		return audit(ctx, tx, p, "security.domain.add", "domain/"+id.String())
	})
	return out, err
}

// ListDomains returns the team's domains.
func (s *Service) ListDomains(ctx context.Context, p *auth.Principal) ([]Domain, error) {
	if !p.Can(rbac.SecurityRead) {
		return nil, auth.ErrForbidden
	}
	out := []Domain{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+domainCols+` FROM watched_domains d ORDER BY d.hostname`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanDomain(rows)
			if err != nil {
				return err
			}
			out = append(out, *d)
		}
		return rows.Err()
	})
	return out, err
}

func getDomain(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*Domain, error) {
	d, err := scanDomain(tx.QueryRow(ctx, `SELECT `+domainCols+` FROM watched_domains d WHERE d.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

// VerifyDomain checks the ownership proof now. Rate limited per domain.
func (s *Service) VerifyDomain(ctx context.Context, p *auth.Principal, id uuid.UUID) (*Domain, error) {
	if !p.Can(rbac.SecurityManage) {
		return nil, auth.ErrForbidden
	}
	var host, token, method string
	var verified bool
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var at, last *time.Time
		if err := tx.QueryRow(ctx, `SELECT hostname, verification_token, verification_method, verified_at, last_checked_at FROM watched_domains WHERE id = $1 FOR UPDATE`, id).
			Scan(&host, &token, &method, &at, &last); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		verified = at != nil
		if last != nil && s.now().Sub(*last) < verifyGap {
			return ErrCheckTooSoon
		}
		// Record the attempt before the slow network check so parallel requests cannot all pass the gap check.
		_, err := tx.Exec(ctx, `UPDATE watched_domains SET last_checked_at = $2 WHERE id = $1`, id, s.now())
		return err
	})
	if err != nil {
		return nil, err
	}
	if !verified {
		var out watch.Outcome
		if method == watch.MethodHTTP {
			out = s.prober.ProofHTTP(ctx, host, token)
		} else {
			out = s.prober.ProofDNS(ctx, host, token)
		}
		if out != watch.Proven {
			return nil, ErrNotVerified
		}
		err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE watched_domains SET verified_at = $2, verify_failures = 0 WHERE id = $1 AND verified_at IS NULL`, id, s.now()); err != nil {
				return err
			}
			return audit(ctx, tx, p, "security.domain.verify", "domain/"+id.String())
		})
		if err != nil {
			return nil, err
		}
	}
	return s.GetDomain(ctx, p, id)
}

// GetDomain returns one domain.
func (s *Service) GetDomain(ctx context.Context, p *auth.Principal, id uuid.UUID) (*Domain, error) {
	if !p.Can(rbac.SecurityRead) {
		return nil, auth.ErrForbidden
	}
	var d *Domain
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) (err error) {
		d, err = getDomain(ctx, tx, id)
		return err
	})
	return d, err
}

// DeleteDomain stops watching a domain and deletes its history.
func (s *Service) DeleteDomain(ctx context.Context, p *auth.Principal, id uuid.UUID) error {
	if !p.Can(rbac.SecurityManage) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM watched_domains WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return audit(ctx, tx, p, "security.domain.delete", "domain/"+id.String())
	})
}

// SettingsInput changes per-domain options; nil fields are left alone.
type SettingsInput struct {
	DNSRecordTypes *[]string `json:"dns_record_types"`
	PortCheck      *bool     `json:"port_check"`
}

// UpdateDomain changes DNS record types and the opt-in port check. Both need the manage permission: the port
// check is an active scan of the owner's network and an admin must authorise it explicitly.
func (s *Service) UpdateDomain(ctx context.Context, p *auth.Principal, id uuid.UUID, in SettingsInput) (*Domain, error) {
	if !p.Can(rbac.SecurityManage) {
		return nil, auth.ErrForbidden
	}
	var types []string
	if in.DNSRecordTypes != nil {
		seen := map[string]bool{}
		for _, t := range *in.DNSRecordTypes {
			t = strings.ToUpper(strings.TrimSpace(t))
			if !watch.ValidRecordType(t) {
				return nil, invalid("unsupported DNS record type %q", t)
			}
			if !seen[t] {
				seen[t] = true
				types = append(types, t)
			}
		}
		if len(types) == 0 {
			return nil, invalid("watch at least one DNS record type")
		}
	}
	var out *Domain
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var verified bool
		if err := tx.QueryRow(ctx, `SELECT verified_at IS NOT NULL FROM watched_domains WHERE id = $1 FOR UPDATE`, id).Scan(&verified); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if types != nil {
			if _, err := tx.Exec(ctx, `UPDATE watched_domains SET dns_record_types = $2 WHERE id = $1`, id, types); err != nil {
				return err
			}
			if err := audit(ctx, tx, p, "security.domain.dns_types", "domain/"+id.String()); err != nil {
				return err
			}
		}
		_, actorID := actorOf(p)
		if in.PortCheck != nil {
			if *in.PortCheck {
				if !verified {
					return ErrNeedsVerified
				}
				_, err := tx.Exec(ctx, `UPDATE watched_domains SET port_scan_authorized_at = COALESCE(port_scan_authorized_at, $2), port_scan_authorized_by = COALESCE(port_scan_authorized_by, $3) WHERE id = $1`, id, s.now(), actorID)
				if err != nil {
					return err
				}
				if err := audit(ctx, tx, p, "security.domain.port_check_enable", "domain/"+id.String()); err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec(ctx, `UPDATE watched_domains SET port_scan_authorized_at = NULL, port_scan_authorized_by = NULL WHERE id = $1`, id); err != nil {
					return err
				}
				if err := audit(ctx, tx, p, "security.domain.port_check_disable", "domain/"+id.String()); err != nil {
					return err
				}
			}
		}
		var err error
		out, err = getDomain(ctx, tx, id)
		return err
	})
	return out, err
}

// ScanNow asks the scanner to run every check for a verified domain on its next pass. Limited to one request per
// ten minutes per domain so it cannot be used to hammer the owner's own server or ours.
func (s *Service) ScanNow(ctx context.Context, p *auth.Principal, id uuid.UUID) error {
	if !p.Can(rbac.SecurityWrite) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var verified bool
		var last *time.Time
		if err := tx.QueryRow(ctx, `SELECT verified_at IS NOT NULL, scan_requested_at FROM watched_domains WHERE id = $1 FOR UPDATE`, id).Scan(&verified, &last); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if !verified {
			return ErrNeedsVerified
		}
		if last != nil && s.now().Sub(*last) < scanGap {
			return ErrCheckTooSoon
		}
		if _, err := tx.Exec(ctx, `UPDATE watched_domains SET scan_requested_at = $2 WHERE id = $1`, id, s.now()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE watch_schedule SET next_run_at = LEAST(next_run_at, $2) WHERE domain_id = $1 AND check_name <> 'reverify'`, id, s.now()); err != nil {
			return err
		}
		return audit(ctx, tx, p, "security.domain.scan_now", "domain/"+id.String())
	})
}

// ---- watched paths -----------------------------------------------------------------------------

// WatchedURL is a path whose content is fingerprinted.
type WatchedURL struct {
	ID        uuid.UUID `json:"id"`
	Path      string    `json:"path"`
	Mode      string    `json:"mode"`
	CreatedAt time.Time `json:"created_at"`
}

// AddURL starts watching a path on a domain. Paths only: the host is always the verified domain.
func (s *Service) AddURL(ctx context.Context, p *auth.Principal, domainID uuid.UUID, path, mode string) (*WatchedURL, error) {
	if !p.Can(rbac.SecurityWrite) {
		return nil, auth.ErrForbidden
	}
	if mode == "" {
		mode = watch.ModeStatic
	}
	if mode != watch.ModeStatic && mode != watch.ModeDynamic {
		return nil, invalid("mode must be static or dynamic")
	}
	if !watch.ValidPath(path) {
		return nil, invalid("the path must start with / and contain no query string, fragment or dot segments")
	}
	var out WatchedURL
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM watched_domains WHERE id = $1 FOR UPDATE`, domainID).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM watched_urls WHERE domain_id = $1`, domainID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxURLsPerDomain {
			return invalid("at most %d watched paths per domain", MaxURLsPerDomain)
		}
		err := tx.QueryRow(ctx, `INSERT INTO watched_urls (tenant_id, domain_id, path, mode) VALUES ($1, $2, $3, $4) RETURNING id, path, mode, created_at`,
			p.TenantID, domainID, path, mode).Scan(&out.ID, &out.Path, &out.Mode, &out.CreatedAt)
		if err != nil {
			if pgCode(err) == "23505" {
				return invalid("that path is already watched")
			}
			return err
		}
		return audit(ctx, tx, p, "security.url.add", "domain/"+domainID.String())
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteURL stops watching a path.
func (s *Service) DeleteURL(ctx context.Context, p *auth.Principal, domainID, urlID uuid.UUID) error {
	if !p.Can(rbac.SecurityWrite) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM watched_urls WHERE id = $1 AND domain_id = $2`, urlID, domainID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return audit(ctx, tx, p, "security.url.delete", "domain/"+domainID.String())
	})
}
