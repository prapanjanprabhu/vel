package statuspages

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
	"github.com/vel-app/vel/pkg/safenet"
)

// Custom domains are proven with a DNS TXT record: _vel-verify.<hostname> = "vel-verify=<token>". The token is
// random per claim, so a claim made by someone else cannot be verified with your record and vice versa. Only a
// verified hostname is served, and only one team can hold a verified hostname at a time.

const (
	proofLabel = "_vel-verify."
	proofKey   = "vel-verify="

	// minCheckGap stops a client from using verification as a DNS query generator.
	minCheckGap = 10 * time.Second
	// RecheckAfter is how often verified domains are re-proved; losing the record for several checks in a row
	// revokes the domain, so a lapsed or transferred domain cannot keep serving a team's page.
	RecheckAfter = 24 * time.Hour
	// RecheckFailures is how many consecutive "record is gone" results revoke a domain.
	RecheckFailures = 3
	dnsTimeout      = 5 * time.Second
)

// TXTResolver looks up TXT records. *net.Resolver satisfies it.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// SystemResolver uses the host's resolver with a timeout.
type SystemResolver struct{}

// LookupTXT implements TXTResolver.
func (SystemResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	return net.DefaultResolver.LookupTXT(ctx, name)
}

// ProofName is the DNS name that must carry the proof.
func ProofName(hostname string) string { return proofLabel + hostname }

// ProofValue is the TXT value that proves a claim.
func ProofValue(token string) string { return proofKey + token }

// Outcome of one DNS proof check.
type Outcome int

const (
	// Proven: the record exists with the right value.
	Proven Outcome = iota
	// Missing: DNS answered definitively and the proof is not there (no record, no such name, wrong value).
	Missing
	// Unknown: DNS failed in a way that says nothing about the record (timeout, SERVFAIL).
	Unknown
)

// CheckProof looks for the claim's TXT value. Long TXT records may be split in chunks by the resolver; each
// returned string is compared whole, and so is their concatenation.
func CheckProof(ctx context.Context, r TXTResolver, hostname, token string) Outcome {
	records, err := r.LookupTXT(ctx, ProofName(hostname))
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return Missing
		}
		return Unknown
	}
	want := ProofValue(token)
	for _, rec := range records {
		if strings.TrimSpace(rec) == want {
			return Proven
		}
	}
	if strings.TrimSpace(strings.Join(records, "")) == want {
		return Proven
	}
	return Missing
}

// NormalizeHostname validates a custom domain: a plain, fully qualified, public-looking DNS name (IDNs become
// punycode). IP literals, single labels, internal suffixes and reserved hosts are refused.
func NormalizeHostname(raw string, reserved []string) (string, error) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	host, ip, err := safenet.ValidateHost(raw)
	if err != nil {
		var blocked *safenet.BlockedError
		if errors.As(err, &blocked) {
			return "", invalidDomain("that name is not allowed (%s)", blocked.Reason)
		}
		return "", invalidDomain("%s", strings.TrimPrefix(err.Error(), safenet.ErrInvalidTarget.Error()+": "))
	}
	if ip.IsValid() {
		return "", invalidDomain("use a domain name, not an IP address")
	}
	if strings.HasPrefix(host, "_") || strings.Contains(host, "..") {
		return "", invalidDomain("not a valid domain name")
	}
	for _, rh := range reserved {
		if host == rh || strings.HasSuffix(host, "."+rh) {
			return "", invalidDomain("that domain is reserved")
		}
	}
	return host, nil
}

func invalidDomain(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrDomainInvalid, fmt.Sprintf(format, a...))
}

func newToken() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// AddDomain claims a hostname for a page and returns the DNS proof to publish.
func (s *Service) AddDomain(ctx context.Context, p *auth.Principal, pageID uuid.UUID, hostname string) (*Domain, error) {
	if !p.Can(rbac.StatusPageWrite) {
		return nil, auth.ErrForbidden
	}
	host, err := NormalizeHostname(hostname, s.reserved)
	if err != nil {
		return nil, err
	}
	token, err := newToken()
	if err != nil {
		return nil, err
	}
	var out Domain
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM status_pages WHERE id = $1 FOR UPDATE`, pageID).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM custom_domains WHERE page_id = $1`, pageID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxDomainsPerPage {
			return invalid("a page can have at most %d custom domains", MaxDomainsPerPage)
		}
		id := uuid.Must(uuid.NewV7())
		if err := tx.QueryRow(ctx, `INSERT INTO custom_domains (id, tenant_id, page_id, hostname, verification_token, created_at) VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING id, hostname, verified_at, last_checked_at, created_at`, id, p.TenantID, pageID, host, token, s.now()).
			Scan(&out.ID, &out.Hostname, &out.VerifiedAt, &out.LastCheckedAt, &out.CreatedAt); err != nil {
			if pgCode(err) == "23505" {
				return invalidDomain("that domain is already added to this page")
			}
			return err
		}
		return audit(ctx, tx, p, "statuspage.domain.add", pageID)
	})
	if err != nil {
		return nil, err
	}
	out.Verification = &Verification{RecordType: "TXT", Name: ProofName(out.Hostname), Value: ProofValue(token)}
	return &out, nil
}

// VerifyDomain checks the DNS proof now. It is rate limited per domain.
func (s *Service) VerifyDomain(ctx context.Context, p *auth.Principal, pageID, domainID uuid.UUID) (*Domain, error) {
	if !p.Can(rbac.StatusPageWrite) {
		return nil, auth.ErrForbidden
	}
	var host, token string
	var verified bool
	var last *time.Time
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var at *time.Time
		if err := tx.QueryRow(ctx, `SELECT hostname, verification_token, verified_at, last_checked_at FROM custom_domains WHERE id = $1 AND page_id = $2 FOR UPDATE`, domainID, pageID).
			Scan(&host, &token, &at, &last); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		verified = at != nil
		if last != nil && s.now().Sub(*last) < minCheckGap {
			return ErrCheckTooSoon
		}
		// Record the attempt before the (slow) lookup so parallel requests cannot all pass the gap check.
		_, err := tx.Exec(ctx, `UPDATE custom_domains SET last_checked_at = $2 WHERE id = $1`, domainID, s.now())
		return err
	})
	if err != nil {
		return nil, err
	}
	if !verified {
		switch CheckProof(ctx, s.resolver, host, token) {
		case Proven:
			err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `UPDATE custom_domains SET verified_at = $2, verify_failures = 0 WHERE id = $1 AND verified_at IS NULL`, domainID, s.now()); err != nil {
					if pgCode(err) == "23505" {
						return ErrDomainTaken
					}
					return err
				}
				return audit(ctx, tx, p, "statuspage.domain.verify", pageID)
			})
			if err != nil {
				return nil, err
			}
		default:
			return nil, ErrNotVerified
		}
	}
	return s.domain(ctx, p, pageID, domainID)
}

func (s *Service) domain(ctx context.Context, p *auth.Principal, pageID, domainID uuid.UUID) (*Domain, error) {
	var found *Domain
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		ds, err := s.domains(ctx, tx, pageID)
		if err != nil {
			return err
		}
		for i := range ds {
			if ds[i].ID == domainID {
				found = &ds[i]
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, ErrNotFound
	}
	return found, nil
}

// DeleteDomain removes a custom domain; it stops being served immediately.
func (s *Service) DeleteDomain(ctx context.Context, p *auth.Principal, pageID, domainID uuid.UUID) error {
	if !p.Can(rbac.StatusPageWrite) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM custom_domains WHERE id = $1 AND page_id = $2`, domainID, pageID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return audit(ctx, tx, p, "statuspage.domain.delete", pageID)
	})
}

// Rechecker re-proves verified domains in the background (system role).
type Rechecker struct {
	pool     *pgxpool.Pool
	resolver TXTResolver
	log      *slog.Logger
	now      func() time.Time
}

// NewRechecker creates a Rechecker. pool must connect as the system role.
func NewRechecker(pool *pgxpool.Pool, resolver TXTResolver, log *slog.Logger) *Rechecker {
	if resolver == nil {
		resolver = SystemResolver{}
	}
	return &Rechecker{pool: pool, resolver: resolver, log: log, now: time.Now}
}

// SetClock replaces the time source (tests).
func (r *Rechecker) SetClock(now func() time.Time) { r.now = now }

// Run re-proves up to `batch` verified domains that are due and returns how many were revoked.
func (r *Rechecker) Run(ctx context.Context, batch int) (checked, revoked int, err error) {
	type due struct {
		id          uuid.UUID
		host, token string
	}
	var work []due
	now := r.now()
	rows, err := r.pool.Query(ctx, `SELECT id, hostname, verification_token FROM custom_domains
		WHERE verified_at IS NOT NULL AND (last_checked_at IS NULL OR last_checked_at < $1)
		ORDER BY last_checked_at NULLS FIRST LIMIT $2`, now.Add(-RecheckAfter), batch)
	if err != nil {
		return 0, 0, err
	}
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.host, &d.token); err != nil {
			rows.Close()
			return 0, 0, err
		}
		work = append(work, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	for _, d := range work {
		out := CheckProof(ctx, r.resolver, d.host, d.token)
		checked++
		switch out {
		case Proven:
			_, err = r.pool.Exec(ctx, `UPDATE custom_domains SET last_checked_at = $2, verify_failures = 0 WHERE id = $1`, d.id, now)
		case Unknown: // a DNS hiccup says nothing about ownership: try again next round
			_, err = r.pool.Exec(ctx, `UPDATE custom_domains SET last_checked_at = $2 WHERE id = $1`, d.id, now)
		case Missing:
			var failures int
			if err = r.pool.QueryRow(ctx, `UPDATE custom_domains SET last_checked_at = $2, verify_failures = verify_failures + 1,
				verified_at = CASE WHEN verify_failures + 1 >= $3 THEN NULL ELSE verified_at END
				WHERE id = $1 RETURNING verify_failures`, d.id, now, RecheckFailures).Scan(&failures); err == nil && failures >= RecheckFailures {
				revoked++
				r.log.Warn("custom domain revoked: ownership proof is gone", "hostname", d.host)
			}
		}
		if err != nil {
			return checked, revoked, err
		}
	}
	return checked, revoked, nil
}
