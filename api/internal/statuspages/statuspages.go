// Package statuspages is the tenant-facing management API for public status pages: pages, the components they
// show, hand-written public incident updates and custom domains (with DNS proof of ownership).
//
// What a visitor sees is rendered by the separate read-only statuspage service (role vel_statuspage). This package
// only decides what becomes public, and nothing becomes public by accident:
//   - a page shows only the monitors listed as its components, under display names chosen here;
//   - incident text is never copied from the internal incident: only updates a person writes for a page are shown;
//   - a custom domain serves nothing until its DNS TXT proof is verified.
package statuspages

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
)

// Limits. They bound what one team can make the public service render and cache.
const (
	MaxPages          = 5
	MaxComponents     = 50
	MaxDomainsPerPage = 3
	MaxUpdateBody     = 5000
	maxListed         = 200
)

// Errors.
var (
	ErrNotFound      = errors.New("status page not found")
	ErrInvalid       = errors.New("invalid status page")
	ErrSlugTaken     = errors.New("that address is already taken")
	ErrDomainTaken   = errors.New("that domain is already verified by another team")
	ErrNotVerified   = errors.New("domain ownership could not be verified yet")
	ErrCheckTooSoon  = errors.New("verification was checked a moment ago")
	ErrDomainInvalid = errors.New("invalid domain")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

var slugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$`)

// reservedSlugs would collide with the service's own paths or look official.
var reservedSlugs = map[string]bool{
	"admin": true, "api": true, "app": true, "assets": true, "favicon": true, "healthz": true, "hb": true, "internal": true,
	"login": true, "readyz": true, "robots": true, "static": true, "status": true, "tls": true, "v1": true, "vel": true, "www": true,
}

// PublicStatuses are the incident update stages shown to visitors.
var PublicStatuses = map[string]bool{"investigating": true, "identified": true, "monitoring": true, "resolved": true}

// Component is one monitor shown on a page.
type Component struct {
	ID          uuid.UUID `json:"id"`
	MonitorID   uuid.UUID `json:"monitor_id"`
	DisplayName string    `json:"display_name"`
	Position    int       `json:"position"`
}

// Verification tells the owner which DNS record proves control of a domain.
type Verification struct {
	RecordType string `json:"record_type"`
	Name       string `json:"name"`
	Value      string `json:"value"`
}

// Domain is a custom hostname for a page.
type Domain struct {
	ID            uuid.UUID     `json:"id"`
	Hostname      string        `json:"hostname"`
	Verified      bool          `json:"verified"`
	VerifiedAt    *time.Time    `json:"verified_at"`
	LastCheckedAt *time.Time    `json:"last_checked_at"`
	CreatedAt     time.Time     `json:"created_at"`
	Verification  *Verification `json:"verification,omitempty"`
}

// Page is the API representation.
type Page struct {
	ID         uuid.UUID   `json:"id"`
	Slug       string      `json:"slug"`
	Title      string      `json:"title"`
	IsPublic   bool        `json:"is_public"`
	CreatedAt  time.Time   `json:"created_at"`
	Components []Component `json:"components"`
	Domains    []Domain    `json:"domains"`
}

// ComponentInput selects a monitor and the name visitors see.
type ComponentInput struct {
	MonitorID   uuid.UUID `json:"monitor_id"`
	DisplayName string    `json:"display_name"`
}

// Input creates or replaces a page. Slug is required on create and immutable afterwards (URLs must not break).
type Input struct {
	Slug       string           `json:"slug"`
	Title      string           `json:"title"`
	IsPublic   *bool            `json:"is_public"`
	Components []ComponentInput `json:"components"`
}

// PublicUpdate is a statement shown to visitors about an incident.
type PublicUpdate struct {
	ID          uuid.UUID  `json:"id"`
	IncidentID  uuid.UUID  `json:"incident_id"`
	PageID      uuid.UUID  `json:"page_id"`
	Status      string     `json:"status"`
	Headline    string     `json:"headline"`
	Body        string     `json:"body"`
	PublishedAt time.Time  `json:"published_at"`
	PublishedBy *uuid.UUID `json:"published_by"`
}

// UpdateInput publishes an update.
//
// Headline is what visitors see as the incident title. It is written for the public (internal incident titles are
// never shown) and is required for the first update about an incident on a page; later updates inherit the
// previous headline unless a new one is given.
type UpdateInput struct {
	Status   string `json:"status"`
	Headline string `json:"headline"`
	Body     string `json:"body"`
}

// Service manages pages for one tenant at a time.
type Service struct {
	pool     *pgxpool.Pool
	now      func() time.Time
	resolver TXTResolver
	reserved []string
}

// NewService creates a Service on the tenant-scoped pool.
func NewService(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool, now: time.Now, resolver: SystemResolver{}}
}

// SetClock replaces the time source (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// SetResolver replaces the DNS resolver used to check ownership proofs (tests).
func (s *Service) SetResolver(r TXTResolver) { s.resolver = r }

// SetReservedHosts lists hostnames (and everything under them) that can never become custom domains, such as the
// app and the shared status host.
func (s *Service) SetReservedHosts(hosts ...string) {
	s.reserved = nil
	for _, h := range hosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			s.reserved = append(s.reserved, h)
		}
	}
}

func cleanText(s string, max int, allowNewlines bool) (string, bool) {
	s = strings.TrimSpace(s)
	if n := len([]rune(s)); n < 1 || n > max {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) && (!allowNewlines || (r != '\n' && r != '\r' && r != '\t')) {
			return "", false
		}
	}
	return s, true
}

func (s *Service) validate(in Input, creating bool) (Input, error) {
	if creating {
		in.Slug = strings.ToLower(strings.TrimSpace(in.Slug))
		if !slugRE.MatchString(in.Slug) {
			return in, invalid("slug must be 3-40 characters: lower-case letters, digits and hyphens, not starting or ending with a hyphen")
		}
		if reservedSlugs[in.Slug] || strings.Contains(in.Slug, "--") {
			return in, invalid("that slug is reserved")
		}
	}
	title, ok := cleanText(in.Title, 200, false)
	if !ok {
		return in, invalid("title must be 1-200 printable characters")
	}
	in.Title = title
	if len(in.Components) > MaxComponents {
		return in, invalid("a page can show at most %d components", MaxComponents)
	}
	seen := map[uuid.UUID]bool{}
	for i, c := range in.Components {
		name, ok := cleanText(c.DisplayName, 200, false)
		if !ok {
			return in, invalid("component %d: display name must be 1-200 printable characters", i+1)
		}
		in.Components[i].DisplayName = name
		if seen[c.MonitorID] {
			return in, invalid("component %d: the same monitor is listed twice", i+1)
		}
		seen[c.MonitorID] = true
	}
	return in, nil
}

func audit(ctx context.Context, tx pgx.Tx, p *auth.Principal, action string, id uuid.UUID) error {
	kind, actor := "user", p.UserID.String()
	if p.Kind == "apikey" {
		kind, actor = "api_key", p.KeyID.String()
	}
	_, err := tx.Exec(ctx, `SELECT audit_append($1, $2, $3, $4, $5, NULL)`, p.TenantID, kind, actor, action, "statuspage/"+id.String())
	return err
}

func pgCode(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func (s *Service) fetch(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*Page, error) {
	var pg Page
	err := tx.QueryRow(ctx, `SELECT id, slug, title, is_public, created_at FROM status_pages WHERE id = $1`, id).
		Scan(&pg.ID, &pg.Slug, &pg.Title, &pg.IsPublic, &pg.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	pg.Components = []Component{}
	rows, err := tx.Query(ctx, `SELECT id, monitor_id, display_name, position FROM status_page_components WHERE page_id = $1 ORDER BY position, id`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c Component
		if err := rows.Scan(&c.ID, &c.MonitorID, &c.DisplayName, &c.Position); err != nil {
			rows.Close()
			return nil, err
		}
		pg.Components = append(pg.Components, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	pg.Domains, err = s.domains(ctx, tx, id)
	return &pg, err
}

func (s *Service) domains(ctx context.Context, tx pgx.Tx, pageID uuid.UUID) ([]Domain, error) {
	rows, err := tx.Query(ctx, `SELECT id, hostname, verification_token, verified_at, last_checked_at, created_at FROM custom_domains WHERE page_id = $1 ORDER BY created_at, id`, pageID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Domain{}
	for rows.Next() {
		var d Domain
		var token string
		if err := rows.Scan(&d.ID, &d.Hostname, &token, &d.VerifiedAt, &d.LastCheckedAt, &d.CreatedAt); err != nil {
			return nil, err
		}
		d.Verified = d.VerifiedAt != nil
		if !d.Verified {
			d.Verification = &Verification{RecordType: "TXT", Name: ProofName(d.Hostname), Value: ProofValue(token)}
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func insertComponents(ctx context.Context, tx pgx.Tx, tenantID, pageID uuid.UUID, comps []ComponentInput) error {
	for i, c := range comps {
		if _, err := tx.Exec(ctx, `INSERT INTO status_page_components (tenant_id, page_id, monitor_id, display_name, position) VALUES ($1, $2, $3, $4, $5)`,
			tenantID, pageID, c.MonitorID, c.DisplayName, i); err != nil {
			if pgCode(err) == "23503" {
				return invalid("component %d: monitor does not exist in this team", i+1)
			}
			return err
		}
	}
	return nil
}

// Create stores a page.
func (s *Service) Create(ctx context.Context, p *auth.Principal, in Input) (*Page, error) {
	if !p.Can(rbac.StatusPageWrite) {
		return nil, auth.ErrForbidden
	}
	in, err := s.validate(in, true)
	if err != nil {
		return nil, err
	}
	public := true
	if in.IsPublic != nil {
		public = *in.IsPublic
	}
	var out *Page
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, p.TenantID); err != nil {
			return err
		}
		var n, limit int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM status_pages`).Scan(&n); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT COALESCE((p.limits->>'status_pages')::int, 0) FROM tenants t JOIN plans p ON p.id = t.plan_id WHERE t.id = $1`, p.TenantID).Scan(&limit); err != nil {
			return err
		}
		if n >= min(limit, MaxPages) {
			return invalid("your plan allows %d status page(s)", min(limit, MaxPages))
		}
		id := uuid.Must(uuid.NewV7())
		if _, err := tx.Exec(ctx, `INSERT INTO status_pages (id, tenant_id, slug, title, is_public) VALUES ($1, $2, $3, $4, $5)`, id, p.TenantID, in.Slug, in.Title, public); err != nil {
			if pgCode(err) == "23505" {
				return ErrSlugTaken
			}
			return err
		}
		if err := insertComponents(ctx, tx, p.TenantID, id, in.Components); err != nil {
			return err
		}
		if err := audit(ctx, tx, p, "statuspage.create", id); err != nil {
			return err
		}
		out, err = s.fetch(ctx, tx, id)
		return err
	})
	return out, err
}

// Replace updates title, visibility and components. The slug cannot change.
func (s *Service) Replace(ctx context.Context, p *auth.Principal, id uuid.UUID, in Input) (*Page, error) {
	if !p.Can(rbac.StatusPageWrite) {
		return nil, auth.ErrForbidden
	}
	in, err := s.validate(in, false)
	if err != nil {
		return nil, err
	}
	var out *Page
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var slug string
		var public bool
		if err := tx.QueryRow(ctx, `SELECT slug, is_public FROM status_pages WHERE id = $1 FOR UPDATE`, id).Scan(&slug, &public); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if in.Slug != "" && !strings.EqualFold(in.Slug, slug) {
			return invalid("the slug cannot be changed; create a new page instead")
		}
		if in.IsPublic != nil {
			public = *in.IsPublic
		}
		if _, err := tx.Exec(ctx, `UPDATE status_pages SET title = $2, is_public = $3 WHERE id = $1`, id, in.Title, public); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM status_page_components WHERE page_id = $1`, id); err != nil {
			return err
		}
		if err := insertComponents(ctx, tx, p.TenantID, id, in.Components); err != nil {
			return err
		}
		if err := audit(ctx, tx, p, "statuspage.update", id); err != nil {
			return err
		}
		out, err = s.fetch(ctx, tx, id)
		return err
	})
	return out, err
}

// Get returns one page.
func (s *Service) Get(ctx context.Context, p *auth.Principal, id uuid.UUID) (*Page, error) {
	if !p.Can(rbac.StatusPageRead) {
		return nil, auth.ErrForbidden
	}
	var pg *Page
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) (err error) {
		pg, err = s.fetch(ctx, tx, id)
		return err
	})
	return pg, err
}

// List returns all pages of the team.
func (s *Service) List(ctx context.Context, p *auth.Principal) ([]Page, error) {
	if !p.Can(rbac.StatusPageRead) {
		return nil, auth.ErrForbidden
	}
	out := []Page{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM status_pages ORDER BY created_at, id LIMIT $1`, MaxPages)
		if err != nil {
			return err
		}
		var ids []uuid.UUID
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			pg, err := s.fetch(ctx, tx, id)
			if err != nil {
				return err
			}
			out = append(out, *pg)
		}
		return nil
	})
	return out, err
}

// Delete removes a page with its components, domains and public updates.
func (s *Service) Delete(ctx context.Context, p *auth.Principal, id uuid.UUID) error {
	if !p.Can(rbac.StatusPageWrite) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM status_pages WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return audit(ctx, tx, p, "statuspage.delete", id)
	})
}

// Publish adds a public update about an incident to a page. Updates are append-only: a correction is a new update.
func (s *Service) Publish(ctx context.Context, p *auth.Principal, pageID, incidentID uuid.UUID, in UpdateInput) (*PublicUpdate, error) {
	if !p.Can(rbac.StatusPageWrite) {
		return nil, auth.ErrForbidden
	}
	if !PublicStatuses[in.Status] {
		return nil, invalid("status must be investigating, identified, monitoring or resolved")
	}
	body, ok := cleanText(in.Body, MaxUpdateBody, true)
	if !ok {
		return nil, invalid("body must be 1-%d characters of plain text", MaxUpdateBody)
	}
	headline := strings.TrimSpace(in.Headline)
	if headline != "" {
		var ok bool
		if headline, ok = cleanText(headline, 200, false); !ok {
			return nil, invalid("headline must be 1-200 printable characters")
		}
	}
	var out PublicUpdate
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM status_pages WHERE id = $1`, pageID).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT 1 FROM incidents WHERE id = $1`, incidentID).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if headline == "" {
			err := tx.QueryRow(ctx, `SELECT headline FROM incident_public_updates WHERE page_id = $1 AND incident_id = $2 ORDER BY published_at DESC, id DESC LIMIT 1`, pageID, incidentID).Scan(&headline)
			if errors.Is(err, pgx.ErrNoRows) {
				return invalid("headline is required for the first public update about an incident")
			}
			if err != nil {
				return err
			}
		}
		var by any
		if p.Kind == "session" {
			by = p.UserID
		}
		id := uuid.Must(uuid.NewV7())
		if err := tx.QueryRow(ctx, `INSERT INTO incident_public_updates (id, tenant_id, incident_id, page_id, status, headline, body, published_at, published_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id, incident_id, page_id, status, headline, body, published_at, published_by`,
			id, p.TenantID, incidentID, pageID, in.Status, headline, body, s.now(), by).
			Scan(&out.ID, &out.IncidentID, &out.PageID, &out.Status, &out.Headline, &out.Body, &out.PublishedAt, &out.PublishedBy); err != nil {
			return err
		}
		return audit(ctx, tx, p, "statuspage.update.publish", pageID)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Updates lists public updates for a page, newest first, optionally for one incident.
func (s *Service) Updates(ctx context.Context, p *auth.Principal, pageID uuid.UUID, incidentID *uuid.UUID) ([]PublicUpdate, error) {
	if !p.Can(rbac.StatusPageRead) {
		return nil, auth.ErrForbidden
	}
	out := []PublicUpdate{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM status_pages WHERE id = $1`, pageID).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, incident_id, page_id, status, headline, body, published_at, published_by FROM incident_public_updates
			WHERE page_id = $1 AND ($2::uuid IS NULL OR incident_id = $2) ORDER BY published_at DESC, id DESC LIMIT $3`, pageID, incidentID, maxListed)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u PublicUpdate
			if err := rows.Scan(&u.ID, &u.IncidentID, &u.PageID, &u.Status, &u.Headline, &u.Body, &u.PublishedAt, &u.PublishedBy); err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}
