// Package synthetic stores browser checks, queues their runs for isolated runners and records the results
// (ADR-0026). A check belongs to a verified watched domain and can only visit that host. Test-account values are
// envelope-encrypted; only the system role decrypts them, and only to hand them to a runner over mTLS.
package synthetic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/envelope"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
	"github.com/vel-app/vel/pkg/synthetic"
)

// Errors mapped to HTTP statuses by the handler.
var (
	ErrInvalid  = errors.New("invalid request")
	ErrNotFound = errors.New("not found")
	ErrLimit    = errors.New("plan limit reached")
	ErrTooSoon  = errors.New("requested too recently")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// runNowGap limits manual runs per check.
const runNowGap = time.Minute

// Service is the tenant-facing API (API database role).
type Service struct {
	pool *pgxpool.Pool
	keys *envelope.Keyring
	now  func() time.Time
}

// NewService creates a Service. pool must connect as the API role.
func NewService(pool *pgxpool.Pool, keys *envelope.Keyring) *Service {
	return &Service{pool: pool, keys: keys, now: time.Now}
}

// SetClock replaces the time source (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

func actorOf(p *auth.Principal) (string, string) {
	if p.Kind == "apikey" {
		return "api_key", p.KeyID.String()
	}
	return "user", p.UserID.String()
}

func audit(ctx context.Context, tx pgx.Tx, p *auth.Principal, action string, id uuid.UUID) error {
	kind, actor := actorOf(p)
	_, err := tx.Exec(ctx, `SELECT audit_append($1, $2, $3, $4, $5, NULL)`, p.TenantID, kind, actor, action, "synthetic/"+id.String())
	return err
}

func aad(tenantID, rowID uuid.UUID) []byte {
	return []byte(fmt.Sprintf("vel/v1|synthetic_variables|value_enc|%s|%s", tenantID, rowID))
}

// loadDEK returns the tenant's data key, creating it on first use.
func loadDEK(ctx context.Context, tx pgx.Tx, keys *envelope.Keyring, tenantID uuid.UUID) (*envelope.DEK, string, error) {
	var wrapped []byte
	if err := tx.QueryRow(ctx, `SELECT dek_wrapped FROM tenants WHERE id = $1`, tenantID).Scan(&wrapped); err != nil {
		return nil, "", err
	}
	if len(wrapped) == 0 {
		dek, w, err := keys.NewDEK(tenantID.String())
		if err != nil {
			return nil, "", err
		}
		tag, err := tx.Exec(ctx, `UPDATE tenants SET dek_wrapped = $2 WHERE id = $1 AND dek_wrapped IS NULL`, tenantID, w)
		if err != nil {
			return nil, "", err
		}
		if tag.RowsAffected() == 0 {
			return loadDEK(ctx, tx, keys, tenantID)
		}
		id, _ := envelope.KeyIDOf(w)
		return dek, id, nil
	}
	dek, err := keys.UnwrapDEK(tenantID.String(), wrapped)
	if err != nil {
		return nil, "", errors.New("synthetic: tenant data key cannot be unwrapped")
	}
	id, _ := envelope.KeyIDOf(wrapped)
	return dek, id, nil
}

// ---- checks ----------------------------------------------------------------------------------------

// VarInfo describes a variable without revealing its value.
type VarInfo struct {
	Name     string `json:"name"`
	IsSecret bool   `json:"is_secret"`
}

// Check is a browser check.
type Check struct {
	ID         uuid.UUID       `json:"id"`
	Name       string          `json:"name"`
	DomainID   uuid.UUID       `json:"domain_id"`
	Hostname   string          `json:"hostname"`
	Definition json.RawMessage `json:"definition"`
	IntervalS  int             `json:"interval_s"`
	TimeoutS   int             `json:"timeout_s"`
	Regions    []string        `json:"regions"`
	Paused     bool            `json:"paused"`
	NextRunAt  time.Time       `json:"next_run_at"`
	LastRunAt  *time.Time      `json:"last_run_at"`
	LastOK     *bool           `json:"last_ok"`
	Variables  []VarInfo       `json:"variables"`
	CreatedAt  time.Time       `json:"created_at"`
}

// Input creates or replaces a check.
type Input struct {
	Name       string          `json:"name"`
	DomainID   uuid.UUID       `json:"domain_id"`
	Definition json.RawMessage `json:"definition"`
	IntervalS  int             `json:"interval_s"`
	TimeoutS   int             `json:"timeout_s"`
	Regions    []string        `json:"regions"`
	Paused     *bool           `json:"paused"`
}

const checkCols = `c.id, c.name, c.domain_id, d.hostname, c.steps, c.interval_s, c.timeout_s, c.regions, c.paused, c.next_run_at, c.last_run_at, c.last_ok, c.created_at`

func scanCheck(row pgx.Row) (*Check, error) {
	var c Check
	if err := row.Scan(&c.ID, &c.Name, &c.DomainID, &c.Hostname, &c.Definition, &c.IntervalS, &c.TimeoutS, &c.Regions, &c.Paused, &c.NextRunAt, &c.LastRunAt, &c.LastOK, &c.CreatedAt); err != nil {
		return nil, err
	}
	c.Variables = []VarInfo{}
	return &c, nil
}

func (s *Service) loadVars(ctx context.Context, tx pgx.Tx, c *Check) error {
	rows, err := tx.Query(ctx, `SELECT name, is_secret FROM synthetic_variables WHERE check_id = $1 ORDER BY name`, c.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v VarInfo
		if err := rows.Scan(&v.Name, &v.IsSecret); err != nil {
			return err
		}
		c.Variables = append(c.Variables, v)
	}
	return rows.Err()
}

func (in *Input) normalise(known []string) (*synthetic.Spec, error) {
	in.Name = strings.TrimSpace(in.Name)
	if n := len([]rune(in.Name)); n < 1 || n > 200 {
		return nil, invalid("give the check a name of 1 to 200 characters")
	}
	spec, err := synthetic.Parse(in.Definition)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, strings.TrimPrefix(err.Error(), synthetic.ErrInvalid.Error()+": "))
	}
	if in.IntervalS == 0 {
		in.IntervalS = 900
	}
	if in.TimeoutS == 0 {
		in.TimeoutS = 60
	}
	if in.IntervalS < 300 || in.IntervalS > 86400 {
		return nil, invalid("the interval must be 300 to 86400 seconds")
	}
	if in.TimeoutS < 10 || in.TimeoutS > 120 {
		return nil, invalid("the time limit must be 10 to 120 seconds")
	}
	if len(in.Regions) == 0 {
		in.Regions = []string{"eu"}
	}
	seen := map[string]bool{}
	for _, r := range in.Regions {
		if seen[r] {
			return nil, invalid("region %q is listed twice", r)
		}
		seen[r] = true
		ok := false
		for _, k := range known {
			ok = ok || k == r
		}
		if !ok {
			return nil, invalid("unknown region %q", r)
		}
	}
	return spec, nil
}

func regionIDs(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM regions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func verifiedDomain(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	var verified bool
	if err := tx.QueryRow(ctx, `SELECT verified_at IS NOT NULL FROM watched_domains WHERE id = $1`, id).Scan(&verified); errors.Is(err, pgx.ErrNoRows) {
		return invalid("unknown domain")
	} else if err != nil {
		return err
	}
	if !verified {
		return invalid("the domain must be verified first (Security page)")
	}
	return nil
}

// Create stores a check. The domain must be verified; the plan's check limit applies.
func (s *Service) Create(ctx context.Context, p *auth.Principal, in Input) (*Check, error) {
	if !p.Can(rbac.SecurityWrite) {
		return nil, auth.ErrForbidden
	}
	var out *Check
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		regions, err := regionIDs(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := in.normalise(regions); err != nil {
			return err
		}
		if err := verifiedDomain(ctx, tx, in.DomainID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, p.TenantID); err != nil {
			return err
		}
		var limit, n int
		if err := tx.QueryRow(ctx, `SELECT COALESCE((p.limits->>'synthetic_checks')::int, 0) FROM tenants t JOIN plans p ON p.id = t.plan_id WHERE t.id = $1`, p.TenantID).Scan(&limit); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM synthetic_checks`).Scan(&n); err != nil {
			return err
		}
		if n >= limit {
			return fmt.Errorf("%w: your plan allows %d browser check(s)", ErrLimit, limit)
		}
		id := uuid.Must(uuid.NewV7())
		paused := in.Paused != nil && *in.Paused
		if _, err := tx.Exec(ctx, `INSERT INTO synthetic_checks (id, tenant_id, domain_id, name, steps, interval_s, timeout_s, regions, paused, next_run_at, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10, $10)`,
			id, p.TenantID, in.DomainID, in.Name, in.Definition, in.IntervalS, in.TimeoutS, in.Regions, paused, s.now()); err != nil {
			return err
		}
		if err := audit(ctx, tx, p, "synthetic.check.create", id); err != nil {
			return err
		}
		out, err = scanCheck(tx.QueryRow(ctx, `SELECT `+checkCols+` FROM synthetic_checks c JOIN watched_domains d ON d.id = c.domain_id AND d.tenant_id = c.tenant_id WHERE c.id = $1`, id))
		return err
	})
	return out, err
}

// List returns the team's checks.
func (s *Service) List(ctx context.Context, p *auth.Principal) ([]Check, error) {
	if !p.Can(rbac.SecurityRead) {
		return nil, auth.ErrForbidden
	}
	out := []Check{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+checkCols+` FROM synthetic_checks c JOIN watched_domains d ON d.id = c.domain_id AND d.tenant_id = c.tenant_id ORDER BY c.name`)
		if err != nil {
			return err
		}
		for rows.Next() {
			c, err := scanCheck(rows)
			if err != nil {
				rows.Close()
				return err
			}
			out = append(out, *c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for i := range out {
			if err := s.loadVars(ctx, tx, &out[i]); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

func getCheck(ctx context.Context, s *Service, tx pgx.Tx, id uuid.UUID) (*Check, error) {
	c, err := scanCheck(tx.QueryRow(ctx, `SELECT `+checkCols+` FROM synthetic_checks c JOIN watched_domains d ON d.id = c.domain_id AND d.tenant_id = c.tenant_id WHERE c.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return c, s.loadVars(ctx, tx, c)
}

// Get returns one check.
func (s *Service) Get(ctx context.Context, p *auth.Principal, id uuid.UUID) (*Check, error) {
	if !p.Can(rbac.SecurityRead) {
		return nil, auth.ErrForbidden
	}
	var c *Check
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) (err error) {
		c, err = getCheck(ctx, s, tx, id)
		return err
	})
	return c, err
}

// Replace changes a check. The domain cannot be changed: delete and recreate to move a check.
func (s *Service) Replace(ctx context.Context, p *auth.Principal, id uuid.UUID, in Input) (*Check, error) {
	if !p.Can(rbac.SecurityWrite) {
		return nil, auth.ErrForbidden
	}
	var out *Check
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		regions, err := regionIDs(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := in.normalise(regions); err != nil {
			return err
		}
		var domain uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT domain_id FROM synthetic_checks WHERE id = $1 FOR UPDATE`, id).Scan(&domain); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if in.DomainID != uuid.Nil && in.DomainID != domain {
			return invalid("the domain of a check cannot be changed")
		}
		paused := in.Paused != nil && *in.Paused
		if _, err := tx.Exec(ctx, `UPDATE synthetic_checks SET name = $2, steps = $3, interval_s = $4, timeout_s = $5, regions = $6, paused = $7, updated_at = $8 WHERE id = $1`,
			id, in.Name, in.Definition, in.IntervalS, in.TimeoutS, in.Regions, paused, s.now()); err != nil {
			return err
		}
		if err := audit(ctx, tx, p, "synthetic.check.update", id); err != nil {
			return err
		}
		out, err = getCheck(ctx, s, tx, id)
		return err
	})
	return out, err
}

// Delete removes a check, its variables, queue entries and run history.
func (s *Service) Delete(ctx context.Context, p *auth.Principal, id uuid.UUID) error {
	if !p.Can(rbac.SecurityWrite) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM synthetic_checks WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return audit(ctx, tx, p, "synthetic.check.delete", id)
	})
}

// RunNow schedules an immediate run (once per minute per check).
func (s *Service) RunNow(ctx context.Context, p *auth.Principal, id uuid.UUID) error {
	if !p.Can(rbac.SecurityWrite) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var asked *time.Time
		if err := tx.QueryRow(ctx, `SELECT run_requested_at FROM synthetic_checks WHERE id = $1 FOR UPDATE`, id).Scan(&asked); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if asked != nil && s.now().Sub(*asked) < runNowGap {
			return ErrTooSoon
		}
		if _, err := tx.Exec(ctx, `UPDATE synthetic_checks SET next_run_at = $2, run_requested_at = $2 WHERE id = $1`, id, s.now()); err != nil {
			return err
		}
		return audit(ctx, tx, p, "synthetic.check.run_now", id)
	})
}

// ---- variables -----------------------------------------------------------------------------------------

// SetVariable stores (or replaces) an encrypted test-account value. Admins only: these are credentials.
func (s *Service) SetVariable(ctx context.Context, p *auth.Principal, checkID uuid.UUID, name, value string, secret bool) (*VarInfo, error) {
	if !p.Can(rbac.SecurityManage) {
		return nil, auth.ErrForbidden
	}
	if !synthetic.ValidVariableName(name) {
		return nil, invalid("a variable name is upper-case letters, digits and underscores, like TEST_PASSWORD")
	}
	if len(value) < 3 || len(value) > synthetic.MaxVariableBytes {
		return nil, invalid("a value must be 3 to %d bytes", synthetic.MaxVariableBytes)
	}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM synthetic_checks WHERE id = $1 FOR UPDATE`, checkID).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		var existing uuid.UUID
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM synthetic_variables WHERE check_id = $1 AND name <> $2`, checkID, name).Scan(&count); err != nil {
			return err
		}
		if count >= synthetic.MaxVariables {
			return invalid("at most %d variables per check", synthetic.MaxVariables)
		}
		id := uuid.Must(uuid.NewV7())
		err := tx.QueryRow(ctx, `SELECT id FROM synthetic_variables WHERE check_id = $1 AND name = $2`, checkID, name).Scan(&existing)
		if err == nil {
			id = existing // the ciphertext is bound to the row id, so a replacement keeps it
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		dek, keyID, err := loadDEK(ctx, tx, s.keys, p.TenantID)
		if err != nil {
			return err
		}
		blob, err := dek.Seal([]byte(value), aad(p.TenantID, id))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO synthetic_variables (id, tenant_id, check_id, name, value_enc, key_id, is_secret) VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (check_id, name) DO UPDATE SET value_enc = EXCLUDED.value_enc, key_id = EXCLUDED.key_id, is_secret = EXCLUDED.is_secret`,
			id, p.TenantID, checkID, name, blob, keyID, secret); err != nil {
			return err
		}
		return audit(ctx, tx, p, "synthetic.variable.set", checkID)
	})
	if err != nil {
		return nil, err
	}
	return &VarInfo{Name: name, IsSecret: secret}, nil
}

// DeleteVariable removes a variable.
func (s *Service) DeleteVariable(ctx context.Context, p *auth.Principal, checkID uuid.UUID, name string) error {
	if !p.Can(rbac.SecurityManage) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM synthetic_variables WHERE check_id = $1 AND name = $2`, checkID, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return audit(ctx, tx, p, "synthetic.variable.delete", checkID)
	})
}

// ---- runs ----------------------------------------------------------------------------------------------

// Run is one recorded execution.
type Run struct {
	ID            uuid.UUID       `json:"id"`
	Region        string          `json:"region"`
	StartedAt     time.Time       `json:"started_at"`
	OK            bool            `json:"ok"`
	DurationMS    *int            `json:"duration_ms"`
	TTFBMS        *int            `json:"ttfb_ms"`
	LCPMS         *int            `json:"lcp_ms"`
	CLS           *float32        `json:"cls"`
	FailedStep    *int            `json:"failed_step"`
	Error         *string         `json:"error"`
	Steps         json.RawMessage `json:"steps"`
	HasScreenshot bool            `json:"has_screenshot"`
}

// Runs returns recent runs of a check, newest first.
func (s *Service) Runs(ctx context.Context, p *auth.Principal, checkID uuid.UUID, limit int) ([]Run, error) {
	if !p.Can(rbac.SecurityRead) {
		return nil, auth.ErrForbidden
	}
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	out := []Run{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM synthetic_checks WHERE id = $1`, checkID).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT r.id, r.region, r.started_at, r.ok, r.duration_ms, r.ttfb_ms, r.lcp_ms, r.cls, r.failed_step, r.error, r.steps,
				EXISTS (SELECT 1 FROM synthetic_screenshots sc WHERE sc.run_id = r.id)
			FROM synthetic_runs r WHERE r.check_id = $1 ORDER BY r.started_at DESC LIMIT $2`, checkID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Run
			if err := rows.Scan(&r.ID, &r.Region, &r.StartedAt, &r.OK, &r.DurationMS, &r.TTFBMS, &r.LCPMS, &r.CLS, &r.FailedStep, &r.Error, &r.Steps, &r.HasScreenshot); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// Screenshot returns the failure screenshot of a run.
func (s *Service) Screenshot(ctx context.Context, p *auth.Principal, runID uuid.UUID) ([]byte, error) {
	if !p.Can(rbac.SecurityRead) {
		return nil, auth.ErrForbidden
	}
	var png []byte
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT png FROM synthetic_screenshots WHERE run_id = $1`, runID).Scan(&png); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else {
			return err
		}
	})
	return png, err
}
