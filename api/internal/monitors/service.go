// Package monitors implements monitor CRUD: validation (via pkg/checks, so the API and the workers agree on
// what a valid monitor is), plan-limit enforcement, tenant-scoped persistence and audit logging.
package monitors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
	"github.com/vel-app/vel/pkg/checks"
	"github.com/vel-app/vel/pkg/safenet"
)

// Errors surfaced to the HTTP layer.
var (
	ErrNotFound  = errors.New("monitor not found")
	ErrPlanLimit = errors.New("plan limit reached")
	ErrInvalid   = errors.New("invalid monitor")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Defaults.
const (
	DefaultInterval = 300
	DefaultTimeout  = 10
	MaxInterval     = 86400
	maxPageSize     = 100
)

// State is the latest confirmed status of a monitor (written by the scheduler/evaluator, Step 6).
type State struct {
	Status string    `json:"status"`
	Since  time.Time `json:"since"`
}

// Monitor is the API representation of a monitor.
type Monitor struct {
	ID        uuid.UUID       `json:"id"`
	Name      string          `json:"name"`
	Type      string          `json:"type"`
	Target    string          `json:"target"`
	IntervalS int             `json:"interval_s"`
	TimeoutS  int             `json:"timeout_s"`
	Config    json.RawMessage `json:"config"`
	Regions   []string        `json:"regions"`
	Paused    bool            `json:"paused"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
	State     *State          `json:"state,omitempty"`
	// LastPingAt is set for heartbeat monitors once the monitored job has pinged.
	LastPingAt *time.Time `json:"last_ping_at,omitempty"`
	// PingToken is returned exactly once, when a heartbeat monitor is created or its token rotated. Only its
	// hash is stored. The ping URL is /hb/<token>.
	PingToken string `json:"ping_token,omitempty"`
}

// Input is a create request.
type Input struct {
	Name      string          `json:"name"`
	Type      string          `json:"type"`
	Target    string          `json:"target"`
	IntervalS int             `json:"interval_s"`
	TimeoutS  int             `json:"timeout_s"`
	Config    json.RawMessage `json:"config"`
	Regions   []string        `json:"regions"`
	Paused    bool            `json:"paused"`
}

// Patch is a partial update; nil fields are left unchanged. The monitor type cannot change.
type Patch struct {
	Name      *string          `json:"name"`
	Target    *string          `json:"target"`
	IntervalS *int             `json:"interval_s"`
	TimeoutS  *int             `json:"timeout_s"`
	Config    *json.RawMessage `json:"config"`
	Regions   *[]string        `json:"regions"`
	Paused    *bool            `json:"paused"`
}

// Service persists monitors.
type Service struct {
	pool   *pgxpool.Pool // role vel_api
	dialer *safenet.Dialer
	now    func() time.Time
}

// NewService creates the service. dialer is used only to refuse targets that currently resolve to disallowed
// addresses; the worker re-checks on every connection, so DNS changes after creation cannot bypass anything.
func NewService(pool *pgxpool.Pool, dialer *safenet.Dialer) *Service {
	if dialer == nil {
		dialer = safenet.NewDialer()
	}
	return &Service{pool: pool, dialer: dialer, now: time.Now}
}

func (s *Service) require(p *auth.Principal, perm rbac.Permission) error {
	if !p.Can(perm) {
		return auth.ErrForbidden
	}
	return nil
}

func audit(ctx context.Context, tx pgx.Tx, p *auth.Principal, action string, id uuid.UUID) error {
	kind, actor := "user", p.UserID.String()
	if p.Kind == "apikey" {
		kind, actor = "api_key", p.KeyID.String()
	}
	_, err := tx.Exec(ctx, `SELECT audit_append($1, $2, $3, $4, $5, NULL)`, p.TenantID, kind, actor, action, "monitor/"+id.String())
	return err
}

type planLimits struct {
	Monitors     int `json:"monitors"`
	MinIntervalS int `json:"min_interval_s"`
}

func loadLimits(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) (planLimits, error) {
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT p.limits FROM tenants t JOIN plans p ON p.id = t.plan_id WHERE t.id = $1`, tenantID).Scan(&raw); err != nil {
		return planLimits{}, err
	}
	var l planLimits
	if err := json.Unmarshal(raw, &l); err != nil {
		return planLimits{}, err
	}
	if l.MinIntervalS < 60 {
		l.MinIntervalS = 60
	}
	return l, nil
}

func knownRegions(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM regions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func validateName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if n := len([]rune(name)); n < 1 || n > 200 {
		return "", invalid("name must be 1-200 characters")
	}
	if strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", invalid("name must not contain control characters")
	}
	return name, nil
}

func validateRegions(regions, known []string) ([]string, error) {
	if len(regions) == 0 {
		return slices.Clone(known), nil
	}
	seen := map[string]bool{}
	for _, r := range regions {
		if !slices.Contains(known, r) {
			return nil, invalid("unknown region %q", r)
		}
		if seen[r] {
			return nil, invalid("duplicate region %q", r)
		}
		seen[r] = true
	}
	if len(regions) < 2 {
		return nil, invalid("at least 2 regions are required so outages can be confirmed by quorum")
	}
	out := slices.Clone(regions)
	slices.Sort(out)
	return out, nil
}

// resolveCheck refuses targets whose name currently resolves into disallowed space. Unresolvable names are
// accepted (a site may not be live yet); the worker re-checks on every connection.
func (s *Service) resolveCheck(ctx context.Context, typ checks.Type, target string) error {
	var host string
	switch typ {
	case checks.Heartbeat:
		return nil
	case checks.HTTP, checks.Keyword:
		t, err := safenet.ParseHTTPTarget(target)
		if err != nil {
			return nil // already validated by Normalize
		}
		host = t.Host
	default:
		t, err := safenet.ParseHostPort(target, 443)
		if err != nil {
			return nil
		}
		host = t.Host
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, err := s.dialer.Resolve(ctx, host)
	var be *safenet.BlockedError
	if errors.As(err, &be) {
		return invalid("target is not allowed (%s)", be.Reason)
	}
	return nil
}

type resolved struct {
	name, target string
	interval     int
	timeout      int
	cfg          json.RawMessage
	regions      []string
	expected     int // heartbeat only
	grace        int // heartbeat only
}

// build validates a full monitor definition and returns its canonical form.
func (s *Service) build(ctx context.Context, tx pgx.Tx, typ checks.Type, name, target string, interval, timeoutS int, cfg json.RawMessage, regions []string, lim planLimits) (*resolved, error) {
	name, err := validateName(name)
	if err != nil {
		return nil, err
	}
	if typ == checks.Heartbeat {
		_, c, cfgJSON, err := checks.Normalize(typ, target, cfg)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", ErrInvalid, strings.TrimPrefix(err.Error(), checks.ErrInvalidConfig.Error()+": "))
		}
		known, err := knownRegions(ctx, tx)
		if err != nil {
			return nil, err
		}
		// Heartbeats are passive; the interval column only mirrors the expected period (capped at one day).
		return &resolved{name: name, target: "heartbeat", interval: min(c.ExpectedEveryS, MaxInterval), timeout: DefaultTimeout,
			cfg: cfgJSON, regions: known, expected: c.ExpectedEveryS, grace: *c.GraceS}, nil
	}
	norm, _, cfgJSON, err := checks.Normalize(typ, target, cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, strings.TrimPrefix(err.Error(), checks.ErrInvalidConfig.Error()+": "))
	}
	if err := s.resolveCheck(ctx, typ, norm); err != nil {
		return nil, err
	}
	if interval == 0 {
		interval = max(DefaultInterval, lim.MinIntervalS)
	}
	if interval < lim.MinIntervalS {
		return nil, fmt.Errorf("%w: your plan allows a minimum interval of %d seconds", ErrPlanLimit, lim.MinIntervalS)
	}
	if interval > MaxInterval {
		return nil, invalid("interval_s must be at most %d", MaxInterval)
	}
	if timeoutS == 0 {
		timeoutS = min(DefaultTimeout, interval)
	}
	if timeoutS < 1 || timeoutS > int(checks.MaxTimeout/time.Second) || timeoutS > interval {
		return nil, invalid("timeout_s must be between 1 and %d and not exceed the interval", int(checks.MaxTimeout/time.Second))
	}
	known, err := knownRegions(ctx, tx)
	if err != nil {
		return nil, err
	}
	regs, err := validateRegions(regions, known)
	if err != nil {
		return nil, err
	}
	return &resolved{name: name, target: norm, interval: interval, timeout: timeoutS, cfg: cfgJSON, regions: regs}, nil
}

const selectCols = `m.id, m.name, m.type, m.target, m.interval_s, m.timeout_s, m.config, m.regions, m.paused, m.created_at, m.updated_at, ms.status, ms.since, hb.last_ping_at`

const fromClause = ` FROM monitors m LEFT JOIN monitor_state ms ON ms.monitor_id = m.id LEFT JOIN heartbeats hb ON hb.monitor_id = m.id`

func scan(row pgx.Row) (*Monitor, error) {
	var m Monitor
	var status *string
	var since *time.Time
	if err := row.Scan(&m.ID, &m.Name, &m.Type, &m.Target, &m.IntervalS, &m.TimeoutS, &m.Config, &m.Regions, &m.Paused, &m.CreatedAt, &m.UpdatedAt, &status, &since, &m.LastPingAt); err != nil {
		return nil, err
	}
	if status != nil && since != nil {
		m.State = &State{Status: *status, Since: *since}
	}
	return &m, nil
}

func (s *Service) fetch(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*Monitor, error) {
	m, err := scan(tx.QueryRow(ctx, `SELECT `+selectCols+fromClause+` WHERE m.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return m, err
}

// Create validates and stores a monitor.
func (s *Service) Create(ctx context.Context, p *auth.Principal, in Input) (*Monitor, error) {
	if err := s.require(p, rbac.MonitorWrite); err != nil {
		return nil, err
	}
	var out *Monitor
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		// Serialise creations per tenant so the plan limit cannot be raced past.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('monitors:' || $1::text, 0))`, p.TenantID); err != nil {
			return err
		}
		lim, err := loadLimits(ctx, tx, p.TenantID)
		if err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM monitors`).Scan(&count); err != nil {
			return err
		}
		if count >= lim.Monitors {
			return fmt.Errorf("%w: your plan allows %d monitors", ErrPlanLimit, lim.Monitors)
		}
		r, err := s.build(ctx, tx, checks.Type(in.Type), in.Name, in.Target, in.IntervalS, in.TimeoutS, in.Config, in.Regions, lim)
		if err != nil {
			return err
		}
		id := uuid.Must(uuid.NewV7())
		if _, err := tx.Exec(ctx, `INSERT INTO monitors (id, tenant_id, name, type, target, interval_s, timeout_s, config, regions, paused, next_run_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			id, p.TenantID, r.name, in.Type, r.target, r.interval, r.timeout, r.cfg, r.regions, in.Paused, s.now()); err != nil {
			return err
		}
		token := ""
		if in.Type == string(checks.Heartbeat) {
			var hash []byte
			token, hash = newPingToken()
			if _, err := tx.Exec(ctx, `INSERT INTO heartbeats (monitor_id, tenant_id, token_hash, expected_every_s, grace_s) VALUES ($1, $2, $3, $4, $5)`,
				id, p.TenantID, hash, r.expected, r.grace); err != nil {
				return err
			}
		}
		if err := audit(ctx, tx, p, "monitor.create", id); err != nil {
			return err
		}
		out, err = s.fetch(ctx, tx, id)
		if out != nil {
			out.PingToken = token
		}
		return err
	})
	return out, err
}

// RotatePingToken replaces a heartbeat monitor's secret ping token (the old URL stops working at once).
func (s *Service) RotatePingToken(ctx context.Context, p *auth.Principal, id uuid.UUID) (*Monitor, error) {
	if err := s.require(p, rbac.MonitorWrite); err != nil {
		return nil, err
	}
	var out *Monitor
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		token, hash := newPingToken()
		tag, err := tx.Exec(ctx, `UPDATE heartbeats SET token_hash = $2 WHERE monitor_id = $1`, id, hash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		if err := audit(ctx, tx, p, "monitor.heartbeat_token_rotate", id); err != nil {
			return err
		}
		out, err = s.fetch(ctx, tx, id)
		if out != nil {
			out.PingToken = token
		}
		return err
	})
	return out, err
}

// Get returns one monitor.
func (s *Service) Get(ctx context.Context, p *auth.Principal, id uuid.UUID) (*Monitor, error) {
	if err := s.require(p, rbac.MonitorRead); err != nil {
		return nil, err
	}
	var out *Monitor
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) (err error) {
		out, err = s.fetch(ctx, tx, id)
		return err
	})
	return out, err
}

// List returns a page of monitors ordered by id (creation order), plus the cursor for the next page.
func (s *Service) List(ctx context.Context, p *auth.Principal, after uuid.UUID, limit int) ([]Monitor, uuid.UUID, error) {
	if err := s.require(p, rbac.MonitorRead); err != nil {
		return nil, uuid.Nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, maxPageSize)
	out := []Monitor{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+selectCols+fromClause+`
			WHERE m.id > $1 ORDER BY m.id LIMIT $2`, after, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m, err := scan(rows)
			if err != nil {
				return err
			}
			out = append(out, *m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, uuid.Nil, err
	}
	next := uuid.Nil
	if len(out) > limit {
		out = out[:limit]
		next = out[limit-1].ID
	}
	return out, next, nil
}

// Update applies a partial change, re-validating the complete resulting monitor.
func (s *Service) Update(ctx context.Context, p *auth.Principal, id uuid.UUID, patch Patch) (*Monitor, error) {
	if err := s.require(p, rbac.MonitorWrite); err != nil {
		return nil, err
	}
	var out *Monitor
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		cur, err := s.fetch(ctx, tx, id)
		if err != nil {
			return err
		}
		name, target, interval, timeoutS, cfg, regions, paused := cur.Name, cur.Target, cur.IntervalS, cur.TimeoutS, cur.Config, cur.Regions, cur.Paused
		if patch.Name != nil {
			name = *patch.Name
		}
		if patch.Target != nil {
			target = *patch.Target
		}
		if patch.IntervalS != nil {
			interval = *patch.IntervalS
		}
		if patch.TimeoutS != nil {
			timeoutS = *patch.TimeoutS
		}
		if patch.Config != nil {
			cfg = *patch.Config
		}
		if patch.Regions != nil {
			regions = *patch.Regions
		}
		if patch.Paused != nil {
			paused = *patch.Paused
		}
		lim, err := loadLimits(ctx, tx, p.TenantID)
		if err != nil {
			return err
		}
		r, err := s.build(ctx, tx, checks.Type(cur.Type), name, target, interval, timeoutS, cfg, regions, lim)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE monitors SET name = $2, target = $3, interval_s = $4, timeout_s = $5, config = $6, regions = $7, paused = $8, updated_at = $9 WHERE id = $1`,
			id, r.name, r.target, r.interval, r.timeout, r.cfg, r.regions, paused, s.now()); err != nil {
			return err
		}
		if cur.Type == string(checks.Heartbeat) {
			if _, err := tx.Exec(ctx, `UPDATE heartbeats SET expected_every_s = $2, grace_s = $3 WHERE monitor_id = $1`, id, r.expected, r.grace); err != nil {
				return err
			}
		}
		if err := audit(ctx, tx, p, "monitor.update", id); err != nil {
			return err
		}
		out, err = s.fetch(ctx, tx, id)
		return err
	})
	return out, err
}

// Delete removes a monitor and (by cascade) its state, results and jobs.
func (s *Service) Delete(ctx context.Context, p *auth.Principal, id uuid.UUID) error {
	if err := s.require(p, rbac.MonitorWrite); err != nil {
		return err
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM monitors WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return audit(ctx, tx, p, "monitor.delete", id)
	})
}
