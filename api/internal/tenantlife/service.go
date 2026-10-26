// Package tenantlife implements what happens at the ends of a team's life: exporting its data at any time and
// deleting it after a grace period (ADR-0029). Deleting removes the team's row, every tenant-owned table cascades
// from it, and because the wrapped data key lives on that row the audit entries that must remain become unreadable.
package tenantlife

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
)

// Errors mapped to HTTP statuses.
var (
	ErrInvalid  = errors.New("invalid request")
	ErrConflict = errors.New("conflict")
	ErrNotFresh = errors.New("recent sign-in required")
	ErrTooSoon  = errors.New("requested too recently")
)

// GracePeriod is how long a team stays recoverable. The database trigger enforces the same value.
const GracePeriod = 14 * 24 * time.Hour

// exportGap limits exports per team.
const exportGap = 10 * time.Minute

// Service is the owner-facing API (API database role).
type Service struct {
	pool  *pgxpool.Pool
	fresh func(*auth.Principal) bool
	now   func() time.Time

	lastExport map[uuid.UUID]time.Time
}

// NewService creates a Service. fresh reports whether a session is recent enough for a destructive action.
func NewService(pool *pgxpool.Pool, fresh func(*auth.Principal) bool) *Service {
	return &Service{pool: pool, fresh: fresh, now: time.Now, lastExport: map[uuid.UUID]time.Time{}}
}

// SetClock replaces the time source (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// State is the team's lifecycle state.
type State struct {
	Status      string     `json:"status"` // active or deleting
	RequestedAt *time.Time `json:"deletion_requested_at"`
	PurgeAfter  *time.Time `json:"purge_after"`
	Slug        string     `json:"slug"`
	Name        string     `json:"name"`
}

func audit(ctx context.Context, tx pgx.Tx, p *auth.Principal, action string) error {
	kind, actor := "user", p.UserID.String()
	if p.Kind == "apikey" {
		kind, actor = "api_key", p.KeyID.String()
	}
	_, err := tx.Exec(ctx, `SELECT audit_append($1, $2, $3, $4, 'tenant', NULL)`, p.TenantID, kind, actor, action)
	return err
}

// Status returns the lifecycle state. Owner only (it is also what a deleting team's owner can still reach).
func (s *Service) Status(ctx context.Context, p *auth.Principal) (*State, error) {
	if !p.Can(rbac.TenantDelete) {
		return nil, auth.ErrForbidden
	}
	var st State
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT status, deletion_requested_at, purge_after, slug, name FROM tenants`).Scan(&st.Status, &st.RequestedAt, &st.PurgeAfter, &st.Slug, &st.Name)
	})
	return &st, err
}

// RequestDeletion schedules the team for deletion in GracePeriod. The owner must have signed in recently, must type
// the team's slug, and must have no live paid subscription (it would keep billing a team that no longer exists).
func (s *Service) RequestDeletion(ctx context.Context, p *auth.Principal, confirm string) (*State, error) {
	if !p.Can(rbac.TenantDelete) {
		return nil, auth.ErrForbidden
	}
	if !s.fresh(p) {
		return nil, ErrNotFresh
	}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var slug, status string
		if err := tx.QueryRow(ctx, `SELECT slug, status FROM tenants FOR UPDATE`).Scan(&slug, &status); err != nil {
			return err
		}
		if status != "active" {
			return fmt.Errorf("%w: the team is already scheduled for deletion", ErrConflict)
		}
		if !strings.EqualFold(strings.TrimSpace(confirm), slug) {
			return fmt.Errorf("%w: type the team's address (%s) to confirm", ErrInvalid, slug)
		}
		var sub string
		if err := tx.QueryRow(ctx, `SELECT status FROM subscriptions`).Scan(&sub); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if sub == "active" || sub == "trialing" || sub == "past_due" {
			return fmt.Errorf("%w: cancel the subscription first (Billing, then Manage), so you are not billed for a deleted team", ErrConflict)
		}
		// The trigger sets the schedule; revoking keys here means automation stops with the team.
		if _, err := tx.Exec(ctx, `UPDATE api_keys SET revoked_at = now() WHERE revoked_at IS NULL`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tenants SET status = 'deleting'`); err != nil {
			return err
		}
		return audit(ctx, tx, p, "tenant.deletion.request")
	})
	if err != nil {
		return nil, err
	}
	return s.Status(ctx, p)
}

// CancelDeletion returns the team to normal. API keys that were revoked stay revoked.
func (s *Service) CancelDeletion(ctx context.Context, p *auth.Principal) (*State, error) {
	if !p.Can(rbac.TenantDelete) {
		return nil, auth.ErrForbidden
	}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var status string
		if err := tx.QueryRow(ctx, `SELECT status FROM tenants FOR UPDATE`).Scan(&status); err != nil {
			return err
		}
		if status != "deleting" {
			return fmt.Errorf("%w: the team is not scheduled for deletion", ErrConflict)
		}
		if _, err := tx.Exec(ctx, `UPDATE tenants SET status = 'active'`); err != nil {
			return err
		}
		return audit(ctx, tx, p, "tenant.deletion.cancel")
	})
	if err != nil {
		return nil, err
	}
	return s.Status(ctx, p)
}

// Export writes the team's data as JSON to w. It records the export in the audit log and allows one per team every
// ten minutes. Streaming starts only after every check has passed, so an error is never mixed into a download.
func (s *Service) Export(ctx context.Context, p *auth.Principal, w io.Writer, start func()) error {
	if !p.Can(rbac.TenantExport) {
		return auth.ErrForbidden
	}
	if !s.fresh(p) {
		return ErrNotFresh
	}
	now := s.now()
	if last, ok := s.lastExport[p.TenantID]; ok && now.Sub(last) < exportGap {
		return ErrTooSoon
	}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		if err := audit(ctx, tx, p, "tenant.export"); err != nil {
			return err
		}
		start()
		return WriteExport(ctx, tx, w, now)
	})
	if err == nil {
		s.lastExport[p.TenantID] = now
	}
	return err
}

// Purger deletes teams whose grace period is over (system role).
type Purger struct {
	pool *pgxpool.Pool
	log  *slog.Logger
	now  func() time.Time
}

// NewPurger creates a Purger. pool must connect as the system role.
func NewPurger(pool *pgxpool.Pool, log *slog.Logger) *Purger {
	return &Purger{pool: pool, log: log, now: time.Now}
}

// SetClock replaces the time source (tests).
func (p *Purger) SetClock(now func() time.Time) { p.now = now }

// Run deletes up to ten due teams and returns their ids. Each deletion is one transaction: the final audit entry
// and the removal of the team row (and, by cascade, all of its data and its wrapped key) commit together.
func (p *Purger) Run(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := p.pool.Query(ctx, `SELECT id FROM tenants WHERE status = 'deleting' AND purge_after <= $1 ORDER BY purge_after LIMIT 10`, p.now())
	if err != nil {
		return nil, err
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var done []uuid.UUID
	for _, id := range ids {
		err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
			var status string
			if err := tx.QueryRow(ctx, `SELECT status FROM tenants WHERE id = $1 AND purge_after <= $2 FOR UPDATE`, id, p.now()).Scan(&status); errors.Is(err, pgx.ErrNoRows) {
				return nil // cancelled in the meantime
			} else if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, id.String()); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `SELECT audit_append($1, 'system', 'tenant-purger', 'tenant.purged', 'tenant', NULL)`, id); err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `DELETE FROM tenants WHERE id = $1 AND status = 'deleting' AND purge_after <= $2`, id, p.now())
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				done = append(done, id)
			}
			return nil
		})
		if err != nil {
			p.log.Error("could not purge a team", "tenant", id, "err", err)
			return done, err
		}
	}
	for _, id := range done {
		p.log.Info("team purged", "tenant", id)
	}
	return done, nil
}
