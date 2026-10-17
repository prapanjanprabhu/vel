package alerting

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/alerting/send"
	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/envelope"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
)

// Errors surfaced to the HTTP layer.
var (
	ErrNotFound    = errors.New("not found")
	ErrInvalid     = errors.New("invalid request")
	ErrRateLimited = errors.New("too many requests")
	ErrBadCode     = errors.New("invalid or expired verification code")
	ErrUnverified  = errors.New("channel is not verified")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Limits.
const (
	MaxChannels      = 25
	MaxRoutes        = 200
	verifyTTL        = 30 * time.Minute
	verifyMaxTries   = 5
	resendCooldown   = time.Minute
	testsPerHour     = 5
	maxVerifications = 10 // per channel per hour
)

// Channel is the API representation; secrets are never included, only a non-secret summary.
type Channel struct {
	ID         uuid.UUID  `json:"id"`
	Name       string     `json:"name"`
	Kind       string     `json:"kind"`
	Summary    string     `json:"summary"`
	Verified   bool       `json:"verified"`
	VerifiedAt *time.Time `json:"verified_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

// CreatedChannel is returned by Create; SigningSecret is shown once for webhook channels.
type CreatedChannel struct {
	Channel
	SigningSecret string `json:"signing_secret,omitempty"`
}

// Route sends incident notifications to a channel directly, or starts an escalation policy. Exactly one of
// ChannelID and PolicyID is set.
type Route struct {
	ID          uuid.UUID  `json:"id"`
	MonitorID   *uuid.UUID `json:"monitor_id"` // nil = every monitor
	ChannelID   *uuid.UUID `json:"channel_id"`
	PolicyID    *uuid.UUID `json:"policy_id"`
	MinSeverity string     `json:"min_severity"`
}

// Delivery is one row of the delivery log.
type Delivery struct {
	ID         uuid.UUID  `json:"id"`
	IncidentID *uuid.UUID `json:"incident_id"`
	ChannelID  uuid.UUID  `json:"channel_id"`
	Kind       string     `json:"kind"`
	Status     string     `json:"status"`
	Attempts   int        `json:"attempts"`
	LastError  *string    `json:"last_error"`
	CreatedAt  time.Time  `json:"created_at"`
	SentAt     *time.Time `json:"sent_at"`
}

// Service implements channel, route and delivery-log operations on the tenant-scoped pool.
type Service struct {
	pool       *pgxpool.Pool
	keys       *envelope.Keyring
	emailReady bool
	now        func() time.Time
}

// NewService creates a Service. emailReady reports whether the server has SMTP configured.
func NewService(pool *pgxpool.Pool, keys *envelope.Keyring, emailReady bool) *Service {
	return &Service{pool: pool, keys: keys, emailReady: emailReady, now: time.Now}
}

// SetClock replaces the time source (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

func actor(p *auth.Principal) (kind, id string) {
	if p.Kind == "apikey" {
		return "api_key", p.KeyID.String()
	}
	return "user", p.UserID.String()
}

func audit(ctx context.Context, tx pgx.Tx, p *auth.Principal, action, resource string) error {
	kind, id := actor(p)
	_, err := tx.Exec(ctx, `SELECT audit_append($1, $2, $3, $4, $5, NULL)`, p.TenantID, kind, id, action, resource)
	return err
}

func cleanName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if n := len([]rune(name)); n < 1 || n > 100 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", invalid("name must be 1-100 printable characters")
	}
	return name, nil
}

func newCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "000000"
	}
	return fmt.Sprintf("%06d", n.Int64())
}

func (s *Service) enqueue(ctx context.Context, tx pgx.Tx, tenantID, channelID uuid.UUID, kind, dedup string) error {
	_, err := tx.Exec(ctx, `INSERT INTO notification_deliveries (tenant_id, channel_id, kind, dedup_key, status, next_attempt_at, created_at)
		VALUES ($1, $2, $3, $4, 'pending', $5, $5) ON CONFLICT (tenant_id, dedup_key) DO NOTHING`, tenantID, channelID, kind, dedup, s.now())
	return err
}

// storeCode creates (or replaces) the verification code for an e-mail channel and queues the message.
func (s *Service) storeCode(ctx context.Context, tx pgx.Tx, dek *envelope.DEK, tenantID, channelID uuid.UUID) error {
	code := newCode()
	blob, err := dek.Seal([]byte(code), aad("channel_verifications", "code_enc", tenantID, channelID))
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO channel_verifications (channel_id, tenant_id, code_enc, expires_at, attempts, created_at) VALUES ($1, $2, $3, $4, 0, $5)
		ON CONFLICT (channel_id) DO UPDATE SET code_enc = EXCLUDED.code_enc, expires_at = EXCLUDED.expires_at, attempts = 0, created_at = EXCLUDED.created_at`,
		channelID, tenantID, blob, s.now().Add(verifyTTL), s.now()); err != nil {
		return err
	}
	return s.enqueue(ctx, tx, tenantID, channelID, send.Verification, "verify:"+channelID.String()+":"+uuid.NewString())
}

// CreateInput creates a channel.
type CreateInput struct {
	Name   string          `json:"name"`
	Kind   string          `json:"kind"`
	Config json.RawMessage `json:"config"`
}

// Create validates and stores a channel with an encrypted configuration.
func (s *Service) Create(ctx context.Context, p *auth.Principal, in CreateInput) (*CreatedChannel, error) {
	if !p.Can(rbac.AlertWrite) {
		return nil, auth.ErrForbidden
	}
	name, err := cleanName(in.Name)
	if err != nil {
		return nil, err
	}
	if in.Kind == send.Email && !s.emailReady {
		return nil, invalid("e-mail delivery is not configured on this server")
	}
	d, err := send.Validate(in.Kind, in.Config)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, strings.TrimPrefix(err.Error(), send.ErrInvalidConfig.Error()+": "))
	}
	var out *CreatedChannel
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM alert_channels`).Scan(&count); err != nil {
			return err
		}
		if count >= MaxChannels {
			return invalid("a team can have at most %d channels", MaxChannels)
		}
		dek, kekID, err := loadDEK(ctx, tx, s.keys, p.TenantID)
		if err != nil {
			return err
		}
		id := uuid.Must(uuid.NewV7())
		blob, err := dek.Seal(d.Config, aad("alert_channels", "config_enc", p.TenantID, id))
		if err != nil {
			return err
		}
		var verified any
		if in.Kind != send.Email {
			verified = s.now()
		}
		if _, err := tx.Exec(ctx, `INSERT INTO alert_channels (id, tenant_id, name, kind, config_enc, key_id, verified_at, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			id, p.TenantID, name, in.Kind, blob, kekID, verified, s.now()); err != nil {
			return err
		}
		if in.Kind == send.Email {
			if err := s.storeCode(ctx, tx, dek, p.TenantID, id); err != nil {
				return err
			}
		}
		if err := audit(ctx, tx, p, "alert_channel.create", "alert_channel/"+id.String()); err != nil {
			return err
		}
		ch, err := fetchChannel(ctx, tx, dek, id)
		if err != nil {
			return err
		}
		out = &CreatedChannel{Channel: *ch}
		if in.Kind == send.Webhook {
			var c struct {
				Secret string `json:"secret"`
			}
			_ = json.Unmarshal(d.Config, &c)
			out.SigningSecret = c.Secret
		}
		return nil
	})
	return out, err
}

// fetchChannel loads a channel and derives its non-secret summary from the decrypted configuration.
func fetchChannel(ctx context.Context, tx pgx.Tx, dek *envelope.DEK, id uuid.UUID) (*Channel, error) {
	var c Channel
	var blob []byte
	var tenantID uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id, tenant_id, name, kind, config_enc, verified_at, created_at FROM alert_channels WHERE id = $1`, id).
		Scan(&c.ID, &tenantID, &c.Name, &c.Kind, &blob, &c.VerifiedAt, &c.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.Verified = c.VerifiedAt != nil
	if cfg, err := dek.Open(blob, aad("alert_channels", "config_enc", tenantID, id)); err == nil {
		c.Summary = send.Summarize(c.Kind, cfg)
	}
	return &c, nil
}

// List returns the team's channels.
func (s *Service) List(ctx context.Context, p *auth.Principal) ([]Channel, error) {
	if !p.Can(rbac.AlertRead) {
		return nil, auth.ErrForbidden
	}
	out := []Channel{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		dek, _, err := loadDEK(ctx, tx, s.keys, p.TenantID)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id FROM alert_channels ORDER BY created_at, id`)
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
			c, err := fetchChannel(ctx, tx, dek, id)
			if err != nil {
				return err
			}
			out = append(out, *c)
		}
		return nil
	})
	return out, err
}

// Get returns one channel.
func (s *Service) Get(ctx context.Context, p *auth.Principal, id uuid.UUID) (*Channel, error) {
	if !p.Can(rbac.AlertRead) {
		return nil, auth.ErrForbidden
	}
	var c *Channel
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		dek, _, err := loadDEK(ctx, tx, s.keys, p.TenantID)
		if err != nil {
			return err
		}
		c, err = fetchChannel(ctx, tx, dek, id)
		return err
	})
	return c, err
}

// Rename changes a channel's display name (configuration is immutable: create a new channel to change it).
func (s *Service) Rename(ctx context.Context, p *auth.Principal, id uuid.UUID, name string) (*Channel, error) {
	if !p.Can(rbac.AlertWrite) {
		return nil, auth.ErrForbidden
	}
	name, err := cleanName(name)
	if err != nil {
		return nil, err
	}
	var c *Channel
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE alert_channels SET name = $2 WHERE id = $1`, id, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		dek, _, err := loadDEK(ctx, tx, s.keys, p.TenantID)
		if err != nil {
			return err
		}
		if err := audit(ctx, tx, p, "alert_channel.rename", "alert_channel/"+id.String()); err != nil {
			return err
		}
		c, err = fetchChannel(ctx, tx, dek, id)
		return err
	})
	return c, err
}

// Delete removes a channel; its routes and delivery history go with it.
func (s *Service) Delete(ctx context.Context, p *auth.Principal, id uuid.UUID) error {
	if !p.Can(rbac.AlertWrite) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM alert_channels WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return audit(ctx, tx, p, "alert_channel.delete", "alert_channel/"+id.String())
	})
}

// Verify confirms an e-mail channel with the code that was mailed to it. Every attempt is committed to the
// counter before the code is compared, so parallel guesses cannot exceed the attempt limit: the counter row is
// locked by each increment, and any attempt beyond the limit is refused without looking at the code.
func (s *Service) Verify(ctx context.Context, p *auth.Principal, id uuid.UUID, code string) (*Channel, error) {
	if !p.Can(rbac.AlertWrite) {
		return nil, auth.ErrForbidden
	}
	var blob []byte
	var expires time.Time
	var attempts int
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `UPDATE channel_verifications SET attempts = attempts + 1 WHERE channel_id = $1 RETURNING code_enc, expires_at, attempts`, id).
			Scan(&blob, &expires, &attempts)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrBadCode
	}
	if err != nil {
		return nil, err
	}
	if attempts > verifyMaxTries || !expires.After(s.now()) {
		return nil, ErrBadCode
	}

	var c *Channel
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		dek, _, err := loadDEK(ctx, tx, s.keys, p.TenantID)
		if err != nil {
			return err
		}
		want, err := dek.Open(blob, aad("channel_verifications", "code_enc", p.TenantID, id))
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(want, []byte(strings.TrimSpace(code))) != 1 {
			return ErrBadCode
		}
		if _, err := tx.Exec(ctx, `UPDATE alert_channels SET verified_at = $2 WHERE id = $1 AND verified_at IS NULL`, id, s.now()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM channel_verifications WHERE channel_id = $1`, id); err != nil {
			return err
		}
		if err := audit(ctx, tx, p, "alert_channel.verify", "alert_channel/"+id.String()); err != nil {
			return err
		}
		c, err = fetchChannel(ctx, tx, dek, id)
		return err
	})
	return c, err
}

// ResendVerification issues a fresh code (at most once a minute).
func (s *Service) ResendVerification(ctx context.Context, p *auth.Principal, id uuid.UUID) error {
	if !p.Can(rbac.AlertWrite) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var kind string
		var verified *time.Time
		if err := tx.QueryRow(ctx, `SELECT kind, verified_at FROM alert_channels WHERE id = $1`, id).Scan(&kind, &verified); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if kind != send.Email || verified != nil {
			return invalid("only unverified e-mail channels need verification")
		}
		var recent int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE channel_id = $1 AND kind = 'verification' AND created_at > $2`, id, s.now().Add(-resendCooldown)).Scan(&recent); err != nil {
			return err
		}
		if recent > 0 {
			return ErrRateLimited
		}
		var hourly int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE channel_id = $1 AND kind = 'verification' AND created_at > $2`, id, s.now().Add(-time.Hour)).Scan(&hourly); err != nil {
			return err
		}
		if hourly >= maxVerifications {
			return ErrRateLimited
		}
		dek, _, err := loadDEK(ctx, tx, s.keys, p.TenantID)
		if err != nil {
			return err
		}
		return s.storeCode(ctx, tx, dek, p.TenantID, id)
	})
}

// SendTest queues a test notification for a verified channel (at most 5 per hour per channel).
func (s *Service) SendTest(ctx context.Context, p *auth.Principal, id uuid.UUID) error {
	if !p.Can(rbac.AlertWrite) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var verified *time.Time
		if err := tx.QueryRow(ctx, `SELECT verified_at FROM alert_channels WHERE id = $1`, id).Scan(&verified); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if verified == nil {
			return ErrUnverified
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE channel_id = $1 AND kind = 'test' AND created_at > $2`, id, s.now().Add(-time.Hour)).Scan(&n); err != nil {
			return err
		}
		if n >= testsPerHour {
			return ErrRateLimited
		}
		return s.enqueue(ctx, tx, p.TenantID, id, send.Test, "test:"+id.String()+":"+uuid.NewString())
	})
}

// RouteInput creates a route.
type RouteInput struct {
	MonitorID   *uuid.UUID `json:"monitor_id"`
	ChannelID   *uuid.UUID `json:"channel_id"`
	PolicyID    *uuid.UUID `json:"policy_id"`
	MinSeverity string     `json:"min_severity"`
}

// CreateRoute sends incident notifications for a monitor (or all monitors) to a channel.
func (s *Service) CreateRoute(ctx context.Context, p *auth.Principal, in RouteInput) (*Route, error) {
	if !p.Can(rbac.AlertWrite) {
		return nil, auth.ErrForbidden
	}
	sev := in.MinSeverity
	if sev == "" {
		sev = "minor"
	}
	if sev != "minor" && sev != "major" && sev != "critical" {
		return nil, invalid("min_severity must be minor, major or critical")
	}
	if (in.ChannelID == nil) == (in.PolicyID == nil) {
		return nil, invalid("give exactly one of channel_id and policy_id")
	}
	var out Route
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM alert_routes`).Scan(&n); err != nil {
			return err
		}
		if n >= MaxRoutes {
			return invalid("a team can have at most %d routes", MaxRoutes)
		}
		var dup bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM alert_routes WHERE channel_id IS NOT DISTINCT FROM $1::uuid AND policy_id IS NOT DISTINCT FROM $3::uuid AND monitor_id IS NOT DISTINCT FROM $2::uuid)`,
			in.ChannelID, in.MonitorID, in.PolicyID).Scan(&dup); err != nil {
			return err
		}
		if dup {
			return invalid("this route already exists")
		}
		id := uuid.Must(uuid.NewV7())
		if _, err := tx.Exec(ctx, `INSERT INTO alert_routes (id, tenant_id, monitor_id, channel_id, policy_id, min_severity) VALUES ($1, $2, $3, $4, $5, $6)`,
			id, p.TenantID, in.MonitorID, in.ChannelID, in.PolicyID, sev); err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && pe.Code == "23503" {
				return invalid("channel, policy or monitor does not exist in this team")
			}
			return err
		}
		out = Route{ID: id, MonitorID: in.MonitorID, ChannelID: in.ChannelID, PolicyID: in.PolicyID, MinSeverity: sev}
		return audit(ctx, tx, p, "alert_route.create", "alert_route/"+id.String())
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListRoutes returns the team's routes.
func (s *Service) ListRoutes(ctx context.Context, p *auth.Principal) ([]Route, error) {
	if !p.Can(rbac.AlertRead) {
		return nil, auth.ErrForbidden
	}
	out := []Route{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, monitor_id, channel_id, policy_id, min_severity FROM alert_routes ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Route
			if err := rows.Scan(&r.ID, &r.MonitorID, &r.ChannelID, &r.PolicyID, &r.MinSeverity); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// DeleteRoute removes a route.
func (s *Service) DeleteRoute(ctx context.Context, p *auth.Principal, id uuid.UUID) error {
	if !p.Can(rbac.AlertWrite) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM alert_routes WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return audit(ctx, tx, p, "alert_route.delete", "alert_route/"+id.String())
	})
}

// DeliveryFilter narrows the delivery log.
type DeliveryFilter struct {
	IncidentID uuid.UUID
	ChannelID  uuid.UUID
	Status     string
	After      uuid.UUID
	Limit      int
}

// Deliveries returns the delivery log, newest first.
func (s *Service) Deliveries(ctx context.Context, p *auth.Principal, f DeliveryFilter) ([]Delivery, uuid.UUID, error) {
	if !p.Can(rbac.AlertRead) {
		return nil, uuid.Nil, auth.ErrForbidden
	}
	switch f.Status {
	case "", "pending", "sent", "failed", "suppressed":
	default:
		return nil, uuid.Nil, invalid("unknown status filter")
	}
	if f.Limit <= 0 {
		f.Limit = 50
	}
	f.Limit = min(f.Limit, 100)
	nilIf := func(id uuid.UUID) any {
		if id == uuid.Nil {
			return nil
		}
		return id
	}
	out := []Delivery{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, incident_id, channel_id, kind, status, attempts, last_error, created_at, sent_at FROM notification_deliveries
			WHERE ($1::uuid IS NULL OR incident_id = $1) AND ($2::uuid IS NULL OR channel_id = $2) AND ($3 = '' OR status = $3) AND ($4::uuid IS NULL OR id < $4)
			ORDER BY id DESC LIMIT $5`, nilIf(f.IncidentID), nilIf(f.ChannelID), f.Status, nilIf(f.After), f.Limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Delivery
			if err := rows.Scan(&d.ID, &d.IncidentID, &d.ChannelID, &d.Kind, &d.Status, &d.Attempts, &d.LastError, &d.CreatedAt, &d.SentAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, uuid.Nil, err
	}
	next := uuid.Nil
	if len(out) > f.Limit {
		out = out[:f.Limit]
		next = out[f.Limit-1].ID
	}
	return out, next, nil
}
