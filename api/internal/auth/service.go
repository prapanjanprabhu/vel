// Package auth implements accounts, sessions, MFA (TOTP + passkeys), API keys and the HTTP layer that
// exposes them. All database access goes through internal/tenant so RLS applies (ADR-0002).
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/envelope"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
)

// Config holds everything the auth layer needs; secrets come from the environment/secret store.
type Config struct {
	BaseOrigin      string // e.g. https://app.example.com (CSRF origin check, WebAuthn origin)
	RPID            string // WebAuthn relying-party ID, e.g. app.example.com
	RPName          string
	Issuer          string // TOTP issuer label
	InsecureCookies bool   // local http development only
	CSRFKey         []byte // >= 32 bytes; also peppers IP/UA hashes
	SessionIdle     time.Duration
	SessionAbsolute time.Duration
	FreshWindow     time.Duration // how recent a login must be for sensitive actions
	TrustedProxies  []netip.Prefix
	Argon           Params
	RecoveryArgon   Params
	HashConcurrency int
	Now             func() time.Time
}

// DefaultConfig returns production-oriented defaults; callers must set origins and keys.
func DefaultConfig() Config {
	return Config{
		Issuer:          "Vel",
		RPName:          "Vel",
		SessionIdle:     7 * 24 * time.Hour,
		SessionAbsolute: 30 * 24 * time.Hour,
		FreshWindow:     15 * time.Minute,
		Argon:           DefaultParams,
		RecoveryArgon:   Params{MemoryKiB: 19 * 1024, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32},
		HashConcurrency: 4,
		Now:             time.Now,
	}
}

func (c Config) validate() error {
	switch {
	case c.BaseOrigin == "" || c.RPID == "":
		return errors.New("auth: BaseOrigin and RPID are required")
	case len(c.CSRFKey) < 32:
		return errors.New("auth: CSRFKey must be at least 32 bytes")
	case c.SessionIdle <= 0 || c.SessionAbsolute < c.SessionIdle:
		return errors.New("auth: invalid session lifetimes")
	case !c.InsecureCookies && !strings.HasPrefix(c.BaseOrigin, "https://"):
		return errors.New("auth: BaseOrigin must be https unless InsecureCookies is set")
	}
	return nil
}

// Errors returned by Service; the HTTP layer maps them to responses.
var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrInvalidCode        = errors.New("invalid or expired code")
	ErrEmailTaken         = errors.New("email already registered")
	ErrInvalidInput       = errors.New("invalid input")
	ErrUnauthenticated    = errors.New("unauthenticated")
	ErrForbidden          = errors.New("forbidden")
	ErrReauthRequired     = errors.New("recent authentication required")
	ErrNotFound           = errors.New("not found")
	ErrAlreadyEnrolled    = errors.New("already enrolled")
	ErrLastAuthMethod     = errors.New("cannot remove the last sign-in method")
)

// Principal is the authenticated caller, resolved from a session cookie or an API key.
type Principal struct {
	Kind           string // "session" or "apikey"
	UserID         uuid.UUID
	TenantID       uuid.UUID
	Role           rbac.Role
	Scopes         []string
	SessionID      string // raw cookie value (sessions only)
	SessionHash    []byte
	SessionCreated time.Time
	KeyID          uuid.UUID
}

// Can reports whether the principal holds perm (role first, then API-key scopes narrow it).
func (p *Principal) Can(perm rbac.Permission) bool {
	return p.TenantID != uuid.Nil && rbac.Allowed(p.Role, perm) && rbac.ScopeAllows(p.Scopes, perm)
}

// IssuedSession is returned on successful sign-in.
type IssuedSession struct {
	ID        string // cookie value
	CSRF      string
	ExpiresAt time.Time
	UserID    uuid.UUID
	TenantID  uuid.UUID
}

// Service is the auth business logic.
type Service struct {
	cfg      Config
	pool     *pgxpool.Pool // role vel_api
	hasher   *Hasher
	recovery *Hasher
	keys     *envelope.Keyring
	wa       *webauthn.WebAuthn
	log      *slog.Logger

	mailer    Mailer        // optional (SetMailer)
	mailSlots chan struct{} // bounds background mail sends
}

// NewService wires the dependencies. pool must connect as vel_api.
func NewService(cfg Config, pool *pgxpool.Pool, keys *envelope.Keyring, log *slog.Logger) (*Service, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	hasher, err := NewHasher(cfg.Argon, cfg.HashConcurrency)
	if err != nil {
		return nil, err
	}
	recovery, err := NewHasher(cfg.RecoveryArgon, cfg.HashConcurrency)
	if err != nil {
		return nil, err
	}
	wa, err := newWebAuthn(cfg)
	if err != nil {
		return nil, err
	}
	return &Service{cfg: cfg, pool: pool, hasher: hasher, recovery: recovery, keys: keys, wa: wa, log: log, mailSlots: make(chan struct{}, 8)}, nil
}

func (s *Service) now() time.Time { return s.cfg.Now() }

// ---- helpers ---------------------------------------------------------------------------------

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func makeSlug(name string) string {
	base := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(base) > 24 {
		base = strings.Trim(base[:24], "-")
	}
	if base == "" {
		base = "team"
	}
	return base + "-" + randomString(6, keyAlphabet)
}

// NormalizeEmail lower-cases and validates an address (single mailbox, no display name).
func NormalizeEmail(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) == 0 || len(s) > 254 {
		return "", ErrInvalidInput
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || a.Name != "" || strings.Count(s, "@") != 1 {
		return "", ErrInvalidInput
	}
	return strings.ToLower(s), nil
}

func (s *Service) pepper(label, value string) []byte {
	m := hmac.New(sha256.New, s.cfg.CSRFKey)
	m.Write([]byte(label + "|" + value))
	return m.Sum(nil)
}

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, actorKind, actorID, action, resource string) error {
	_, err := tx.Exec(ctx, `SELECT audit_append($1, $2, $3, $4, $5, NULL)`, tenantID, actorKind, actorID, action, resource)
	return err
}

// Meta carries request metadata that is stored only as keyed hashes.
type Meta struct{ IP, UserAgent string }

func (s *Service) createSessionTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, tenantID uuid.UUID, m Meta) (*IssuedSession, error) {
	id, idHash := newToken()
	csrf := csrfToken(s.cfg.CSRFKey, id)
	now := s.now()
	expires := now.Add(s.cfg.SessionAbsolute)
	var active any
	if tenantID != uuid.Nil {
		active = tenantID
	}
	if _, err := tx.Exec(ctx, `INSERT INTO sessions (id_hash, user_id, active_tenant_id, csrf_hash, created_at, last_seen_at, expires_at, ip_hash, ua_hash)
		VALUES ($1, $2, $3, $4, $5, $5, $6, $7, $8)`,
		idHash, userID, active, sha256sum([]byte(csrf)), now, expires, s.pepper("ip", m.IP), s.pepper("ua", m.UserAgent)); err != nil {
		return nil, err
	}
	return &IssuedSession{ID: id, CSRF: csrf, ExpiresAt: expires, UserID: userID, TenantID: tenantID}, nil
}

// primaryTenant returns the user's earliest membership (the default active tenant).
func (s *Service) primaryTenant(ctx context.Context, userID uuid.UUID) (uuid.UUID, error) {
	var t uuid.UUID
	err := tenant.ForUser(ctx, s.pool, userID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT tenant_id FROM memberships WHERE user_id = $1 ORDER BY created_at LIMIT 1`, userID).Scan(&t)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return t, err
}

// openSession creates a session for userID in their primary tenant and audits the sign-in.
func (s *Service) openSession(ctx context.Context, userID uuid.UUID, method string, m Meta) (*IssuedSession, error) {
	t, err := s.primaryTenant(ctx, userID)
	if err != nil {
		return nil, err
	}
	var out *IssuedSession
	err = tenant.WithTx(ctx, s.pool, tenant.Scope{TenantID: t, UserID: userID}, func(tx pgx.Tx) error {
		sess, err := s.createSessionTx(ctx, tx, userID, t, m)
		if err != nil {
			return err
		}
		out = sess
		if t == uuid.Nil {
			return nil
		}
		return s.audit(ctx, tx, t, "user", userID.String(), "auth.login."+method, "user/"+userID.String())
	})
	return out, err
}

// ---- registration ----------------------------------------------------------------------------

// RegisterInput is the sign-up payload.
type RegisterInput struct {
	Email, Password, TeamName string
	Meta                      Meta
}

// Register creates a user, a tenant (with a fresh wrapped data key), an owner membership and a session.
func (s *Service) Register(ctx context.Context, in RegisterInput) (*IssuedSession, error) {
	email, err := NormalizeEmail(in.Email)
	if err != nil {
		return nil, err
	}
	team := strings.TrimSpace(in.TeamName)
	if n := len([]rune(team)); n < 1 || n > 100 {
		return nil, ErrInvalidInput
	}
	if err := ValidatePassword(in.Password, email); err != nil {
		return nil, err
	}
	hash, err := s.hasher.Hash(ctx, in.Password)
	if err != nil {
		return nil, err
	}

	for attempt := 0; attempt < 3; attempt++ {
		userID, tenantID := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
		_, wrapped, err := s.keys.NewDEK(tenantID.String())
		if err != nil {
			return nil, err
		}
		slug := makeSlug(team)
		var out *IssuedSession
		err = tenant.WithTx(ctx, s.pool, tenant.Scope{TenantID: tenantID, UserID: userID}, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO tenants (id, name, slug, dek_wrapped) VALUES ($1, $2, $3, $4)`, tenantID, team, slug, wrapped); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3)`, userID, email, hash); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1, $2, 'owner')`, tenantID, userID); err != nil {
				return err
			}
			sess, err := s.createSessionTx(ctx, tx, userID, tenantID, in.Meta)
			if err != nil {
				return err
			}
			out = sess
			if err := s.audit(ctx, tx, tenantID, "user", userID.String(), "tenant.create", "tenant/"+tenantID.String()); err != nil {
				return err
			}
			return s.audit(ctx, tx, tenantID, "user", userID.String(), "auth.register", "user/"+userID.String())
		})
		var pe *pgconn.PgError
		switch {
		case err == nil:
			return out, nil
		case errors.As(err, &pe) && pe.Code == "23505" && strings.Contains(pe.ConstraintName, "users_email"):
			return nil, ErrEmailTaken
		case errors.As(err, &pe) && pe.Code == "23505" && strings.Contains(pe.ConstraintName, "slug"):
			continue // random suffix collided; retry with a new one
		default:
			return nil, err
		}
	}
	return nil, errors.New("auth: could not allocate a unique team slug")
}

// ---- password login --------------------------------------------------------------------------

type userRow struct {
	ID           uuid.UUID
	PasswordHash *string
	LockedUntil  *time.Time
	DisabledAt   *time.Time
	HasTOTP      bool
}

func (s *Service) userByEmail(ctx context.Context, email string) (*userRow, error) {
	var u userRow
	var verified *time.Time
	err := s.pool.QueryRow(ctx, `SELECT id, password_hash, locked_until, disabled_at, email_verified_at, has_totp FROM auth_user_by_email($1)`, email).
		Scan(&u.ID, &u.PasswordHash, &u.LockedUntil, &u.DisabledAt, &verified, &u.HasTOTP)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &u, err
}

const (
	lockThreshold = 5
	maxLock       = time.Hour
	mfaTTL        = 5 * time.Minute
	mfaMaxTries   = 5
)

func lockDuration(failures int) time.Duration {
	if failures < lockThreshold {
		return 0
	}
	d := time.Minute << min(failures-lockThreshold, 10)
	return min(d, maxLock)
}

func (s *Service) recordFailure(ctx context.Context, userID uuid.UUID) {
	err := tenant.ForUser(ctx, s.pool, userID, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = $1 RETURNING failed_attempts`, userID).Scan(&n); err != nil {
			return err
		}
		if d := lockDuration(n); d > 0 {
			_, err := tx.Exec(ctx, `UPDATE users SET locked_until = $2 WHERE id = $1`, userID, s.now().Add(d))
			return err
		}
		return nil
	})
	if err != nil {
		s.log.Error("record login failure", "err", err)
	}
}

func (s *Service) recordSuccess(ctx context.Context, userID uuid.UUID) {
	_, err := tenantExec(ctx, s.pool, userID, `UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = $1 AND (failed_attempts <> 0 OR locked_until IS NOT NULL)`, userID)
	if err != nil {
		s.log.Error("reset login failures", "err", err)
	}
}

func tenantExec(ctx context.Context, pool *pgxpool.Pool, userID uuid.UUID, sql string, args ...any) (int64, error) {
	var n int64
	err := tenant.ForUser(ctx, pool, userID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, sql, args...)
		n = tag.RowsAffected()
		return err
	})
	return n, err
}

// LoginResult is either a session or an MFA challenge token.
type LoginResult struct {
	Session  *IssuedSession
	MFAToken string
}

// Login verifies e-mail + password. Every failure path (unknown user, wrong password, locked,
// disabled, passwordless account) returns the same error after equivalent work.
func (s *Service) Login(ctx context.Context, emailIn, password string, m Meta) (*LoginResult, error) {
	email, err := NormalizeEmail(emailIn)
	if err != nil {
		_ = s.hasher.DummyVerify(ctx, password)
		return nil, ErrInvalidCredentials
	}
	u, err := s.userByEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	if u == nil || u.PasswordHash == nil {
		if err := s.hasher.DummyVerify(ctx, password); err != nil {
			return nil, err
		}
		return nil, ErrInvalidCredentials
	}
	ok, rehash, err := s.hasher.Verify(ctx, password, *u.PasswordHash)
	if err != nil {
		if errors.Is(err, ErrHasherBusy) {
			return nil, err
		}
		s.log.Error("stored password hash unusable", "user", u.ID)
		return nil, ErrInvalidCredentials
	}
	now := s.now()
	locked := u.LockedUntil != nil && u.LockedUntil.After(now)
	if !ok || locked || u.DisabledAt != nil {
		if !ok && !locked && u.DisabledAt == nil {
			s.recordFailure(ctx, u.ID)
		}
		return nil, ErrInvalidCredentials
	}
	if rehash {
		if nh, err := s.hasher.Hash(ctx, password); err == nil {
			_, _ = tenantExec(ctx, s.pool, u.ID, `UPDATE users SET password_hash = $2 WHERE id = $1`, u.ID, nh)
		}
	}
	if u.HasTOTP {
		tok, err := s.putChallenge(ctx, "mfa", &u.ID, nil, mfaTTL)
		if err != nil {
			return nil, err
		}
		return &LoginResult{MFAToken: tok}, nil
	}
	s.recordSuccess(ctx, u.ID)
	sess, err := s.openSession(ctx, u.ID, "password", m)
	if err != nil {
		return nil, err
	}
	return &LoginResult{Session: sess}, nil
}

// ---- challenges (MFA step-up, WebAuthn ceremonies) -------------------------------------------

func (s *Service) putChallenge(ctx context.Context, kind string, userID *uuid.UUID, payload []byte, ttl time.Duration) (string, error) {
	tok, hash := newToken()
	if payload == nil {
		payload = []byte("{}")
	}
	var uid any
	if userID != nil {
		uid = *userID
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO auth_challenges (id_hash, kind, user_id, payload, expires_at) VALUES ($1, $2, $3, $4, $5)`,
		hash, kind, uid, payload, s.now().Add(ttl))
	return tok, err
}

// takeChallenge atomically consumes a challenge (single use).
func (s *Service) takeChallenge(ctx context.Context, token, kind string) (userID *uuid.UUID, payload []byte, err error) {
	err = s.pool.QueryRow(ctx, `DELETE FROM auth_challenges WHERE id_hash = $1 AND kind = $2 AND expires_at > $3 RETURNING user_id, payload`,
		hashToken(token), kind, s.now()).Scan(&userID, &payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrInvalidCode
	}
	return userID, payload, err
}

// ---- MFA login (TOTP or recovery code) -------------------------------------------------------

// LoginMFA completes a password login with a TOTP code or a recovery code.
func (s *Service) LoginMFA(ctx context.Context, mfaToken, code string, m Meta) (*IssuedSession, error) {
	code = strings.TrimSpace(code)
	var userID uuid.UUID
	err := s.pool.QueryRow(ctx, `UPDATE auth_challenges SET attempts = attempts + 1
		WHERE id_hash = $1 AND kind = 'mfa' AND expires_at > $2 AND attempts < $3 RETURNING user_id`,
		hashToken(mfaToken), s.now(), mfaMaxTries).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalidCode
	}
	if err != nil {
		return nil, err
	}

	ok, err := s.checkSecondFactor(ctx, userID, code)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrInvalidCode
	}
	_, _ = s.pool.Exec(ctx, `DELETE FROM auth_challenges WHERE id_hash = $1`, hashToken(mfaToken))
	s.recordSuccess(ctx, userID)
	return s.openSession(ctx, userID, "mfa", m)
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func (s *Service) checkSecondFactor(ctx context.Context, userID uuid.UUID, code string) (bool, error) {
	if isDigits(code) && len(code) == totpDigits {
		return s.checkTOTP(ctx, userID, code, true)
	}
	return s.useRecoveryCode(ctx, userID, code)
}

func totpAAD(userID uuid.UUID) []byte { return TOTPAAD(userID) }

// TOTPAAD is the associated data that binds a TOTP secret to its user (also used by `velkeys rewrap`).
func TOTPAAD(userID uuid.UUID) []byte { return []byte("totp|" + userID.String()) }

// checkTOTP verifies code. confirmedOnly=false lets enrollment confirmation test an unconfirmed secret.
func (s *Service) checkTOTP(ctx context.Context, userID uuid.UUID, code string, confirmedOnly bool) (bool, error) {
	var secretEnc []byte
	var last *int64
	var confirmed *time.Time
	err := tenant.ForUser(ctx, s.pool, userID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT secret_enc, last_step, confirmed_at FROM totp_credentials WHERE user_id = $1`, userID).Scan(&secretEnc, &last, &confirmed)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if confirmedOnly && confirmed == nil {
		return false, nil
	}
	secret, err := s.keys.Open(secretEnc, totpAAD(userID))
	if err != nil {
		return false, err
	}
	lastStep := int64(-1)
	if last != nil {
		lastStep = *last
	}
	step, ok := VerifyTOTP(secret, code, s.now(), lastStep)
	if !ok {
		return false, nil
	}
	// Atomic replay guard: only one request may consume a given step.
	n, err := tenantExec(ctx, s.pool, userID, `UPDATE totp_credentials SET last_step = $2 WHERE user_id = $1 AND (last_step IS NULL OR last_step < $2)`, userID, step)
	return n == 1, err
}

func (s *Service) useRecoveryCode(ctx context.Context, userID uuid.UUID, input string) (bool, error) {
	code := normalizeRecoveryCode(input)
	if code == "" {
		_ = s.recovery.DummyVerify(ctx, input)
		return false, nil
	}
	type row struct {
		id   uuid.UUID
		hash string
	}
	var rows []row
	err := tenant.ForUser(ctx, s.pool, userID, func(tx pgx.Tx) error {
		r, err := tx.Query(ctx, `SELECT id, code_hash FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL`, userID)
		if err != nil {
			return err
		}
		defer r.Close()
		for r.Next() {
			var x row
			if err := r.Scan(&x.id, &x.hash); err != nil {
				return err
			}
			rows = append(rows, x)
		}
		return r.Err()
	})
	if err != nil {
		return false, err
	}
	for _, x := range rows {
		ok, _, err := s.recovery.Verify(ctx, code, x.hash)
		if err != nil {
			return false, err
		}
		if ok {
			n, err := tenantExec(ctx, s.pool, userID, `UPDATE recovery_codes SET used_at = $2 WHERE id = $1 AND used_at IS NULL`, x.id, s.now())
			return n == 1, err
		}
	}
	if len(rows) == 0 {
		_ = s.recovery.DummyVerify(ctx, code)
	}
	return false, nil
}

// ---- sessions --------------------------------------------------------------------------------

// Authenticate resolves a session cookie value to a Principal and slides the idle timer.
func (s *Service) Authenticate(ctx context.Context, sessionID string) (*Principal, error) {
	if len(sessionID) != 43 { // 32 bytes base64url
		return nil, ErrUnauthenticated
	}
	hash := hashToken(sessionID)
	var (
		userID, tenantID           uuid.UUID
		activeTenant               *uuid.UUID
		created, lastSeen, expires time.Time
		disabled, tenantActive     bool
		role, tenantStatus         *string
	)
	err := s.pool.QueryRow(ctx, `SELECT user_id, active_tenant_id, created_at, last_seen_at, expires_at, user_disabled, role, tenant_active, tenant_status FROM auth_session_by_hash($1)`, hash).
		Scan(&userID, &activeTenant, &created, &lastSeen, &expires, &disabled, &role, &tenantActive, &tenantStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUnauthenticated
	}
	if err != nil {
		return nil, err
	}
	now := s.now()
	if disabled || !expires.After(now) || !lastSeen.Add(s.cfg.SessionIdle).After(now) {
		_, _ = tenantExec(ctx, s.pool, userID, `DELETE FROM sessions WHERE id_hash = $1`, hash)
		return nil, ErrUnauthenticated
	}
	p := &Principal{Kind: "session", UserID: userID, SessionID: sessionID, SessionHash: hash, SessionCreated: created}
	if activeTenant != nil && role != nil && tenantActive {
		tenantID = *activeTenant
		p.TenantID = tenantID
		p.Role = rbac.Role(*role)
	} else if activeTenant != nil && role != nil && tenantStatus != nil && *tenantStatus == "deleting" && rbac.Role(*role) == rbac.Owner {
		// A team scheduled for deletion stays reachable for its owner only, and only to cancel or export.
		p.TenantID = *activeTenant
		p.Role = rbac.Owner
		p.Scopes = rbac.DeletionScopes
	}
	if now.Sub(lastSeen) > time.Minute {
		_, _ = tenantExec(ctx, s.pool, userID, `UPDATE sessions SET last_seen_at = $2 WHERE id_hash = $1`, hash, now)
	}
	return p, nil
}

// Fresh reports whether the session was created recently enough for sensitive actions.
func (s *Service) Fresh(p *Principal) bool {
	return p.Kind == "session" && s.now().Sub(p.SessionCreated) <= s.cfg.FreshWindow
}

// CSRFFor returns the CSRF token belonging to the principal's session.
func (s *Service) CSRFFor(p *Principal) string { return csrfToken(s.cfg.CSRFKey, p.SessionID) }

// Logout destroys one session.
func (s *Service) Logout(ctx context.Context, p *Principal) error {
	_, err := tenantExec(ctx, s.pool, p.UserID, `DELETE FROM sessions WHERE id_hash = $1`, p.SessionHash)
	return err
}

// LogoutEverywhere destroys all of the user's sessions.
func (s *Service) LogoutEverywhere(ctx context.Context, p *Principal) error {
	_, err := tenantExec(ctx, s.pool, p.UserID, `DELETE FROM sessions WHERE user_id = $1`, p.UserID)
	if err == nil {
		err = s.auditUser(ctx, p, "auth.logout_all")
	}
	return err
}

func (s *Service) auditUser(ctx context.Context, p *Principal, action string) error {
	if p.TenantID == uuid.Nil {
		return nil
	}
	return tenant.WithTx(ctx, s.pool, tenant.Scope{TenantID: p.TenantID, UserID: p.UserID}, func(tx pgx.Tx) error {
		return s.audit(ctx, tx, p.TenantID, "user", p.UserID.String(), action, "user/"+p.UserID.String())
	})
}

// Rotate replaces the principal's session with a fresh one (new id, new CSRF) after a privilege change.
// If tenantID is Nil the current active tenant is kept.
func (s *Service) Rotate(ctx context.Context, p *Principal, tenantID uuid.UUID, m Meta) (*IssuedSession, error) {
	if tenantID == uuid.Nil {
		tenantID = p.TenantID
	}
	var out *IssuedSession
	err := tenant.WithTx(ctx, s.pool, tenant.Scope{TenantID: tenantID, UserID: p.UserID}, func(tx pgx.Tx) error {
		sess, err := s.createSessionTx(ctx, tx, p.UserID, tenantID, m)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE id_hash = $1`, p.SessionHash); err != nil {
			return err
		}
		out = sess
		return nil
	})
	return out, err
}

// SwitchTenant moves the session to another tenant the user belongs to (with session rotation).
func (s *Service) SwitchTenant(ctx context.Context, p *Principal, tenantID uuid.UUID, m Meta) (*IssuedSession, error) {
	var count int
	err := tenant.ForUser(ctx, s.pool, p.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM memberships WHERE user_id = $1 AND tenant_id = $2`, p.UserID, tenantID).Scan(&count)
	})
	if err != nil {
		return nil, err
	}
	if count != 1 {
		return nil, ErrForbidden
	}
	sess, err := s.Rotate(ctx, p, tenantID, m)
	if err != nil {
		return nil, err
	}
	err = tenant.WithTx(ctx, s.pool, tenant.Scope{TenantID: tenantID, UserID: p.UserID}, func(tx pgx.Tx) error {
		return s.audit(ctx, tx, tenantID, "user", p.UserID.String(), "auth.switch_tenant", "tenant/"+tenantID.String())
	})
	return sess, err
}

// ---- profile ---------------------------------------------------------------------------------

// Membership is one tenant the user belongs to.
type Membership struct {
	TenantID uuid.UUID `json:"tenant_id"`
	Name     string    `json:"name"`
	Role     string    `json:"role"`
}

// Profile is what /v1/me returns.
type Profile struct {
	Email       string       `json:"email"`
	Memberships []Membership `json:"memberships"`
	TOTP        bool         `json:"totp_enabled"`
	Passkeys    int          `json:"passkeys"`
}

// Profile loads the signed-in user's profile.
func (s *Service) Profile(ctx context.Context, p *Principal) (*Profile, error) {
	var out Profile
	err := tenant.ForUser(ctx, s.pool, p.UserID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, p.UserID).Scan(&out.Email); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM totp_credentials WHERE user_id = $1 AND confirmed_at IS NOT NULL)`, p.UserID).Scan(&out.TOTP); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM webauthn_credentials WHERE user_id = $1`, p.UserID).Scan(&out.Passkeys); err != nil {
			return err
		}
		ids, err := tx.Query(ctx, `SELECT tenant_id, role FROM memberships WHERE user_id = $1 ORDER BY created_at`, p.UserID)
		if err != nil {
			return err
		}
		defer ids.Close()
		for ids.Next() {
			var m Membership
			if err := ids.Scan(&m.TenantID, &m.Role); err != nil {
				return err
			}
			out.Memberships = append(out.Memberships, m)
		}
		return ids.Err()
	})
	if err != nil {
		return nil, err
	}
	// Tenant names live behind tenant-scoped RLS, so read each one inside its own tenant context.
	for i, m := range out.Memberships {
		err := tenant.ForTenant(ctx, s.pool, m.TenantID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT name FROM tenants WHERE id = $1`, m.TenantID).Scan(&out.Memberships[i].Name)
		})
		if err != nil {
			return nil, fmt.Errorf("tenant name: %w", err)
		}
	}
	return &out, nil
}

// ---- TOTP enrollment -------------------------------------------------------------------------

// TOTPEnrollment is the data the UI needs to show a QR code.
type TOTPEnrollment struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

// EnrollTOTP creates (or replaces) an unconfirmed TOTP secret.
func (s *Service) EnrollTOTP(ctx context.Context, p *Principal) (*TOTPEnrollment, error) {
	secret, err := NewTOTPSecret()
	if err != nil {
		return nil, err
	}
	blob, err := s.keys.Seal(secret, totpAAD(p.UserID))
	if err != nil {
		return nil, err
	}
	keyID, _ := envelope.KeyIDOf(blob)
	var email string
	err = tenant.ForUser(ctx, s.pool, p.UserID, func(tx pgx.Tx) error {
		var confirmed bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM totp_credentials WHERE user_id = $1 AND confirmed_at IS NOT NULL)`, p.UserID).Scan(&confirmed); err != nil {
			return err
		}
		if confirmed {
			return ErrAlreadyEnrolled
		}
		if err := tx.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, p.UserID).Scan(&email); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO totp_credentials (user_id, secret_enc, key_id) VALUES ($1, $2, $3)
			ON CONFLICT (user_id) DO UPDATE SET secret_enc = EXCLUDED.secret_enc, key_id = EXCLUDED.key_id, confirmed_at = NULL, last_step = NULL`,
			p.UserID, blob, keyID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &TOTPEnrollment{Secret: strings.TrimRight(base32NoPad(secret), "="), URI: TOTPURI(s.cfg.Issuer, email, secret)}, nil
}

// ConfirmedTOTP is returned when enrollment completes: the recovery codes are shown exactly once.
type ConfirmedTOTP struct {
	RecoveryCodes []string
	Session       *IssuedSession
}

// ConfirmTOTP verifies the first code, activates TOTP, issues recovery codes and rotates the session.
func (s *Service) ConfirmTOTP(ctx context.Context, p *Principal, code string, m Meta) (*ConfirmedTOTP, error) {
	ok, err := s.checkTOTP(ctx, p.UserID, strings.TrimSpace(code), false)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrInvalidCode
	}
	codes, err := s.replaceRecoveryCodes(ctx, p.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE totp_credentials SET confirmed_at = $2 WHERE user_id = $1 AND confirmed_at IS NULL`, p.UserID, s.now())
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := s.auditUser(ctx, p, "auth.totp.enable"); err != nil {
		return nil, err
	}
	sess, err := s.Rotate(ctx, p, uuid.Nil, m)
	if err != nil {
		return nil, err
	}
	return &ConfirmedTOTP{RecoveryCodes: codes, Session: sess}, nil
}

func (s *Service) replaceRecoveryCodes(ctx context.Context, userID uuid.UUID, extra func(pgx.Tx) error) ([]string, error) {
	codes := make([]string, 10)
	hashes := make([]string, 10)
	for i := range codes {
		codes[i] = newRecoveryCode()
		h, err := s.recovery.Hash(ctx, codes[i])
		if err != nil {
			return nil, err
		}
		hashes[i] = h
	}
	err := tenant.ForUser(ctx, s.pool, userID, func(tx pgx.Tx) error {
		if extra != nil {
			if err := extra(tx); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id = $1`, userID); err != nil {
			return err
		}
		for _, h := range hashes {
			if _, err := tx.Exec(ctx, `INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)`, userID, h); err != nil {
				return err
			}
		}
		return nil
	})
	return codes, err
}

// RegenerateRecoveryCodes replaces all recovery codes (sensitive: requires a fresh session).
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, p *Principal) ([]string, error) {
	if !s.Fresh(p) {
		return nil, ErrReauthRequired
	}
	var enabled bool
	err := tenant.ForUser(ctx, s.pool, p.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM totp_credentials WHERE user_id = $1 AND confirmed_at IS NOT NULL)`, p.UserID).Scan(&enabled)
	})
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, ErrNotFound
	}
	codes, err := s.replaceRecoveryCodes(ctx, p.UserID, nil)
	if err == nil {
		err = s.auditUser(ctx, p, "auth.recovery_codes.regenerate")
	}
	return codes, err
}

// DisableTOTP removes TOTP and recovery codes (sensitive: requires a fresh session).
func (s *Service) DisableTOTP(ctx context.Context, p *Principal) error {
	if !s.Fresh(p) {
		return ErrReauthRequired
	}
	err := tenant.ForUser(ctx, s.pool, p.UserID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM totp_credentials WHERE user_id = $1`, p.UserID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id = $1`, p.UserID)
		return err
	})
	if err == nil {
		err = s.auditUser(ctx, p, "auth.totp.disable")
	}
	return err
}
