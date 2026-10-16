package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
)

// API key format: velk_<12 [a-z0-9] prefix>_<43 base64url secret>. Only the prefix (lookup) and the
// SHA-256 of the secret are stored; the full token is shown once at creation. The secret has 256 bits of
// entropy, so a fast hash is appropriate (nothing to brute-force).
const (
	apiKeyPrefixLen  = 12
	apiKeySecretLen  = 43
	apiKeyMaxTTL     = 730 * 24 * time.Hour
	apiKeyDefaultTTL = 365 * 24 * time.Hour
)

// APIKeyInfo describes a key without its secret.
type APIKeyInfo struct {
	ID         uuid.UUID  `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Role       string     `json:"role"`
	Scopes     []string   `json:"scopes"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
}

// CreateAPIKey mints a key no more powerful than the caller. The token is returned once.
func (s *Service) CreateAPIKey(ctx context.Context, p *Principal, name string, role rbac.Role, scopes []string, ttl time.Duration) (string, *APIKeyInfo, error) {
	if !p.Can(rbac.APIKeyManage) {
		return "", nil, ErrForbidden
	}
	if p.Kind == "session" && !s.Fresh(p) {
		return "", nil, ErrReauthRequired
	}
	name = strings.TrimSpace(name)
	if n := len([]rune(name)); n < 1 || n > 100 {
		return "", nil, ErrInvalidInput
	}
	if role == rbac.Owner || !rbac.CanGrant(p.Role, role) {
		return "", nil, ErrForbidden
	}
	for _, sc := range scopes {
		if !rbac.Known(rbac.Permission(sc)) || !rbac.Allowed(role, rbac.Permission(sc)) {
			return "", nil, ErrInvalidInput
		}
	}
	if scopes == nil {
		scopes = []string{}
	}
	if ttl <= 0 {
		ttl = apiKeyDefaultTTL
	}
	if ttl > apiKeyMaxTTL {
		return "", nil, ErrInvalidInput
	}

	prefix := randomString(apiKeyPrefixLen, keyAlphabet)
	secret := b64.EncodeToString(randomBytes(32))
	token := "velk_" + prefix + "_" + secret
	now := s.now()
	expires := now.Add(ttl)

	var createdBy any
	if p.Kind == "session" {
		createdBy = p.UserID
	}
	var info APIKeyInfo
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `INSERT INTO api_keys (tenant_id, name, prefix, key_hash, role, scopes, created_by, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			RETURNING id, name, prefix, role, scopes, created_at, last_used_at, expires_at, revoked_at`,
			p.TenantID, name, prefix, sha256sum([]byte(secret)), string(role), scopes, createdBy, expires).
			Scan(&info.ID, &info.Name, &info.Prefix, &info.Role, &info.Scopes, &info.CreatedAt, &info.LastUsedAt, &info.ExpiresAt, &info.RevokedAt)
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, p.TenantID, actorKind(p), actorID(p), "apikey.create", "apikey/"+info.ID.String())
	})
	if err != nil {
		return "", nil, err
	}
	return token, &info, nil
}

func actorKind(p *Principal) string {
	if p.Kind == "apikey" {
		return "api_key"
	}
	return "user"
}

func actorID(p *Principal) string {
	if p.Kind == "apikey" {
		return p.KeyID.String()
	}
	return p.UserID.String()
}

// ListAPIKeys returns the tenant's keys (never secrets).
func (s *Service) ListAPIKeys(ctx context.Context, p *Principal) ([]APIKeyInfo, error) {
	if !p.Can(rbac.APIKeyManage) {
		return nil, ErrForbidden
	}
	out := []APIKeyInfo{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, name, prefix, role, scopes, created_at, last_used_at, expires_at, revoked_at FROM api_keys ORDER BY created_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k APIKeyInfo
			if err := rows.Scan(&k.ID, &k.Name, &k.Prefix, &k.Role, &k.Scopes, &k.CreatedAt, &k.LastUsedAt, &k.ExpiresAt, &k.RevokedAt); err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}

// RevokeAPIKey disables a key immediately.
func (s *Service) RevokeAPIKey(ctx context.Context, p *Principal, id uuid.UUID) error {
	if !p.Can(rbac.APIKeyManage) {
		return ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE api_keys SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, id, s.now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return s.audit(ctx, tx, p.TenantID, actorKind(p), actorID(p), "apikey.revoke", "apikey/"+id.String())
	})
}

// AuthenticateAPIKey resolves a bearer token to a Principal.
func (s *Service) AuthenticateAPIKey(ctx context.Context, token string) (*Principal, error) {
	rest, ok := strings.CutPrefix(token, "velk_")
	if !ok || len(rest) != apiKeyPrefixLen+1+apiKeySecretLen || rest[apiKeyPrefixLen] != '_' {
		return nil, ErrUnauthenticated
	}
	prefix, secret := rest[:apiKeyPrefixLen], rest[apiKeyPrefixLen+1:]
	if strings.Trim(prefix, keyAlphabet) != "" {
		return nil, ErrUnauthenticated
	}

	var (
		id, tenantID uuid.UUID
		keyHash      []byte
		role         string
		scopes       []string
		expires      *time.Time
		revoked      *time.Time
		tenantActive bool
	)
	err := s.pool.QueryRow(ctx, `SELECT id, tenant_id, key_hash, role, scopes, expires_at, revoked_at, tenant_active FROM auth_api_key_by_prefix($1)`, prefix).
		Scan(&id, &tenantID, &keyHash, &role, &scopes, &expires, &revoked, &tenantActive)
	got := sha256sum([]byte(secret))
	if errors.Is(err, pgx.ErrNoRows) {
		subtle.ConstantTimeCompare(got, got) // keep the unknown-prefix path doing comparable work
		return nil, ErrUnauthenticated
	}
	if err != nil {
		return nil, err
	}
	now := s.now()
	if subtle.ConstantTimeCompare(got, keyHash) != 1 || revoked != nil || !tenantActive || (expires != nil && !expires.After(now)) {
		return nil, ErrUnauthenticated
	}
	if !rbac.Valid(rbac.Role(role)) || rbac.Role(role) == rbac.Owner {
		return nil, ErrUnauthenticated
	}
	// Throttled usage stamp (at most once a minute per key).
	_ = tenant.ForTenant(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE api_keys SET last_used_at = $2 WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < $2 - interval '1 minute')`, id, now)
		return err
	})
	return &Principal{Kind: "apikey", TenantID: tenantID, Role: rbac.Role(role), Scopes: scopes, KeyID: id}, nil
}

// Member is a tenant member as shown to other members.
type Member struct {
	UserID uuid.UUID `json:"user_id"`
	Email  string    `json:"email"`
	Role   string    `json:"role"`
}

// ListMembers lists the active tenant's members (relies on RLS for tenant scoping).
func (s *Service) ListMembers(ctx context.Context, p *Principal) ([]Member, error) {
	if !p.Can(rbac.MemberRead) {
		return nil, ErrForbidden
	}
	out := []Member{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT m.user_id, u.email, m.role FROM memberships m JOIN users u ON u.id = m.user_id ORDER BY m.created_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m Member
			if err := rows.Scan(&m.UserID, &m.Email, &m.Role); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}
