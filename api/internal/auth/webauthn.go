package auth

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/vel-app/vel/api/internal/tenant"
)

const ceremonyTTL = 5 * time.Minute

func base32NoPad(b []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
}

func newWebAuthn(cfg Config) (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPName,
		RPOrigins:     []string{cfg.BaseOrigin},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL},
		},
	})
}

// waUser adapts a Vel user to webauthn.User. The user handle is the raw UUID bytes: opaque to the
// authenticator and never trusted without a server-side lookup (RFC: decisions use the handle, not names).
type waUser struct {
	id    uuid.UUID
	email string
	creds []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.id[:] }
func (u *waUser) WebAuthnName() string                       { return u.email }
func (u *waUser) WebAuthnDisplayName() string                { return u.email }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (s *Service) loadWAUser(ctx context.Context, userID uuid.UUID) (*waUser, error) {
	u := &waUser{id: userID}
	err := tenant.ForUser(ctx, s.pool, userID, func(tx pgx.Tx) error {
		var disabled *time.Time
		if err := tx.QueryRow(ctx, `SELECT email, disabled_at FROM users WHERE id = $1`, userID).Scan(&u.email, &disabled); err != nil {
			return err
		}
		if disabled != nil {
			return ErrInvalidCredentials
		}
		rows, err := tx.Query(ctx, `SELECT credential_json FROM webauthn_credentials WHERE user_id = $1`, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			var c webauthn.Credential
			if err := json.Unmarshal(raw, &c); err != nil {
				return err
			}
			u.creds = append(u.creds, c)
		}
		return rows.Err()
	})
	return u, err
}

// PasskeyRegisterBegin starts a registration ceremony for the signed-in user.
func (s *Service) PasskeyRegisterBegin(ctx context.Context, p *Principal) (*protocol.CredentialCreation, string, error) {
	u, err := s.loadWAUser(ctx, p.UserID)
	if err != nil {
		return nil, "", err
	}
	excl := make([]protocol.CredentialDescriptor, 0, len(u.creds))
	for _, c := range u.creds {
		excl = append(excl, c.Descriptor())
	}
	required := true
	creation, session, err := s.wa.BeginRegistration(u,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired, // discoverable: usernameless sign-in
			RequireResidentKey: &required,
			UserVerification:   protocol.VerificationRequired, // PIN/biometric: makes a passkey MFA on its own
		}),
		webauthn.WithExclusions(excl),
	)
	if err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(session)
	if err != nil {
		return nil, "", err
	}
	cid, err := s.putChallenge(ctx, "webauthn_register", &p.UserID, raw, ceremonyTTL)
	return creation, cid, err
}

// PasskeyRegisterFinish verifies the attestation in r's body and stores the credential.
func (s *Service) PasskeyRegisterFinish(ctx context.Context, p *Principal, ceremonyID, name string, r *http.Request) error {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "passkey"
	}
	if len([]rune(name)) > 100 {
		return ErrInvalidInput
	}
	uid, raw, err := s.takeChallenge(ctx, ceremonyID, "webauthn_register")
	if err != nil {
		return err
	}
	if uid == nil || *uid != p.UserID {
		return ErrInvalidCode
	}
	var session webauthn.SessionData
	if err := json.Unmarshal(raw, &session); err != nil {
		return err
	}
	u, err := s.loadWAUser(ctx, p.UserID)
	if err != nil {
		return err
	}
	cred, err := s.wa.FinishRegistration(u, session, r)
	if err != nil {
		s.log.Info("passkey registration rejected", "err", err.Error())
		return ErrInvalidCode
	}
	cj, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	err = tenant.WithTx(ctx, s.pool, tenant.Scope{TenantID: p.TenantID, UserID: p.UserID}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO webauthn_credentials (user_id, credential_id, public_key, sign_count, transports, name, credential_json)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			p.UserID, cred.ID, cred.PublicKey, int64(cred.Authenticator.SignCount), transports, name, cj); err != nil {
			return err
		}
		if p.TenantID == uuid.Nil {
			return nil
		}
		return s.audit(ctx, tx, p.TenantID, "user", p.UserID.String(), "auth.passkey.add", "user/"+p.UserID.String())
	})
	if isUnique(err) {
		return ErrInvalidCode
	}
	return err
}

// PasskeyLoginBegin starts a discoverable (usernameless) sign-in ceremony.
func (s *Service) PasskeyLoginBegin(ctx context.Context) (*protocol.CredentialAssertion, string, error) {
	assertion, session, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(session)
	if err != nil {
		return nil, "", err
	}
	cid, err := s.putChallenge(ctx, "webauthn_login", nil, raw, ceremonyTTL)
	return assertion, cid, err
}

// PasskeyLoginFinish verifies the assertion in r's body and opens a session.
func (s *Service) PasskeyLoginFinish(ctx context.Context, ceremonyID string, r *http.Request, m Meta) (*IssuedSession, error) {
	_, raw, err := s.takeChallenge(ctx, ceremonyID, "webauthn_login")
	if err != nil {
		return nil, err
	}
	var session webauthn.SessionData
	if err := json.Unmarshal(raw, &session); err != nil {
		return nil, err
	}
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		id, err := uuid.FromBytes(userHandle)
		if err != nil {
			return nil, ErrInvalidCredentials
		}
		return s.loadWAUser(ctx, id)
	}
	user, cred, err := s.wa.FinishPasskeyLogin(handler, session, r)
	if err != nil {
		s.log.Info("passkey login rejected", "err", err.Error())
		return nil, ErrInvalidCredentials
	}
	u, ok := user.(*waUser)
	if !ok {
		return nil, ErrInvalidCredentials
	}
	if cred.Authenticator.CloneWarning {
		// Signature counter went backwards: the authenticator may be cloned. Refuse and leave a trace.
		s.log.Warn("passkey clone warning; sign-in refused", "user", u.id)
		return nil, ErrInvalidCredentials
	}
	cj, err := json.Marshal(cred)
	if err != nil {
		return nil, err
	}
	if _, err := tenantExec(ctx, s.pool, u.id, `UPDATE webauthn_credentials SET credential_json = $3, sign_count = $4, last_used_at = $5
		WHERE user_id = $1 AND credential_id = $2`, u.id, cred.ID, cj, int64(cred.Authenticator.SignCount), s.now()); err != nil {
		return nil, err
	}
	s.recordSuccess(ctx, u.id)
	return s.openSession(ctx, u.id, "passkey", m)
}

// Passkey is a stored credential's public description.
type Passkey struct {
	ID         uuid.UUID  `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

// ListPasskeys lists the user's passkeys.
func (s *Service) ListPasskeys(ctx context.Context, p *Principal) ([]Passkey, error) {
	out := []Passkey{}
	err := tenant.ForUser(ctx, s.pool, p.UserID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, name, created_at, last_used_at FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at`, p.UserID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k Passkey
			if err := rows.Scan(&k.ID, &k.Name, &k.CreatedAt, &k.LastUsedAt); err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}

// DeletePasskey removes a passkey (sensitive: fresh session; never the last sign-in method).
func (s *Service) DeletePasskey(ctx context.Context, p *Principal, id uuid.UUID) error {
	if !s.Fresh(p) {
		return ErrReauthRequired
	}
	err := tenant.WithTx(ctx, s.pool, tenant.Scope{TenantID: p.TenantID, UserID: p.UserID}, func(tx pgx.Tx) error {
		var hasPassword bool
		var keys int
		if err := tx.QueryRow(ctx, `SELECT password_hash IS NOT NULL FROM users WHERE id = $1`, p.UserID).Scan(&hasPassword); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM webauthn_credentials WHERE user_id = $1`, p.UserID).Scan(&keys); err != nil {
			return err
		}
		if !hasPassword && keys <= 1 {
			return ErrLastAuthMethod
		}
		tag, err := tx.Exec(ctx, `DELETE FROM webauthn_credentials WHERE id = $1 AND user_id = $2`, id, p.UserID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		if p.TenantID == uuid.Nil {
			return nil
		}
		return s.audit(ctx, tx, p.TenantID, "user", p.UserID.String(), "auth.passkey.remove", "passkey/"+id.String())
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}
