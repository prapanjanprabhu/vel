package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/vel-app/vel/api/internal/tenant"
)

// Password reset (recovery of a forgotten password).
//
// Properties, each covered by a test:
//   - Start never reveals whether an address has an account: same answer, same work, mail sent in the background.
//   - The link carries a 256-bit random token; only its hash is stored; it lives 30 minutes and works once.
//   - The token is bound to the password it was issued against: after any password change older links are dead.
//   - A reset proves control of the mailbox and nothing more. Two-factor authentication is NOT bypassed: the next
//     sign-in still asks for the TOTP or passkey. (Lost second factor: use a recovery code, or the operator process
//     in docs/runbooks/account-recovery.md.)
//   - Finishing signs the account out everywhere, clears lockouts, and tells the owner by e-mail.
//   - At most 3 live links per account, so nobody can mail-bomb a victim through Vel.
const (
	kindPasswordReset  = "password_reset"
	resetTTL           = 30 * time.Minute
	maxLiveResetTokens = 3
)

// Mailer sends the transactional messages of the auth layer. It is optional: without one, reset requests are
// accepted and silently do nothing (the operator has not configured e-mail).
type Mailer interface {
	SendText(ctx context.Context, to, subject, body string) error
}

// SetMailer enables e-mail from the auth layer. Call it before serving.
func (s *Service) SetMailer(m Mailer) { s.mailer = m }

// pwFingerprint binds a reset token to the password hash it was issued for.
func pwFingerprint(hash *string) string {
	if hash == nil {
		return "none"
	}
	sum := sha256.Sum256([]byte(*hash))
	return hex.EncodeToString(sum[:8])
}

// sendAsync delivers a message without making the HTTP response wait for (or reveal the speed of) SMTP.
// Concurrency is bounded; when the bound is reached the message is dropped and logged, which only happens under flood.
func (s *Service) sendAsync(to, subject, body string) {
	m := s.mailer // read here, not in the goroutine
	if m == nil {
		return
	}
	select {
	case s.mailSlots <- struct{}{}:
	default:
		s.log.Warn("mail queue full; message dropped", "subject", subject)
		return
	}
	go func() {
		defer func() { <-s.mailSlots }()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := m.SendText(ctx, to, subject, body); err != nil {
			s.log.Warn("sending mail failed", "subject", subject) // never log the address or the body
		}
	}()
}

// StartPasswordReset e-mails a reset link when the address belongs to an active account. It always returns nil for
// well-formed or malformed input alike, so the HTTP answer cannot be used to find out who has an account.
func (s *Service) StartPasswordReset(ctx context.Context, emailIn string) error {
	email, err := NormalizeEmail(emailIn)
	if err != nil {
		return nil //nolint:nilerr // a malformed address gets the same answer as an unknown one
	}
	u, err := s.userByEmail(ctx, email)
	if err != nil {
		return err
	}
	if u == nil || u.DisabledAt != nil {
		return nil // unknown or disabled: same answer as for a real account
	}
	var live int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM auth_challenges WHERE user_id = $1 AND kind = $2 AND expires_at > $3`,
		u.ID, kindPasswordReset, s.now()).Scan(&live); err != nil {
		return err
	}
	if live >= maxLiveResetTokens {
		return nil
	}
	payload, _ := json.Marshal(map[string]string{"fp": pwFingerprint(u.PasswordHash)})
	tok, err := s.putChallenge(ctx, kindPasswordReset, &u.ID, payload, resetTTL)
	if err != nil {
		return err
	}
	// The token travels in the URL fragment: browsers do not send it to servers, so it stays out of access logs
	// and Referer headers. The page reads it from location.hash.
	link := s.cfg.BaseOrigin + "/reset-password#token=" + url.QueryEscape(tok)
	s.sendAsync(email, "Reset your Vel password",
		"Someone asked to reset the password of your Vel account.\n\n"+
			"To choose a new password, open this link within 30 minutes (it works once):\n\n"+link+"\n\n"+
			"If you did not ask for this, ignore this message: your password has not changed.\n"+
			"Resetting a password does not turn off two-factor authentication.\n")
	return nil
}

// FinishPasswordReset sets a new password from a valid token. It returns ErrInvalidCode for any bad, used, expired or
// superseded token, and a *PasswordError when the new password is rejected (the token stays valid in that case).
func (s *Service) FinishPasswordReset(ctx context.Context, token, newPassword string) error {
	if len(token) < 20 || len(token) > 200 {
		return ErrInvalidCode
	}
	// Peek first: a rejected password must not burn the link.
	var userID uuid.UUID
	var payload []byte
	err := s.pool.QueryRow(ctx, `SELECT user_id, payload FROM auth_challenges WHERE id_hash = $1 AND kind = $2 AND expires_at > $3`,
		hashToken(token), kindPasswordReset, s.now()).Scan(&userID, &payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidCode
	}
	if err != nil {
		return err
	}
	var email string
	if err := tenant.ForUser(ctx, s.pool, userID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&email)
	}); err != nil {
		return err
	}
	if err := ValidatePassword(newPassword, email); err != nil {
		return err
	}
	hash, err := s.hasher.Hash(ctx, newPassword)
	if err != nil {
		return err
	}
	var claim struct {
		FP string `json:"fp"`
	}
	_ = json.Unmarshal(payload, &claim)

	tenantID, err := s.primaryTenant(ctx, userID)
	if err != nil {
		return err
	}
	err = tenant.WithTx(ctx, s.pool, tenant.Scope{TenantID: tenantID, UserID: userID}, func(tx pgx.Tx) error {
		// Claim the token atomically; whoever deletes the row wins.
		tag, err := tx.Exec(ctx, `DELETE FROM auth_challenges WHERE id_hash = $1 AND kind = $2 AND expires_at > $3`,
			hashToken(token), kindPasswordReset, s.now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrInvalidCode
		}
		var cur *string
		if err := tx.QueryRow(ctx, `SELECT password_hash FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&cur); err != nil {
			return err
		}
		if pwFingerprint(cur) != claim.FP {
			return ErrInvalidCode // the password changed since the link was issued
		}
		// A completed reset proves control of the mailbox, so it also verifies the address.
		if _, err := tx.Exec(ctx, `UPDATE users SET password_hash = $2, failed_attempts = 0, locked_until = NULL,
			email_verified_at = coalesce(email_verified_at, now()) WHERE id = $1`, userID, hash); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM auth_challenges WHERE user_id = $1 AND kind = $2`, userID, kindPasswordReset); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, "user", userID.String(), "auth.password_reset", "user/"+userID.String())
	})
	if err != nil {
		return err
	}
	s.sendAsync(email, "Your Vel password was changed",
		"The password of your Vel account was just changed using a reset link, and you were signed out everywhere.\n\n"+
			"If this was you, nothing more is needed.\nIf it was not, contact support immediately and secure your e-mail account.\n")
	return nil
}
