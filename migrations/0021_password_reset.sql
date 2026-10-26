-- Password reset: a single-use, short-lived challenge of kind 'password_reset' (the token is stored only as a hash,
-- exactly like MFA and WebAuthn challenges). No new table: the reset link is a challenge that is consumed once.
ALTER TABLE auth_challenges DROP CONSTRAINT auth_challenges_kind_check;
ALTER TABLE auth_challenges ADD CONSTRAINT auth_challenges_kind_check
  CHECK (kind IN ('mfa', 'webauthn_register', 'webauthn_login', 'password_reset'));
