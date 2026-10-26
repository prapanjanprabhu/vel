# Runbook: a customer cannot sign in

## Forgot password (self-service)
The sign-in page links to **Forgot your password?** (`/forgot-password`). The customer enters their address; if an account exists they receive a link (valid 30 minutes, works once). Choosing a new password signs them out everywhere, clears any lockout, and sends a "password changed" notice. Details: `docs/auth-api.md`, section "Password reset".

If no mail arrives:
- Did the API log "SMTP not configured" at start? Then no e-mail can be sent: set the `VEL_SMTP_*` settings.
- Check the SMTP provider's log (was the message accepted?) and the spam folder.
- Requests are limited to 3 per account per 10 minutes. Answers are identical for unknown addresses by design: never tell a caller whether an account exists, not even by phone.

## Lost authenticator (second factor)
A password reset does **not** remove two-factor authentication. The customer signs in with one of their 10 recovery codes (the "Authentication code" box accepts a recovery code), then enrols a new authenticator in Settings.

## Lost password, authenticator and recovery codes
There is deliberately no "switch off MFA for this user" button: it would be the weakest link of the whole system. Decide each case as the business owner, after identifying the person out of band (a call-back to a number on record, or a request from another **owner** of the same team who is signed in):
1. Record the request and how the person was identified in the support log.
2. If the team has another owner: that owner removes the locked-out member from Settings, then invites them again with a new account.
3. If the person is the only owner: treat it as an account takeover risk. Follow `incident-response.md` for the decision; do not change the database by hand without a second person reviewing the statement and writing an audit entry.
4. Never send a password or a recovery code by e-mail or chat.

If your business needs an operator-assisted MFA reset, design it first (waiting period, notification to every owner, audit entry), then build it.
