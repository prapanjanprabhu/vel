# ADR-0015: Authentication, sessions, MFA and API keys
Status: Accepted (Step 4)

## Decisions
- **Passwords**: Argon2id (64 MiB, t=3, p=2; PHC strings; parameters of *stored* hashes are bounded before use), NFKC-normalised, 12-128 characters, small deny list + "not derived from your e-mail". Hashing concurrency is capped (default 4) so logins cannot exhaust memory; excess requests get 503. Unknown, wrong, locked, disabled and passwordless accounts all do equivalent work and return the same 401.
- **Lockout**: 5 consecutive failures lock the account 1 minute, doubling per further counted failure up to 1 hour. Attempts made while locked are not counted (an attacker cannot extend a victim's lock). The lock lives in the database, so it holds across API instances.
- **Passkeys** (go-webauthn v0.18.2): discoverable credentials, user verification required (so a passkey is MFA by itself), usernameless sign-in, full credential record stored as JSON (flags matter for validation), ceremonies are single-use rows in `auth_challenges` (5 min), a signature-counter regression (clone warning) refuses the sign-in. A passwordless account cannot delete its last passkey.
- **TOTP**: RFC 6238 (SHA-1, 6 digits, 30 s, ±1 step), verified against the RFC vectors; each time step is single-use (`last_step` compare-and-set); seeds are AES-256-GCM encrypted with the keyring and bound to the user via AAD. MFA step-up uses a 5-minute challenge with at most 5 attempts.
- **Recovery codes**: 10 codes of 50 bits, stored only as Argon2id hashes, single use, regenerated only from a fresh session.
- **Sessions**: opaque 256-bit ids, only SHA-256 stored; cookie `__Host-vel_sid` (Secure, HttpOnly, SameSite=Lax, Path=/, no Domain); idle 7 days (sliding), absolute 30 days; a fresh session id is issued on login, tenant switch and MFA enrolment, and the old one is deleted. Sensitive actions (create API key, disable MFA, regenerate recovery codes, delete a passkey) require a session younger than 15 minutes.
- **CSRF**: unsafe cookie-authenticated requests need `X-CSRF-Token` = HMAC(server key, session id) (recomputable, survives reloads) **and** a same-origin `Origin` (or absent Origin with non-cross-site `Sec-Fetch-Site`). JSON bodies only (415 otherwise). API-key requests carry no cookies and are exempt.
- **API keys**: `velk_<12-char prefix>_<256-bit secret>`; only the prefix and SHA-256(secret) are stored; shown once; roles admin/member/viewer only (never owner), never above the creator's role; optional scopes can only *narrow* the role; default 365-day expiry (max 730); revocation is immediate; creation is audited.
- **RBAC**: one matrix in `internal/rbac`; unknown roles/permissions are denied; every route declares its permission via `authed(perm, …)`; the DB's RLS is the second line of defence.
- **Pre-auth lookups** (login by e-mail, session by cookie, API key by prefix) are three narrow `SECURITY DEFINER` functions owned by `vel_auth_fn` (migration 0009); nothing else bypasses RLS.
- **Rate limits** (per process): 20-burst/0.5 per s per IP on unauthenticated endpoints, 5-burst then 1 per 3 min per account, MFA 10-burst per IP, then per user/API-key and per tenant after authentication. `X-Forwarded-For` is trusted only from configured proxy CIDRs (right-most untrusted hop).
- **Audit**: sign-ins, registrations, tenant switches, MFA/passkey changes and API-key create/revoke are written to the tenant's hash chain through `audit_append` (payloads are empty until Step 12 adds encryption).

## Known limitations (tracked)
1. **Registration reveals whether an e-mail exists** (409). The fix is "always answer 202 and send an e-mail", which needs the mailer (Step 8). Until then registration is limited by the per-IP limiter only.
2. **E-mail addresses are not verified yet** (`email_verified_at` stays NULL); invitations and verification arrive with Step 8.
3. **Rate limiters are in-memory**: with N API instances the effective limits are N× looser; the database lockout remains exact. Move to a Postgres-backed limiter if the API is ever scaled out.
4. **Passwords-only accounts are allowed**; the dashboard (Step 10) will nudge users to add a passkey or TOTP. A tenant-level "require MFA" policy is a later enhancement.
5. Failed sign-in attempts are rate-limited and logged but not written to the audit chain (no tenant to attribute them to).
6. The WebAuthn user handle is the user's UUID. It is not secret, but UUIDv7 embeds the account creation time; use a random per-user handle if that matters to you.

## Rejected
JWT sessions (no revocation), SMS OTP (SIM-swap; out of scope for v1), storing the CSRF token server-side (breaks on reload without a state endpoint), `pquerna/otp` (TOTP is 40 lines and RFC-tested here; one fewer dependency).
