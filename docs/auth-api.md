# Auth API reference (v1)

All endpoints are JSON, `Content-Type: application/json` on bodies. Errors: `{"error":{"code","message"}}`.
Browser clients authenticate with the session cookie and must send `X-CSRF-Token` on unsafe methods; automation sends `Authorization: Bearer velk_…`.

| Method & path | Auth | Permission | Notes |
|---|---|---|---|
| `POST /v1/auth/register` | none | | `{email, password, team_name}` -> 201, sets cookie, returns `csrf_token` |
| `POST /v1/auth/login` | none | | `{email, password}` -> 200 session, or `{"status":"mfa_required","mfa_token"}` |
| `POST /v1/auth/login/mfa` | none | | `{mfa_token, code}` TOTP code or recovery code |
| `POST /v1/auth/passkey/login/begin` | none | | returns `{ceremony_id, options}` for `navigator.credentials.get` |
| `POST /v1/auth/passkey/login/finish?cid=` | none | | body = the credential JSON from the browser |
| `GET /v1/me` | session / key | any | profile, active tenant, role, `csrf_token`, `fresh` |
| `POST /v1/auth/logout`, `/logout-all` | session | any | 204 |
| `POST /v1/auth/switch-tenant` | session | member of target | rotates the session |
| `POST /v1/auth/totp/enroll` | session | any | returns `secret` + `uri` (render as QR) |
| `POST /v1/auth/totp/confirm` | session | any | `{code}` -> recovery codes (shown once) + rotated session |
| `POST /v1/auth/totp/disable` | session, fresh | any | 204 |
| `POST /v1/auth/recovery-codes` | session, fresh | any | regenerate |
| `POST /v1/auth/passkey/register/begin` | session | any | |
| `POST /v1/auth/passkey/register/finish?cid=&name=` | session | any | 204 |
| `GET /v1/auth/passkeys`, `DELETE /v1/auth/passkeys/{id}` | session (delete: fresh) | any | |
| `POST /v1/api-keys` | session (fresh) or admin key | `apikey:manage` | `{name, role, scopes?, ttl_seconds?}` -> token shown once |
| `GET /v1/api-keys`, `DELETE /v1/api-keys/{id}` | session / key | `apikey:manage` | |
| `GET /v1/members` | session / key | `member:read` | |

Status codes worth handling: `401 unauthenticated|invalid_credentials|invalid_code`, `403 forbidden|bad_csrf|bad_origin|reauth_required`, `422 weak_password`, `429 rate_limited` (see `Retry-After`), `503 busy`.

## Local development
```bash
bash scripts/dev-bootstrap.sh   # migrate, create role passwords, write deploy/compose/secrets/api.env (gitignored)
bash scripts/run-api-dev.sh     # http://127.0.0.1:8080  (origin http://localhost:3000, insecure cookies for localhost only)
```

## Configuration (environment; each also accepts `<NAME>_FILE`)
`VEL_API_DSN` (role `vel_api`), `VEL_BASE_ORIGIN`, `VEL_RP_ID` (default: origin host), `VEL_KEYRING` (`id:hex[,id:hex]`, 32-byte keys), `VEL_KEYRING_ACTIVE`, `VEL_CSRF_KEY` (hex, >= 32 bytes; also peppers IP/UA hashes), `VEL_TRUSTED_PROXIES` (CIDRs), `VEL_INSECURE_COOKIES=1` (localhost only), `VEL_API_ADDR`.

## Password reset

| Route | Purpose |
|---|---|
| `POST /v1/auth/password-reset/start` `{email}` | Sends a reset link if the address has an active account. **Always answers 202** with the same body, takes at least 250 ms, and is limited per address (3, then 1 per 10 minutes) and per client IP. |
| `POST /v1/auth/password-reset/finish` `{token, password}` | Sets the new password: 204 on success, 401 `invalid_code` for any unknown, used, expired or superseded token, 422 `weak_password` (the link stays valid). Token guesses are limited like second-factor guesses. |

The link is `<origin>/reset-password#token=...`: the token is in the URL fragment, so it never reaches server logs or Referer headers, and the page removes it from the address bar. The token is 256 random bits, stored only as a hash, valid 30 minutes, single use, and bound to the password it was issued for (any password change kills older links; finishing one reset kills all others). A reset signs the account out everywhere, clears lockouts, marks the address verified, writes an `auth.password_reset` audit entry and e-mails a notice. **It does not bypass two-factor authentication.** E-mail needs SMTP (`VEL_SMTP_*`); without it requests are accepted and nothing is sent.
