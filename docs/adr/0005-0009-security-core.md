# ADR-0005: Auth — passkeys + TOTP, server-side sessions
Status: Accepted
- **Decision:** WebAuthn passkeys (go-webauthn) as primary, TOTP as second factor/fallback, Argon2id for any passwords (memory-hard parameters tuned in Step 4, verified against current OWASP guidance), hashed single-use recovery codes. Opaque random session IDs stored hashed server-side; cookie `__Host-` prefixed, Secure, HttpOnly, SameSite=Lax; CSRF token header for mutations; session rotation on login and role/MFA change.
- **Consequences:** Instant revocation, no JWT pitfalls. Needs DB lookup per request (cacheable, small).
- **Verify:** go-webauthn API surface at pinned version (flagged in Step 4).

# ADR-0006: Task signing in a separate signer; Ed25519
Status: Accepted
- **Context:** Requirement: signing keys never on the public API host.
- **Decision:** `signer` is a small Go service (`/api/cmd/signer`) on a separate private host reachable only over WireGuard + mTLS from the API. It holds Ed25519 private keys (sops/age-encrypted at rest), keeps its own per-target counters, and signs canonical task bytes: `v1|tenant|agent|action|target|nonce|iat|exp`. Agents pin public keys by `key_id` with rotation overlap.
- **Consequences:** API compromise cannot extract keys or sign arbitrary data outside policy; it can still *request* valid tasks, bounded by agent-local allow-lists, rate limits, optional approval and kill switch.
- **Rejected:** Keys in API env/DB; cloud KMS (cost, vendor lock-in) — HSM/YubiKey is an optional later hardening.

# ADR-0007: Audit log — per-tenant hash chain, global Merkle batches, OpenTimestamps, crypto-shredding
Status: Accepted
- **Decision:** `audit_append()` (SECURITY DEFINER) takes a per-tenant advisory lock, computes `entry_hash = SHA256(prev_hash ‖ canonical_json)`, inserts. App roles have no UPDATE/DELETE/TRUNCATE. Hourly job builds a Merkle tree over each tenant's latest chain head and anchors the root via OpenTimestamps. Public verify page and CLI accept an entry plus inclusion proof.
- **Privacy:** Entry payload is encrypted with the tenant DEK; the hash covers the ciphertext. Tenant deletion destroys the DEK; the chain stays verifiable but content is unrecoverable.
- **Honest limits:** Tamper-*evident*, not tamper-proof: the DB owner can rewrite history, but cannot do so without breaking anchored roots after anchoring (~hours of Bitcoin confirmation lag).

# ADR-0008: Envelope encryption for sensitive fields
Status: Accepted
- **Decision:** AES-256-GCM, per-tenant DEK wrapped by a KEK. KEK delivered via sops+age-encrypted file decrypted at deploy into a root-owned tmpfs path/env for the API process only. Ciphertext stored with `key_id` and AAD = `tenant_id‖table‖column‖row_id` to prevent cut-and-paste across rows/tenants. Go stdlib `crypto/aes` + `crypto/cipher` (no custom crypto).
- **Rotation:** KEK rotation rewraps DEKs only; DEK rotation lazily re-encrypts.

# ADR-0009: One SSRF-safe network library for every outbound connection
Status: Accepted
- **Decision:** A single Go package (`pkg/safenet`, in the shared `pkg` module so api and worker can both import it; amended in Step 2) used by workers, webhook/Slack/Telegram senders, SSL/TCP checks and the browser-runner egress proxy. Behavior: parse and normalize host (reject decimal/octal/hex IP forms, userinfo tricks); resolve DNS **once**; reject if any resolved IP is in blocked ranges (loopback, RFC1918, CGNAT 100.64/10, link-local incl. 169.254.169.254 and fd00:ec2::254, multicast, unspecified, reserved, ULA fc00::/7, IPv4-mapped/compatible/NAT64 forms unwrapped before check); connect via custom `DialContext` to the verified IP (no second resolution); redirects capped (e.g. 5) with full revalidation per hop; response size, header size and total time capped; ports restricted per monitor type where sensible.
- **Consequences:** One place to fuzz and audit. `net/http` default dialer is never used for tenant-controlled destinations (semgrep rule enforces).
- **Implemented in Step 5** (`pkg/safenet`, `pkg/checks`): strict target syntax (no userinfo, numeric-IP spellings rejected including IDNA look-alikes, port deny-list for HTTP), IPv6 allow-list of global unicast minus special ranges, resolve-once/dial-verified-IP, mixed answers refused, connect-time `Control` re-check, no proxies, no keep-alive, redirects revalidated, response size/header/time caps. Fuzzing found and fixed two real flaws (fullwidth-digit IP smuggling; path double-escaping). Test-only escape hatches (`UnsafeTestPolicy`, `UnsafeTestRoots`) are banned from production code by Semgrep.
- **Residual:** Requests to *public* IPs that belong to the cloud provider's own services remain possible; deploy egress firewall rules block our private ranges anyway (defense in depth).
