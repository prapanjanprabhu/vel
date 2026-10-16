# Vel — Threat Model (Step 1)

Method: STRIDE per component, then cross-cutting abuse cases. IDs (e.g. `API-T3`) are referenced by tests and ADRs later. Severity: H/M/L (impact × likelihood for a solo-run, internet-facing SaaS).

## 0. Assets (ranked)
1. Tenant isolation (any cross-tenant read/write is a company-ending event).
2. Task-signing private keys (compromise = code execution path on customer servers, bounded by local allow-lists).
3. Customer secrets: webhook URLs, bot tokens, synthetic-test credentials, API keys, agent tokens.
4. Account credentials/sessions/passkeys.
5. Audit log integrity.
6. Platform availability and alert delivery.
7. Our internal network (SSRF pivot target).

## 1. Trust boundaries
Internet↔Caddy · Caddy↔app zone · API↔Postgres · API↔signer · API↔workers/runners (mTLS) · API↔agents (mTLS) · workers/runners↔targets (hostile) · agent↔customer host.

## 2. STRIDE per component

### 2.1 Caddy / edge
| ID | Threat | Mitigation |
|---|---|---|
| EDGE-S1 | Spoofed `X-Forwarded-For` to dodge rate limits | Caddy overwrites XFF; API trusts only the Caddy hop (configured trusted proxy CIDR) |
| EDGE-T1 | TLS downgrade/MITM | HSTS (preload-ready), TLS 1.2+ only, auto-renewing LE certs |
| EDGE-D1 | Volumetric/slowloris DoS | Caddy timeouts, body caps, per-IP limits; provider-level DDoS protection is out of our control — accepted risk, documented in runbook |
| EDGE-I1 | Host-header / custom-domain confusion serves wrong tenant page | Status page resolves tenant by exact verified domain match only; unknown host → generic 404 |
| EDGE-E1 | On-demand TLS abuse (attacker points DNS at us to burn LE quota) | `on_demand_tls` ask endpoint only approves verified custom domains |

### 2.2 web (Next.js)
| ID | Threat | Mitigation |
|---|---|---|
| WEB-S1 | Session theft via XSS | Strict CSP (nonce-less, no inline script, `script-src 'self'`), output encoding by React, httpOnly+Secure+SameSite cookie, no tokens in JS-readable storage |
| WEB-T1 | CSRF | SameSite=Lax/Strict + per-session CSRF token header on state-changing requests + Origin check |
| WEB-I1 | Secrets leaking into client bundle/SSR logs | Server holds no secrets beyond API base URL; lint rule banning `NEXT_PUBLIC_` for sensitive names |
| WEB-R1 | User denies action | Audit log of all state changes with actor |
| WEB-E1 | Clickjacking | `frame-ancestors 'none'` + `X-Frame-Options: DENY` |

### 2.3 api (modular monolith)
| ID | Threat | Mitigation |
|---|---|---|
| API-S1 | Credential stuffing / brute force | Argon2id, per-IP/per-account rate limits, progressive lockout, passkeys preferred, breached-password check offline list optional |
| API-S2 | Session fixation/hijack | Server-side opaque sessions, rotation on login/privilege change, idle+absolute timeouts, bind to coarse UA hash (soft signal only) |
| API-T1 | SQL injection | sqlc/pgx parameterized queries only; no string-built SQL (semgrep rule enforces) |
| API-T2 | Mass assignment / unknown JSON fields | Strict decoding (`DisallowUnknownFields`), explicit request structs, schema validation |
| API-R1 | Actor denies change | Hash-chained audit log (ADR-0007) |
| API-I1 | Cross-tenant data read (IDOR, missing WHERE) | Postgres RLS on every tenant table with `FORCE ROW LEVEL SECURITY`; app role lacks `BYPASSRLS`; tenant set per-transaction via `SET LOCAL`; CI isolation tests (Step 3) |
| API-I2 | Secrets in logs/errors | Typed `Secret` wrapper redacts on `String()/MarshalJSON`; log scrubber test; no request bodies logged |
| API-D1 | Resource exhaustion (huge bodies, expensive queries) | Request size limits, pagination caps, query timeouts, per-tenant quotas |
| API-E1 | Privilege escalation (member→admin) | Central deny-by-default RBAC middleware, permission matrix tests, role changes audited and require recent re-auth |
| API-E2 | Compromised API process reads signing key | Key not on API host (signer, ADR-0006) |

### 2.4 Postgres
| ID | Threat | Mitigation |
|---|---|---|
| PG-T1 | App role tampers with audit rows | `REVOKE UPDATE, DELETE, TRUNCATE` on audit tables from app roles; inserts only through a `SECURITY DEFINER` function that computes the chain; separate owner role |
| PG-I1 | RLS bypass via superuser/owner connection | App connects as non-owner, non-superuser, `NOBYPASSRLS`; migrations run as separate role in CI/deploy only |
| PG-I2 | Backup theft | Backups encrypted with age before leaving host; restore drill (Step 18) |
| PG-D1 | Queue table bloat/hot rows | Short lease TTLs, partitioned/pruned job history, autovacuum tuning |
| PG-E1 | SQL function privilege abuse | `SECURITY DEFINER` functions set `search_path` explicitly, minimal grants |

### 2.5 Scheduler + regional workers
| ID | Threat | Mitigation |
|---|---|---|
| WRK-S1 | Rogue machine claims jobs/posts fake results | mTLS with per-worker certs from private CA; region derived from cert, never from request body; short cert lifetime + revocation list |
| WRK-S2 | Compromised worker forges "UP" to hide outage or "DOWN" to cause noise | 2-of-3 quorum means one region cannot flip state alone; anomaly metric when a region disagrees persistently |
| WRK-T1 | Result replay / result for job not leased | `lease_id` bound to worker cert + job; single-use; expiry |
| WRK-I1 | Worker leaks other tenants' targets | Workers receive only the jobs they claim; no DB; no list endpoints |
| WRK-E1 | **SSRF**: monitor targets internal/metadata IPs | Shared SSRF-safe dialer (ADR-0009), enforced at creation *and* at connect time |
| WRK-D1 | Slow/huge/looping target exhausts worker | Timeouts, response size cap, redirect cap, concurrency caps per worker and per target host |

### 2.6 Status page service
| ID | Threat | Mitigation |
|---|---|---|
| SP-T1 | Defacement via stored XSS in incident text/page branding | Plain-text/limited-markdown rendering with allow-list sanitizer, strict CSP, logo uploads re-encoded and served from separate origin with `nosniff` |
| SP-I1 | Leak of private monitors/data | Read-only role with SELECT only on purpose-built views exposing public fields |
| SP-S1 | Custom-domain takeover (dangling CNAME, claim other's domain) | DNS TXT ownership verification before activation; re-verify periodically; deactivate on failure |
| SP-D1 | Traffic spike/DDoS on a status page | Cached rendered output (short TTL), service independent of API availability |
| SP-E1 | Cookie/session sharing with app domain | Different registrable domain, no cookies set at all |

### 2.7 Agent (Go v1, Rust later)
| ID | Threat | Mitigation |
|---|---|---|
| AGT-S1 | Stolen agent token/impersonation | Token stored hashed server-side; agent also holds mTLS client cert; enrollment token single-use, short expiry; revocation + rotation |
| AGT-S2 | **Agent hijack via fake server (MITM)** | Agent pins server CA; verifies task signing key (pinned public keys, with rotation overlap) |
| AGT-T1 | Task tampering/replay | Ed25519 signature over canonical bytes incl. tenant, agent_id, action, target, nonce, iat, exp; agent checks nonce uniqueness (persisted) and expiry ≤ 120 s |
| AGT-E1 | Server (or attacker with API) escalates to arbitrary command | Only 4 action types compiled in; targets must exist in **local** config; no shell, args built from allow-listed fixed templates; server cannot add targets |
| AGT-E2 | Agent runs as root and gets abused | Run as dedicated user; systemd restart via narrowly scoped polkit/sudoers snippet generated for only the allow-listed units; Docker restart via group/socket restricted — documented tradeoff (Docker socket ≈ root) with rootless/proxy guidance |
| AGT-D1 | Auto-heal loop / flapping | Per-target circuit breaker (3/h), rate limit, global kill switch (local file + server flag) |
| AGT-I1 | Metrics leak sensitive info (env vars, command lines) | Collect fixed metric set only; container names/health/restarts, not env or args |
| AGT-T2 | Malicious update | Updates only after cosign signature + checksum verification against pinned identity |

### 2.8 Browser runner
| ID | Threat | Mitigation |
|---|---|---|
| BR-E1 | **Browser escape** from malicious target page | Headless Chromium inside gVisor/rootless container, non-root, read-only FS, seccomp, no capabilities, memory/CPU/pids limits, runner on dedicated host/VM, one container per run, destroyed after |
| BR-I1 | Reach internal network/metadata | Container network only reaches an egress proxy that applies SSRF rules + allow-list; no route to private ranges |
| BR-I2 | Test-account secrets leak into screenshots/logs/traces | Secrets injected as runtime variables, masked in step log; fill actions flagged secret; screenshots only on failure; DOM text not stored |
| BR-D1 | Runaway scripts | Step count, per-step and total timeouts, memory cap, max concurrent runs per tenant |
| BR-T1 | Step definition injection (arbitrary JS) | Declarative step format only (goto/click/fill/expect…); **no `evaluate` of user JS**; strict schema |

### 2.9 Signer
| ID | Threat | Mitigation |
|---|---|---|
| SIG-S1 | Unauthorized sign requests | mTLS client allow-list (API only), WireGuard-only listener |
| SIG-T1 | Compromised API requests malicious but "valid" tasks | Blast radius = actions the customer allow-listed locally; independent counters in signer; optional human-approval token verified by signer; kill switch |
| SIG-I1 | Key extraction | Key file encrypted at rest (sops/age), loaded into memory, host has no inbound public ports; rotation procedure with overlap window |
| SIG-R1 | Unlogged signing | Every sign op appended to audit log via signed receipt |

### 2.10 Audit log
| ID | Threat | Mitigation |
|---|---|---|
| AUD-T1 | Rewrite history after the fact | Per-tenant SHA-256 chain, hourly Merkle root anchored to Bitcoin via OpenTimestamps; public verify page and CLI |
| AUD-I1 | PII in immutable log vs deletion rights | Payload encrypted with per-tenant key; tenant deletion destroys key (crypto-shredding); hashes remain verifiable (ADR-0007) |
| AUD-D1 | Chain write contention | Per-tenant advisory lock inside insert function; expected rate low |

## 3. Abuse cases

| # | Abuse case | Attack path | Controls | Test (where) |
|---|---|---|---|---|
| A1 | **Account takeover** | Phishing, password reuse, session theft, recovery-code abuse | Passkeys first, TOTP, Argon2id, lockout, hashed single-use recovery codes, session rotation, alerts on new device/credential change, re-auth for sensitive actions | Step 4 |
| A2 | **Tenant escape** | IDOR, missing tenant filter, RLS bypass, shared cache key, confused-deputy via status page/worker | RLS FORCE + NOBYPASSRLS, `SET LOCAL`, cache keys include tenant, tenant-isolation tests for every table/endpoint | Step 3, 18 |
| A3 | **SSRF** | Monitor URL → 169.254.169.254, `::ffff:10.0.0.1`, DNS rebinding, redirects, decimal/octal IPs, `localhost.` tricks | Block list + resolve-once-connect-to-IP + redirect re-validation + caps; fuzz tests; same lib in worker, runner proxy, webhook sender, SSL/TCP checks | Step 5 |
| A4 | **Agent hijack** | Steal token; MITM; replay signed task; swap target | See AGT-*; pinned keys; nonce store; local allow-list; short expiry | Step 13 |
| A5 | **Malicious monitor target** | Target returns gigabytes, never-ending stream, redirect loops, zip-bombs-like content, TLS weirdness, tries to exploit parser | Hard caps on size/time/redirects/headers; no content parsing beyond keyword scan on capped body; workers sandboxed, unprivileged, no secrets | Step 5, 6 |
| A6 | **Browser check escape** | Chromium 0-day, malicious download, port-scan internal hosts | BR-* controls; egress proxy; ephemeral runner VM | Step 16 |
| A7 | **Status page defacement** | Stored XSS, compromised admin, domain takeover, cache poisoning | SP-* controls; sanitizer; separate domain/service/role; audit; admin MFA + re-auth for publish | Step 11 |
| A8 | **Signed-link abuse** | Forwarded email link, replay, link prefetch by mail scanners auto-acknowledging, brute force | Link = HMAC/Ed25519-signed token with random id, bound to incident+action+recipient, single-use, short expiry; **GET shows confirmation page, POST performs action** (defeats prefetch); rate limit | Step 9 |
| A9 | **Billing fraud** | Fake webhook, replay, plan downgrade/upgrade race, stolen cards, free-tier farming | Webhook signature verification, idempotency keys, server-side limit enforcement independent of client, provider fraud tools, per-IP/email signup throttling | Step 17 |
| A10 | **Alert channel abuse** | Webhook channel pointed at internal service; spam via email alerts to third parties | SSRF-safe sender; recipient email verification; per-channel rate limits; per-tenant send caps | Step 8 |
| A11 | **Scanner misuse** | Using Security Watch to port-scan others | Verified-ownership gate (DNS TXT / file), scans only verified hosts, rate-limited, re-verification, audit | Step 15 |
| A12 | **Supply-chain compromise** | Malicious dependency, CI secret theft, poisoned agent update | Pinned deps/digests, scanners, signed commits, branch protection, cosign verify in agent updater, least-privilege CI tokens, no long-lived cloud creds in CI | Step 2, 13 |
| A13 | **Insider/solo-dev key loss** | Laptop theft, lost age key | Hardware-key-protected signing/age keys where possible, offline backup of age key, documented rotation runbook | Step 19 |

## 4. Residual risks accepted for v1
- Volumetric DDoS beyond provider protection.
- Docker-socket access by the agent is effectively root on that host; documented with mitigations, customer opts in.
- Single Postgres primary (RPO/RTO documented in runbook, backups tested).
- Single signer host (outage disables auto-heal, not monitoring).
