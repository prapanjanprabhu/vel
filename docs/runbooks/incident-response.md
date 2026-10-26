# Runbook: security incident response (for Vel itself)

Use this when you suspect that Vel, its data, its keys or its infrastructure were accessed or changed by someone who should not have been able to. It is written for a small team (one person on call). Read it once before you need it.

## 0. First ten minutes
1. **Write down the time you noticed** and what you saw. Keep a running log (a text file is fine; do not rely on memory). Every action below gets a timestamp.
2. **Do not delete or "clean up" anything yet.** Evidence lives in logs, the audit log and the database. Take snapshots first (step 3).
3. **Decide the severity**:
   | Severity | Examples | Response time |
   |---|---|---|
   | **Critical** | Customer data read or changed by an outsider; signing, encryption or database credentials exposed; a worker or browser-runner escape; cross-tenant access confirmed | Start now; all other work stops |
   | **High** | A vulnerability that is exploitable but not exploited; suspicious logins on an owner account; leaked non-production secret | Same day |
   | **Medium** | A dependency advisory that affects Vel; failed attack traffic at unusual volume | Within 3 days |
   | **Low** | Hardening gaps without an attack path | Normal planning |

## 1. Contain
Choose the least destructive action that stops the harm. Each is reversible unless stated.
| Situation | Action |
|---|---|
| One account is suspect | Disable the user (`UPDATE users SET disabled_at = now()`), then `logout-all` for that user. Sessions end immediately. |
| One team is suspect | Set the team to `suspended` (`UPDATE tenants SET status = 'suspended' WHERE id = ...`): its sessions and keys stop working at once. |
| A worker or runner certificate is suspect | Revoke it: `UPDATE workers SET revoked_at = now() WHERE serial = '<hex>'`; effective within the gateway cache TTL (about a minute). Stop the host. |
| API keys leaked | Revoke the keys (owner can in Settings; operator: `UPDATE api_keys SET revoked_at = now()`). |
| The API process itself may be compromised | Stop it, snapshot the host, rotate secrets (step 4), redeploy from a signed image (verify with `cosign verify`), restore the database only if data was altered (see backup-restore.md). |
| Public status pages defaced | They are read-only and cached; stop the `statuspage` service, find the cause (a team admin account, or the database), fix, restart. Pages cannot execute script (strict CSP) and carry no cookies. |

## 2. Preserve evidence
- `docker logs` / journald for every service for the incident window (they are structured JSON; secrets are redacted by design).
- A database snapshot: `bash scripts/backup-drill.sh` shows the procedure; use a **separate** backup file, do not overwrite the scheduled one.
- The audit log: export each affected team's chain (`GET /v1/audit/export`) and verify it offline (`velaudit chain`). **A chain that verifies and matches a Bitcoin-anchored batch cannot have been rewritten since that batch**; a chain that fails tells you the exact first altered entry.
- Caddy access logs, firewall logs, cloud provider audit logs.

## 3. Find the scope
Questions to answer, in order: how did they get in; what could that access reach; what did it actually touch; how long were they there.
- Audit log: unusual logins, role changes, API-key creation, new notification channels (exfiltration path), status-page and domain changes.
- Database: `billing_events`, `sessions` (last_seen), `api_keys.last_used_at`, `workers.last_seen_at`.
- Remember the isolation design: a tenant-scoped database role cannot read another tenant's rows (forced row-level security), workers have no database access, the status-page service is read-only and sees only public data. State which of those boundaries held.

## 4. Eradicate and recover
- Rotate whatever may have been exposed, using `key-rotation.md` (envelope key, link key, session/CSRF keys, mTLS CA and certificates, webhook secrets, database passwords, age keys).
- Fix the cause (patch, configuration, access). Add a regression test (`api/internal/hardening` is the place for whole-API checks).
- Redeploy from a verified, signed image. Confirm with the chaos and backup drills that recovery still works.
- Re-enable suspended accounts and teams one at a time.

## 5. Tell people
- **Customers**: if their data was or may have been accessed, tell the affected team owners without delay: what happened, what data, what you did, what they should do (rotate any credentials they stored in Vel: notification webhooks, test-account values).
- **Regulators**: in the EU/UK a personal-data breach that is likely to risk people's rights must be reported to the supervisory authority within **72 hours** of becoming aware. India's DPDP rules require notifying the Data Protection Board and affected people. Check the rules that apply to your customers; keep the decision and its reasoning in the log.
- **Reporter**: if the issue came through `security.txt`, acknowledge within 72 hours and credit them if they wish.

## 6. After
Within a week write a short post-incident review (timeline, cause, what worked, what did not, actions with owners and dates). Update this runbook, the threat model (`docs/threat-model.md`) and the tests. Record accepted residual risks in `docs/hardening.md`.
