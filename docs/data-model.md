# Vel — Data Model (Step 1)

Conceptual model. Exact DDL, constraints, RLS policies and tests land in Step 3.

## 1. Conventions
- IDs: UUIDv7 (time-ordered) generated in the application; `uuid` type.
- Every tenant-owned table has `tenant_id uuid NOT NULL REFERENCES tenants(id)` and an RLS policy `USING (tenant_id = current_setting('app.tenant_id')::uuid)`; `FORCE ROW LEVEL SECURITY`.
- Tenant is set per transaction: `SELECT set_config('app.tenant_id', $1, true)` (equivalent to `SET LOCAL`). Missing setting → policy evaluates to no rows (use `current_setting('app.tenant_id', true)` and a NULL-safe comparison).
- Timestamps `timestamptz`, UTC. Secrets columns are `bytea` ciphertext + `key_id` (envelope encryption, ADR-0008).
- **Documented exceptions to "every table has tenant_id"** (global/identity tables, access mediated by dedicated policies/functions): `users`, `webauthn_credentials`, `totp_credentials`, `recovery_codes`, `sessions` (user-scoped, carry an *active* tenant), `plans`, `regions`, `audit_anchors` (global Merkle roots), `schema_migrations`. A user can belong to several tenants via `memberships` (which is tenant-scoped).

## 2. DB roles
| Role | Purpose | Notes |
|---|---|---|
| `vel_owner` | Owns schema, runs migrations | Never used by services |
| `vel_api` | Tenant-scoped API requests | NOSUPERUSER, NOBYPASSRLS; read-only on audit tables |
| `vel_system` | Background work (scheduler, worker gateway, dispatcher, maintenance) | Separate pool; no access to users/sessions/credentials/api_keys; cannot write `audit_log` (ADR-0014) |
| `vel_statuspage` | Status page service | Column-level SELECT + public-only policies, no writes (implemented without views) |
| `vel_audit_fn` | Owner of `audit_append()` SECURITY DEFINER | Only role that can INSERT into `audit_log` |
| `vel_backup` | Logical backups | Read-only |
Workers, browser-runner and agents have **no** DB role.

Implemented in `/migrations` (Step 3). Differences from this conceptual model: composite `(tenant_id, id)` foreign keys on every tenant reference; `tenants` is protected by `id = vel_current_tenant()`; the audit hash formula is documented in `0007_audit_billing.sql` and mirrored by `api/internal/isolation/audit_test.go`.

## 3. ER overview (key tables)

```mermaid
erDiagram
  tenants ||--o{ memberships : has
  users ||--o{ memberships : joins
  users ||--o{ webauthn_credentials : owns
  users ||--o{ sessions : has
  tenants ||--o{ api_keys : issues
  tenants ||--o{ monitors : owns
  monitors ||--o{ check_results : produces
  monitors ||--|| monitor_state : has
  monitors ||--o{ maintenance_window_monitors : covered_by
  tenants ||--o{ maintenance_windows : defines
  tenants ||--o{ alert_channels : configures
  monitors ||--o{ alert_routes : notifies_via
  alert_channels ||--o{ alert_routes : used_by
  alert_routes }o--|| escalation_policies : escalates_with
  monitors ||--o{ incidents : triggers
  incidents ||--o{ incident_events : timeline
  incidents ||--o{ incident_public_updates : published
  incidents ||--o| postmortems : documents
  incidents ||--o{ notification_deliveries : sends
  oncall_schedules ||--o{ oncall_rotations : has
  oncall_schedules ||--o{ oncall_overrides : has
  escalation_policies ||--o{ escalation_steps : has
  tenants ||--o{ status_pages : publishes
  status_pages ||--o{ status_page_components : shows
  status_pages ||--o{ custom_domains : served_on
  tenants ||--o{ agents : enrolls
  agents ||--o{ metric_samples : reports
  agents ||--o{ autoheal_tasks : receives
  tenants ||--o{ synthetic_checks : defines
  synthetic_checks ||--o{ synthetic_runs : runs
  synthetic_checks ||--o{ synthetic_variables : uses
  tenants ||--o{ watched_domains : verifies
  watched_domains ||--o{ dns_snapshots : records
  watched_domains ||--o{ ct_findings : alerts
  tenants ||--o{ audit_log : chained
  tenants ||--|| subscriptions : billed
```

## 4. Tables by module

### Identity and access (Step 3–4)
| Table | Key columns / notes |
|---|---|
| `tenants` | id, name, slug, plan_id, status, deleted_at, `dek_wrapped` (per-tenant data key, wrapped by KEK) |
| `users` | id, email (citext, unique), password_hash (Argon2id, nullable if passkey-only), email_verified_at, locked_until, failed_attempts |
| `memberships` | tenant_id, user_id, role ∈ owner/admin/member/viewer, unique(tenant_id,user_id) |
| `webauthn_credentials` | user_id, credential_id, public_key, sign_count, transports, name |
| `totp_credentials` | user_id, secret_enc, confirmed_at |
| `recovery_codes` | user_id, code_hash (Argon2id), used_at |
| `sessions` | id_hash, user_id, active_tenant_id, csrf_hash, created_at, last_seen_at, expires_at, ip_hash, ua_hash |
| `api_keys` | tenant_id, prefix, key_hash, role, scopes, last_used_at, expires_at, revoked_at (shown once) |
| `invitations` | tenant_id, email, role, token_hash, expires_at |

### Core: monitors (Step 5–7)
| Table | Notes |
|---|---|
| `monitors` | tenant_id, type ∈ http/keyword/ssl/tcp/heartbeat, target (validated), interval_s, timeout_s, config JSONB (schema-validated per type), regions[], paused, next_run_at |
| `monitor_state` | monitor_id, status ∈ up/down/unknown, since, last_region_results JSONB, consecutive counters |
| `jobs` | id, kind, region, monitor_id/payload, run_at, lease_id, lease_expires_at, attempts, status — **the SKIP LOCKED queue**, index on (region, status, run_at) |
| `check_results` | **partitioned daily by `checked_at`**; tenant_id, monitor_id, region, ok, status_code, latency_ms, ttfb_ms, error_class, cert_not_after, bytes |
| `check_rollups_hourly` | tenant_id, monitor_id, hour, region, up_count, total, p50/p95 latency (kept 400 d) |
| `heartbeats` | monitor_id, token_hash, expected_every_s, grace_s, last_ping_at |
| `maintenance_windows`, `maintenance_window_monitors` | tenant_id, starts_at, ends_at, rrule-lite (none in v1: one-off + weekly), suppress_alerts |

### Alerting (Step 8)
| Table | Notes |
|---|---|
| `alert_channels` | tenant_id, kind ∈ email/telegram/slack/webhook, config_enc (bytea), verified_at |
| `alert_routes` | monitor/tenant → channel or escalation policy, min_severity |
| `notification_deliveries` | tenant_id, incident_id, channel_id, dedup_key (unique), status, attempts, last_error (scrubbed), next_attempt_at |

### Incidents and on-call (Step 7, 9)
| Table | Notes |
|---|---|
| `incidents` | tenant_id, monitor_id?, title, severity, state ∈ open/acknowledged/mitigated/resolved, owner_user_id, opened_at, resolved_at |
| `incident_events` | incident_id, at, actor, kind, body (timeline source for postmortem) |
| `incident_public_updates` | incident_id, status_page_id, body (sanitized), published_at |
| `postmortems` | incident_id, draft (generated), root_cause, impact, action_items JSONB, published |
| `oncall_schedules` | tenant_id, name, time_zone (IANA) |
| `oncall_rotations` | schedule_id, user order, shift_length, handoff_time, start_at |
| `oncall_overrides` | schedule_id, user_id, starts_at, ends_at |
| `escalation_policies`, `escalation_steps` | policy_id, step_no, target (user/schedule/channel), wait_minutes |
| `signed_links` | id (random), tenant_id, incident_id, action, recipient_ref, expires_at, used_at — single-use (A8) |

### Status pages (Step 11)
| Table | Notes |
|---|---|
| `status_pages` | tenant_id, slug, title, logo_asset_id, public (bool) |
| `status_page_components` | page_id, monitor_id, display_name, order |
| `custom_domains` | tenant_id, page_id, hostname (unique), verification_token, verified_at, last_checked_at |
| `public_status_view`, `public_incident_view` | **views** granted to `vel_statuspage` only |

### Agent, metrics, auto-heal (Step 13–14)
| Table | Notes |
|---|---|
| `agents` | tenant_id, name, token_hash, cert_fingerprint, enrolled_at, last_seen_at, version, revoked_at |
| `enrollment_tokens` | tenant_id, token_hash, expires_at, used_at |
| `metric_samples` | **partitioned daily**; tenant_id, agent_id, at, cpu, mem, disk (per mount array), load1/5/15, net_rx/tx, containers JSONB |
| `metric_rollups_5m` | downsampled, kept 90 d |
| `autoheal_tasks` | tenant_id, agent_id, action ∈ 4 types, target, nonce, iat, exp, dry_run, approved_by, status, signature |
| `autoheal_results` | task_id, outcome, detail (capped), agent_signature |
| `signing_keys` | key_id, public_key, status ∈ active/retiring/revoked (public part only; private key lives with signer) |

### Synthetic (Step 16)
`synthetic_checks` (tenant_id, steps JSONB validated against schema, limits), `synthetic_variables` (name, value_enc, secret bool), `synthetic_runs` (partitioned; ok, timings, web-vitals, screenshot_object_key on failure).

### Security watch (Step 15)
`watched_domains` (tenant_id, hostname, verification method/token, verified_at), `dns_snapshots`, `ct_findings`, `tls_grades`, `header_scans`, `port_snapshots`, `content_hashes`, `weekly_digests`.

### Audit (Step 12)
| Table | Notes |
|---|---|
| `audit_log` | tenant_id, seq (per-tenant monotonic), at, actor_kind/id, action, resource, `payload_enc`, `prev_hash`, `entry_hash = SHA256(prev_hash ‖ canonical(entry))`, unique(tenant_id, seq). INSERT only via `audit_append()`. |
| `audit_batches` | hour, merkle_root, leaf_count, ots_proof (global; not tenant-scoped) |
| `audit_anchors` | batch → OpenTimestamps proof status |

### Billing and ops (Step 17)
`plans` (limits), `subscriptions` (tenant_id, provider ids, status), `billing_events` (provider_event_id **unique** → idempotency), `usage_counters`.

## 5. Retention (documented for the privacy requirement)
| Data | Retention |
|---|---|
| check_results raw | 7 days |
| check_rollups_hourly | 400 days |
| metric_samples raw | 7 days |
| metric_rollups_5m | 90 days |
| synthetic_runs + screenshots | 30 days |
| incidents, postmortems | until tenant deletion |
| sessions | absolute 30 d / idle 7 d |
| audit_log | life of tenant; payload crypto-shredded on deletion, hash chain retained |
| notification_deliveries | 90 days |
| Tenant deletion | soft-delete 14 days → hard delete + key destruction; export available any time (JSON/zip) |

## 6. Partitioning
Daily range partitions on `check_results`, `metric_samples`, `synthetic_runs`. A Go maintenance job (ADR-0012) pre-creates 3 days ahead and drops expired partitions (`DROP`, not `DELETE`). Partition parents carry the same RLS policies; tests assert new partitions inherit protection.
