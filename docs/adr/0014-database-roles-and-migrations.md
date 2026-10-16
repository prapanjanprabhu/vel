# ADR-0014: Database roles, cross-tenant system work, composite foreign keys, forward-only migrations
Status: Accepted (Step 3)

## Context
Pure per-request RLS (ADR-0002) cannot express background work that is legitimately cross-tenant: the scheduler, job claiming for regional workers, result ingestion, alert delivery, partition maintenance. Plain foreign keys also bypass RLS (they run as the table owner), so a row could reference another tenant's parent.

## Decisions
1. **Four non-login, non-bypass roles** (operators grant LOGIN out-of-band; passwords never appear in migrations):
   - `vel_api`: tenant-scoped requests. Every table policy is `tenant_id = vel_current_tenant()` (identity tables use `vel_current_user()`).
   - `vel_system`: background work in the API process, used only by scheduler, worker gateway, evaluator, dispatcher and maintenance packages through a *second* connection pool. It has explicit per-table grants and a permissive policy only on the tables it needs. It has **no access** to `users`, `sessions`, credentials, `memberships`, `invitations` or `api_keys`, and cannot write `audit_log`.
   - `vel_statuspage`: column-level SELECT grants plus policies exposing only public pages, their components, verified domains, public incident updates and the status of monitors shown on public pages. No writes anywhere.
   - `vel_audit_fn`: owns the `SECURITY DEFINER` function `audit_append()`, the only write path into `audit_log`.
2. **Migration owner is separate** from all of them and is never used by a service at runtime. In production it must not be a superuser (dev Compose uses one for convenience).
3. **Composite foreign keys** `(tenant_id, child_id) -> parent(tenant_id, id)` on every tenant-owned reference. Unique indexes that guard tenant data include `tenant_id`, so a unique violation cannot reveal another tenant's rows (found and fixed by the isolation tests: `incidents_one_open_per_monitor`). Global namespaces (user e-mail, tenant slug, custom domain hostnames, status page slugs) are inherently global; responses must not disclose which one collided (enforced in Step 4 handlers).
4. **Partitions**: parents carry the policies and grants; children get none, so they cannot be queried directly. Creation/dropping goes through allow-listed `SECURITY DEFINER` functions executable only by `vel_system`.
5. **Migrations are forward-only SQL** applied by a ~150-line in-repo runner (`api/internal/dbmigrate`) with an advisory lock, one transaction per file and SHA-256 checksums that fail loudly if an applied file is edited. Rollback = restore from backup or a new corrective migration. A dependency such as goose would add features we do not need (down migrations, Go migrations) and another supply-chain surface.

## Consequences
- A bug in a system-role code path is more powerful than a tenant-scoped one; those packages are small, reviewed separately and must call `tenant.WithTx` with the tenant being acted on whenever they write tenant-visible data, including audit entries.
- Every new table must be registered through `vel_secure_table` / `vel_secure_user_table` or be added to a documented exception list; `TestEveryTableIsClassifiedAndProtected` fails otherwise.

## Rejected
`BYPASSRLS` for background jobs (an unbounded blast radius); one role for everything (a single SQL injection = full breach); down migrations (rarely safe for security-critical schema).
