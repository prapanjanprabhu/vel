# Team lifecycle: export and deletion

## API (owner only, signed in recently)
| Route | Purpose |
|---|---|
| `GET /v1/tenant` | status (`active` or `deleting`), deletion date |
| `GET /v1/tenant/export` | one JSON file with the team's data; once per 10 minutes |
| `POST /v1/tenant/deletion` | schedule deletion; body must contain the team slug; refused while a paid subscription is live |
| `DELETE /v1/tenant/deletion` | cancel during the grace period |

## Deletion
1. Owner confirms with the slug and a fresh sign-in. API keys are revoked at once; the team is marked `deleting`; monitors, scans and notifications stop (every scheduler skips non-active teams). The owner can still sign in, but with only the deletion scopes (export, cancel).
2. **14-day grace period.** `purge_after` is set by a database trigger, not by the application, so it cannot be shortened or edited through the API role.
3. The purge task (every 10 minutes) writes a `tenant.purged` audit entry, then deletes the team row; foreign keys cascade through all team data.
4. The team's wrapped data key is gone with it: encrypted fields that remain in backups cannot be read without it (**crypto-shredding**), except TOTP secrets of deleted users, which are removed with the users.

## Export
Table-driven (`tenantlife/export.go`). A test fails when a new tenant table is neither exported nor listed as deliberately excluded (credentials, hashes, wrapped keys, raw tokens are never exported; secret columns are removed in SQL).

## Limits
Deleted teams remain in older backups until those expire (backup-restore.md). Audit entries are retained only as an anonymised hash chain.
