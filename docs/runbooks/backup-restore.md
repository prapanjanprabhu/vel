# Runbook: backup and restore

## What is protected
One PostgreSQL database holds everything (teams, monitors, results, incidents, the encrypted secrets, the audit log with its hash chains). Backups are `pg_dump` custom-format files, **encrypted with age before they leave the database host**.

| Item | Where | Notes |
|---|---|---|
| Database dump | encrypted file, stored off the host | Daily; keep 7 daily + 4 weekly + 12 monthly |
| age **private** key | offline (password manager + paper copy in a safe place), **never** on the database host or in the repo | Without it the backups are unreadable: this is the single most important secret |
| age **public** key (recipient) | in the backup job's configuration | Safe to store with the job |
| Envelope key (`VEL_KEYRING`), link key, CSRF key, mTLS CA | the secrets store (sops + age) | **A restored database is useless without the envelope key**: encrypted columns cannot be read. Back it up separately and test it. |

## Proving it works: the drill (do it monthly, and after any schema change)
```
bash scripts/backup-drill.sh
```
It takes a backup, encrypts it with a throwaway key, restores it into a scratch database, and checks: every table has the same row count; row-level security is enabled and forced on the same tables; the application roles have the same grants; the migration state is the same; **every team's audit hash chain still verifies offline with `velaudit`**; and a deliberately altered chain is detected. It prints the recovery time. Record the result in the table at the bottom of this page.

Last measured (development database, about 0.5 MB encrypted): backup 4 s, decrypt + restore 6 s, all 69 tables equal, 17 audit chains verified, tampering detected.

## Restoring production
1. **Stop writers** (`api`, workers, `statuspage` can stay up serving cache). Announce the maintenance window; the status page shows it.
2. Get the newest good encrypted dump and the age private key (offline).
3. Create a fresh database (never restore over the damaged one; keep it for forensics):
   `createdb vel_restore`
4. `age -d -i key.txt backup.dump.age | pg_restore -d vel_restore --exit-on-error`
5. **Verify before switching**: run the checks of the drill against `vel_restore` (row counts against the last known counts, `velaudit chain` on a few teams, `SELECT max(version) FROM schema_migrations`).
6. Run migrations forward if the dump is older than the deployed code: `go run ./cmd/migrate`.
7. Point the services at the restored database (DSN secrets), start the API, then workers. Check `/readyz`, sign in, open a status page.
8. Anything written after the backup time is lost (the **recovery point**). Re-send alerts, check heartbeats, and tell affected teams what window is missing.
9. Rotate the database passwords if the old database may have been compromised (key-rotation.md).

## Targets
| | Target | Basis |
|---|---|---|
| Recovery point (RPO) | 24 hours (daily dump); 5 minutes if WAL archiving is enabled | Decide with the launch checklist |
| Recovery time (RTO) | 1 hour for data up to 10 GB | Measured restore speed is far faster; the time is dominated by deciding, not copying |

## Deleted teams and backups
A team that was deleted (14-day grace, then purged) **remains in older backups** until they expire (at most 12 months). Its encrypted fields stay readable with the envelope key. If a deletion request must also cover backups, restore the oldest affected backup into a scratch database, run the purge there, and re-take the backup; document the decision. Never restore a deleted team's data into production.

## Drill log
| Date | Result | Restore time | Notes |
|---|---|---|---|
| 2026-10-26 | PASS | 6 s | first drill; found and fixed nothing in the backup path |
