# Runbook: rotating keys and secrets

Rotate on a schedule (envelope key yearly) and **immediately** when a secret may have been exposed. Never put a secret in a command line, ticket or chat; use the secrets store (sops + age) and `*_FILE` variables.

## Envelope key (`VEL_KEYRING`, `VEL_KEYRING_ACTIVE`)
It wraps every team's data key and the TOTP secrets. Tested by `api/cmd/velkeys` (`TestRewrapMovesEverythingToTheNewKeyAndOnlyThen`).
1. Generate a new 32-byte key on a trusted machine (`openssl rand -hex 32`), store it in the secrets store as `k2`.
2. Set `VEL_KEYRING=k1:<old>,k2:<new>` and `VEL_KEYRING_ACTIVE=k2`; deploy the API and workers. New data uses k2; old data still opens with k1.
3. `velkeys status` (needs `VEL_MIGRATE_DSN`, the keyring variables): shows how many values sit under each key.
4. `velkeys rewrap -n` for a dry run, then `velkeys rewrap`. It is safe to repeat and safe while the API is running: a row is only changed if nobody modified it meanwhile.
5. `velkeys status` must show **0 under k1**. Exit code 1 means some value could not be opened; do not continue.
6. Remove k1 from `VEL_KEYRING`, deploy. Keep k1 in the offline archive until the oldest backup that needs it has expired (backups hold values wrapped by k1).
**If k1 is compromised**: do steps 1-6 at once, then treat backups older than the rotation as readable by the attacker.

## Other secrets
| Secret | How | Effect |
|---|---|---|
| `VEL_CSRF_KEY` | replace, deploy | all sessions' CSRF tokens and IP/UA hashes change: users sign in again |
| Database passwords (`vel_api`, `vel_system`, `vel_statuspage`, ...) | `ALTER ROLE ... PASSWORD`, update DSN secrets, restart | brief errors while old connections drain |
| `VEL_STRIPE_WEBHOOK_SECRETS` | add the new secret next to the old (comma-separated), deploy, switch in the Stripe dashboard, remove the old | no missed events |
| Worker/runner mTLS certificates | issue new, deploy, revoke the old serial (`UPDATE workers SET revoked_at = now() WHERE serial = ...`) | effective within about a minute |
| mTLS CA | new CA, issue all certificates, switch the gateway trust, retire the old CA | planned window |
| age backup key | generate a new pair, change the recipient in the backup job, keep the old private key until old backups expire | |
| API keys of a team | owner revokes in Settings | |

## Checks after any rotation
`/readyz` 200; sign in with TOTP; a status page loads; a worker reports a result; `bash scripts/backup-drill.sh` still passes.
