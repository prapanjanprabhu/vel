# Runbook: deploy, update and roll back

Full background: `docs/deployment.md`. Everything runs on the core host as root (or a user in the `docker` group).

## Normal update
1. Find the release (tag `vX.Y.Z`): the workflow summary lists each image digest. Check that the workflow was green, including the Trivy scan.
2. Edit `/etc/vel/stack.env`: set `VEL_API_IMAGE`, `VEL_STATUSPAGE_IMAGE`, `VEL_EDGE_IMAGE`, `VEL_MIGRATE_IMAGE` to `name@sha256:...`. Keep the old values in a comment on the line above.
3. Make sure secrets are decrypted (`ls /run/vel-secrets`); after a reboot run `scripts/secrets-materialize.sh` first.
4. `VEL_COSIGN_IDENTITY_REGEXP='https://github.com/<owner>/vel/.github/workflows/release.yml@.*' bash scripts/deploy-core.sh /etc/vel/stack.env /etc/vel/secrets.enc.yaml`
5. Look at Grafana "Vel overview" for ten minutes: 5xx rate, p95 latency, pool use, error logs.

## If the smoke test fails
The script stops and the old containers are replaced already only for services that came up healthy (`--wait`). Check `docker compose --env-file /etc/vel/stack.env -f deploy/prod/compose.yml ps` and `logs api`.
- `api` unhealthy and logs mention a secret file: the secrets were not materialized, or a required one is empty.
- `api` logs "connection refused" to postgres: the database is not healthy yet or the role passwords are not set (`scripts/db-roles.sh`).
- Caddy cannot get a certificate: DNS does not point at this host yet, or port 80 is blocked (the HTTP challenge needs it).

## Roll back
Put the previous digests back in `stack.env` and run the script again. Migrations are not reversed: the previous release must work with the newer schema (that is the compatibility rule for every migration). If a migration itself was wrong, restore from backup (`backup-restore.md`).

## After a reboot
1. WireGuard comes up (`wg show`).
2. `scripts/secrets-materialize.sh` (a systemd unit should run it before Docker).
3. `docker compose ... up -d` (the containers restart by themselves once secrets exist).

## Backups
Run `scripts/backup-prod.sh` daily from a systemd timer (`deploy/systemd/`), copy the encrypted files off the host, and run the restore drill monthly (`backup-restore.md`).
