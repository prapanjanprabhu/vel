# Deploying Vel to production

This is the plain guide. The reasons behind each choice are in `docs/adr/0030-production-deployment.md`; the day-to-day steps are in `docs/runbooks/deploy.md`; what to check before opening to customers is `docs/launch-checklist.md`.

## What runs where

```
 Internet ──443──► [ core host ]                                     [ worker host, per region ]
                    caddy ──► api ──┐                                  worker ──mTLS over WireGuard──► api gateway :8443
                      │           ├──► postgres (private network)
                      └─► statuspage ┘                                [ runner host, per region ]
                    prometheus, loki, alloy, grafana (private)          browser runner (own host, own firewall)
```

| Piece | Where | Reachable from |
|---|---|---|
| **caddy** (`vel-edge` image: Caddy + the static dashboard) | core | the internet, ports 80/443 only |
| **api** (+ scheduler, worker gateway) | core | caddy (HTTP), workers (mTLS gateway on the WireGuard address only), Prometheus (metrics on a private port) |
| **statuspage** (read-only service) | core | caddy only |
| **postgres** | core | api, statuspage, migrations; no published port |
| **prometheus / loki / alloy / grafana** | core | each other; Grafana only over WireGuard (`10.8.0.1:3000`) |
| **worker** | each region | calls the gateway over WireGuard; no database, no secrets except its certificate |
| **browser runner** | its own host | calls the gateway over WireGuard; egress firewall (`deploy/browser-runner/egress.sh`) |

Four Docker networks on the core host: `edge` (caddy to the internet), `core` (internal: no route out), `egress` (api only: e-mail, webhooks, Stripe and TLS inspection need to go out) and `mgmt` (Grafana only, because Docker cannot publish a port of a container that is only on an internal network; the port is bound to the WireGuard address). The status-page service has no route to the internet at all.

## Files

| File | Purpose |
|---|---|
| `deploy/prod/compose.yml` | the core stack, every image pinned by digest, read-only, no capabilities, resource limits |
| `deploy/prod/env.example` | non-secret settings (host names, images, addresses); copy to `/etc/vel/stack.env` |
| `deploy/prod/worker.yml` | one regional worker |
| `deploy/caddy/` | `Caddyfile` and the `vel-edge` Dockerfile |
| `deploy/wireguard/*.template` | WireGuard configs for the core and for workers |
| `deploy/observability/` | Prometheus config and alert rules, Loki, Alloy, Grafana provisioning and the overview dashboard |
| `scripts/secrets-init.sh`, `secrets-materialize.sh`, `db-roles.sh` | create, decrypt and apply secrets |
| `scripts/deploy-core.sh` | the whole deploy in one checked sequence |
| `scripts/check-deploy.sh` | validates all of the above (runs in CI) |

## Secrets (sops + age)

Secrets live in one file, `secrets.enc.yaml`, encrypted with [sops](https://github.com/getsops/sops) for an [age](https://github.com/FiloSottile/age) key. The encrypted file is safe to keep in a private backup; **the age private key is not**: it exists on your laptop (offline copy) and in `/root/.config/sops/age/keys.txt` on the core host, mode 0400.

1. On your laptop: `age-keygen -o key.txt` (keep it), then `bash scripts/secrets-init.sh <public key> secrets.enc.yaml`. It generates the database passwords, the envelope keyring, the CSRF and link keys and the Grafana password, and prints none of them.
2. Create the worker CA and the gateway certificate with `velca` (`vel-ca` image), then add them with `sops secrets.enc.yaml`: `gateway_cert`, `gateway_key`, `gateway_client_ca`. Add `smtp_password`, and the two Stripe values if you bill.
3. Copy `secrets.enc.yaml` to `/etc/vel/` on the core host. At every boot (a systemd unit, `ExecStart=` the script) run `bash scripts/secrets-materialize.sh /etc/vel/secrets.enc.yaml /run/vel-secrets`; the target must be a tmpfs, which the script checks. Decrypted values therefore exist only in memory and never reach the disk or a backup.

Rotating any of them: `docs/runbooks/key-rotation.md`.

## First deployment, step by step

1. **Host**: a Linux server (Ubuntu 24.04 LTS or Debian 13), Docker Engine with the compose plugin, `wireguard-tools`, `sops`, `age`, `cosign`. Firewall: allow 80, 443 (tcp+udp) and 51820/udp in; nothing else. SSH only from your WireGuard address or a fixed IP, key login only.
2. **DNS**: `app.<domain>` and `status.<domain>` (A/AAAA) to the core host. Customer status-page domains are CNAMEs to `status.<domain>`; Caddy gets their certificates on demand.
3. **WireGuard**: generate keys on each machine (`umask 077; wg genkey | tee private.key | wg pubkey > public.key`), fill the templates in `deploy/wireguard/`, `systemctl enable --now wg-quick@wg0`.
4. **Secrets**: as above.
5. **Settings**: `cp deploy/prod/env.example /etc/vel/stack.env`, set host names, e-mail, WireGuard address and the **digests** of the signed release images (from the release workflow summary; verify them: `docs/release.md`).
6. `bash scripts/deploy-core.sh /etc/vel/stack.env /etc/vel/secrets.enc.yaml`. It refuses tags that are not digests, optionally verifies the cosign signature (`VEL_COSIGN_IDENTITY_REGEXP`), starts the database, runs migrations in a read-only container, sets the database role passwords, starts everything, and then requests `/readyz`, the sign-in page and the status page through Caddy.
7. Register the first team in the browser, enrol TOTP, and add Vel's own `https://app.<domain>/readyz` as a monitor on a status page hosted **somewhere else**. A monitoring system that only watches itself from the same host tells you nothing when that host is down.
8. Workers and runners: issue each a certificate with `velca issue-worker`, copy it, start `deploy/prod/worker.yml` (or the runner compose file); they appear in the dashboard within a minute.

## Updating

Same script with new digests in `stack.env`. Migrations run before the new containers start and must stay compatible with the previous release for one version (see `docs/release.md`). Rolling back is putting the old digests back.

## What was tested, and what was not

Tested on a development machine with Docker Desktop (`bash scripts/check-deploy.sh`, and a rehearsal of the whole core stack with local images, local certificates, `localhost` names and a local database): compose files, Caddyfile (validated by Caddy), Prometheus config and rules, Loki, Alloy and Grafana configs, secrets creation and decryption with real sops and age, migrations in the hardened container, role passwords, API health checks, requests through Caddy (dashboard, API, status page, headers, 404 page, `/metrics` not public), Prometheus scraping the API, Grafana provisioning, and an anonymous Grafana request being refused.

**Re-verified after the first rehearsal:** the Caddy `/metrics` handler (Prometheus shows the `caddy` target up, 56 `caddy_*` series, other paths 404, `/metrics` 404 from outside), the `mgmt` network (Grafana is published on its address), and the non-root Caddy container (uid 65532, all capabilities dropped). Two things this found: the official Caddy binary carries a file capability that makes it refuse to start when every capability is dropped (the Dockerfile now strips it), and an existing root-owned `caddy_data` volume is unreadable by the non-root user: on a host that already ran an older edge image, `chown -R 65532:65532` the volume first, or start with a fresh volume.

**Not tested** (needs a real server, real DNS or real accounts): Let's Encrypt issuance and renewal, on-demand certificates for customer domains, WireGuard tunnels (no `wg` available), the gateway over a real tunnel, Alloy reading real container logs (Docker Desktop does not expose `/var/lib/docker/containers`), the egress firewall script, the systemd units, the release workflow (image build, scan, signing), sending real e-mail, and the sops file on a real tmpfs. The launch checklist turns each of these into a step you do once and tick.
