# ADR-0030: Production deployment and operations

Status: accepted (Step 18)

## Goal
Run Vel for real customers on a small number of ordinary Linux servers, with every network path, secret and image deliberate, and with the means to see problems and recover from them. No Kubernetes, no managed cloud lock-in, nothing paid.

## Design
- **One core host, workers elsewhere.** Core: Caddy, API (with scheduler and worker gateway), status-page service, PostgreSQL, Prometheus, Loki, Alloy, Grafana. Workers and browser runners are separate machines, one or more per region, so a check leaves from where the customer's users are.
- **Caddy is the only public listener** (80/443). TLS is automatic. Customer status-page domains get certificates on demand, and only after the status-page service confirms the name is a verified custom domain (`ask` endpoint), so nobody can make Vel request certificates for arbitrary names.
- **The dashboard is static files inside the Caddy image** (`vel-edge`). No Node process in production; fewer things to patch. Its security headers are the same as in development and a CI check fails if the two diverge.
- **Four networks.** `core` is internal (no route to the internet). `edge` is Caddy. `egress` is the API only: sending e-mail, webhooks, Stripe and TLS inspection need to reach out. `mgmt` is Grafana only: Docker cannot publish a port of a container that is on internal networks only (found while rehearsing the stack), so Grafana gets its own, bound to the WireGuard address. The read-only status-page service cannot reach the internet at all.
- **WireGuard for everything private.** The worker gateway (mutual TLS) and Grafana listen only on the WireGuard address. Mutual TLS is kept inside the tunnel: the tunnel limits who can try, the certificates (registered, revocable) decide who is accepted.
- **Secrets**: one sops+age file; decrypted at boot into a tmpfs; passed to containers as files (`*_FILE` settings), never as environment variables, never baked into images. Database passwords are generated, not chosen.
- **Images**: pinned by digest everywhere (third-party and our own), built and signed by the release workflow, scanned (Trivy) and shipped with an SBOM. The deploy script refuses anything that is not a digest and can verify the signature.
- **Containers**: read-only root, all capabilities dropped, `no-new-privileges`, non-root user, memory and process limits. Caddy also runs as a non-root user (65532): the container lowers the unprivileged-port floor with a sysctl so it can bind 80/443 without any capability. **Changed after the rehearsal and not re-run on Docker** (see docs/deployment.md).
- **Observability without a vendor**: the API serves `/metrics` on a private port (never on the public listener); request metrics are labelled by route pattern, never by URL, so no identifiers or tokens reach metrics. Prometheus keeps 30 days; Loki keeps 30 days of logs; Alloy redacts bearer tokens and session cookies a second time before shipping. Grafana has no sign-up, no anonymous access, no external calls.
- **Health**: distroless images have no shell, so each service binary has `-healthcheck`. `/healthz` means the process is alive; `/readyz` means it can reach the database.
- **Operations as code**: `scripts/deploy-core.sh` (checked sequence), `backup-prod.sh` (encrypted while written, retention), systemd units for secrets and backups, runbooks for deploy, key rotation, outages, incidents.

## Decisions and alternatives
| Decision | Alternative | Why |
|---|---|---|
| Docker Compose on one host | Kubernetes | Far less to run and to get wrong at this size; the API is stateless and the stack can be split later. |
| Caddy | nginx, Traefik | Automatic certificates including on-demand with an approval hook, small config, memory-safe. |
| Static dashboard in the proxy image | Separate Node container | One fewer long-running process and no server-side rendering attack surface. |
| Postgres in a container on the core host | Managed database | Free, controllable, same everywhere; the cost is that backups and updates are yours (`backup-restore.md`). A managed database is a drop-in change of the DSN. |
| Database connection without TLS inside the host | TLS | The link never leaves the host's private bridge network. If Postgres moves to another host, switch to `sslmode=verify-full` first. |
| Alloy reading log files | Docker socket, or Promtail | The socket would give a log shipper root on the host; Promtail is end-of-life. |
| Grafana only over WireGuard | Public with login | One less internet-facing login page. |

## Attacker's view
| Goal | Attempt | What stops or limits it |
|---|---|---|
| Reach the database | Scan the host for 5432 | Not published; internal network only; firewall allows only 80/443/51820. |
| Reach the worker gateway | Connect to 8443 | Listens on the WireGuard address; even inside the tunnel it needs a registered, non-revoked client certificate. |
| Impersonate a worker | Steal a worker host's certificate | It can report only for jobs leased to it; revoke the serial and it is useless within a minute (`worker-outage.md`). |
| Get a certificate issued for an evil name | Point a domain at Vel and request TLS | The `ask` endpoint answers yes only for verified customer domains. |
| Read secrets on the host | Read disk or backups | Decrypted secrets live only in a tmpfs; backups are encrypted with a key that is not on the host; the keyring is separate from the database. |
| Read secrets from a container | Inspect the environment | Secrets are files, not environment variables; `docker inspect` shows no values. |
| Tamper with an image | Push a modified image | Deploys by digest of a signed build; the script can verify the signature; mismatched digests do not run. |
| Pivot from the status-page service | Exploit it | Read-only database role, no internet route, read-only root, no capabilities. |
| Abuse monitoring endpoints | Scrape `/metrics` from outside | Not on the public listener; Caddy answers 404 for the path. |
| Forge a client address to dodge rate limits | Send `X-Forwarded-For` | Trusted only from Caddy's subnet; Caddy overwrites it. |
| Hide an intrusion | Edit or delete logs | Logs are shipped off the container to Loki as they are written; the audit log is hash-chained and externally anchored (ADR-0022). |
| Take everything down | Overload or stop the database | 503 with retry, cached status pages keep serving (chaos drill); alerts fire on error rate, latency and pool saturation. |

## Not done (honest list)
Real certificates, real tunnels and real hosts were not exercised; see `docs/deployment.md` ("What was tested") and the UNTESTED markers in `docs/launch-checklist.md`. There is no automatic failover or database replica; recovery is from backup (RPO 24 h by default). Alert delivery to people (contact points) is yours to configure in Grafana.
