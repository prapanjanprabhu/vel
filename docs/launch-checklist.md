# Launch checklist

Tick every line before real customers or real data. "Verify" means you ran the command and looked at the result, not that someone said it works. Items marked **UNTESTED** were never exercised during development (no real server, domain or account) and are the most likely to surprise you: do them in a staging setup first.

## 1. Before touching a server
- [ ] CI is green on `main`, including the `deploy`, `security` and image jobs.
- [ ] A release tag exists and its workflow finished: images built, Trivy clean, SBOM attached, signatures present. **UNTESTED** (`release.yml` has not run against real GitHub yet): run it once on a pre-release tag (`v0.1.0-rc1`) and fix what breaks.
- [ ] `docs/hardening.md` known gaps reviewed. Decide each: fix before launch, or accept in writing.
- [ ] Password reset works end to end with your real SMTP provider (request a link for a test account, receive it, finish it). The support process for a lost authenticator **and** recovery codes is .
- [ ] `web/public/.well-known/security.txt`: real contact address, expiry date in the future. Mailbox exists and is monitored.
- [ ] Legal basics for your jurisdiction (terms, privacy policy, data-processing terms, sub-processor list). Not code; do not skip.

## 2. Accounts and DNS
- [ ] Domain registered; registrar account has 2FA; auto-renew on.
- [ ] `app.` and `status.` records point at the core host; `CAA` record limits issuance to Let's Encrypt (`0 issue "letsencrypt.org"`).
- [ ] An e-mail provider with SPF, DKIM, DMARC set for the sending domain. Send yourself an alert and read the headers.
- [ ] If you bill: payment-provider account in test mode first; webhook endpoint `https://app.<domain>/v1/billing/webhook/stripe` registered; signing secret in the secrets file. Run `scripts/billing-simulate.mjs` against staging. **UNTESTED against live Stripe.**

## 3. Servers
- [ ] OS patched; automatic security updates on; SSH key-only, no root login, reachable only from WireGuard or a fixed address.
- [ ] Firewall: inbound 80, 443/tcp+udp, 51820/udp only. Verify from outside: `nmap -Pn <host>` shows nothing else. The worker gateway (8443), Grafana (3000), Postgres (5432), Prometheus (9090) must NOT answer from the internet.
- [ ] WireGuard up on every host; a worker can reach `10.8.0.1:8443`; the internet cannot. **UNTESTED** (no `wg` during development).
- [ ] The browser-runner host has `deploy/browser-runner/egress.sh` applied and its verification commands pass (internal ranges and the cloud metadata address are unreachable from the runner). **UNTESTED** (needs root).
- [ ] `/run/vel-secrets` is a tmpfs; `vel-secrets.service` runs before Docker after a reboot. **UNTESTED** (systemd units not run on a real host): reboot the machine once and confirm everything comes back by itself.

## 4. Secrets and keys
- [ ] `secrets.enc.yaml` created with `scripts/secrets-init.sh`; age private key stored offline (two copies, different places) and on the host with mode 0400.
- [ ] The envelope keyring's `k1` is backed up with the age key, separately from database backups. Without it a restored database cannot be read.
- [ ] Worker CA key (`ca.key`) stored offline; only the gateway certificate and worker certificates leave the CA machine.
- [ ] No secret in `stack.env`, in shell history, or in a ticket. `git grep -i -E 'password|secret|key' -- deploy` finds only placeholders.

## 5. First deployment
- [ ] `scripts/deploy-core.sh` finished with all smoke tests green; digests in `stack.env` match the signed release.
- [ ] TLS: `https://app.<domain>` has a valid public certificate (Let's Encrypt) and HTTP redirects to HTTPS. **UNTESTED** (rehearsal used Caddy's local CA). Run a TLS scan (`testssl.sh` or SSL Labs): expect A or better.
- [ ] Headers: `curl -I https://app.<domain>/login` shows the CSP, HSTS, COEP/COOP/CORP, `X-Frame-Options`.
- [ ] A customer domain: add a CNAME to `status.<domain>`, verify it in the dashboard, confirm a certificate is issued only after verification and that an unverified name gets none. **UNTESTED.**
- [ ] `https://app.<domain>/metrics` is 404 from the internet; Prometheus targets are all up; Grafana "Vel overview" shows traffic; Grafana reachable only through WireGuard.
- [ ] Logs reach Loki: query `{service=~"vel-.*"}` shows lines from api and caddy. **UNTESTED on a real host** (Docker Desktop does not expose container log files).
- [ ] Register the first team; enrol TOTP; create a monitor; a worker reports; an alert e-mail arrives.

## 6. Recovery
- [ ] `scripts/backup-prod.sh` runs from the timer; files appear off the host.
- [ ] **Restore drill on a separate machine** from the off-host copy, using only the offline age key and the keyring. Time it. Record it in `docs/runbooks/backup-restore.md`.
- [ ] Run `scripts/chaos-drill.sh` against staging, not production. Confirm alerts fire and the status page keeps serving.
- [ ] Kill the core host's network for 5 minutes in staging: workers retry, nothing is lost, status pages show stale-but-served copies.
- [ ] Alert delivery: an alert from Grafana/Prometheus reaches a human (contact point configured). A watcher **outside** the core host monitors `https://app.<domain>/readyz` and `https://status.<domain>/healthz`.
- [ ] Runbooks read by whoever is on call: `incident-response`, `database-outage`, `backup-restore`, `key-rotation`, `worker-outage`, `vulnerability-handling`, `deploy`.

## 7. Security
- [ ] `bash scripts/check.sh sec` clean; `osv-scanner` and Trivy on the released images clean.
- [ ] ZAP baseline against staging (`docs/hardening.md`); consider an authenticated active scan and an outside penetration test before storing customer secrets at scale. **Not done:** only passive baseline was run.
- [ ] Rate limits and the login throttle verified against staging with the k6 script (`scripts/k6/load.js`), at a load you expect on day one.
- [ ] Tenant isolation: run `go test ./internal/isolation` against the production schema's migration set (CI does; also after each migration).
- [ ] Admin access to the database: a named list of people, each with their own role, no shared passwords.

## 8. Go / no-go
Launch only when sections 1 to 7 are ticked or each open item has an owner and a written acceptance. Keep this file in the repository and tick it in a pull request, so the record has a date and an author.
