# ADR-0026: Sandboxed browser checks (Step 14)

Status: accepted · Date: 2026-10-20

## Context
Customers want "can a user log in and reach the dashboard" checks. That means running a real browser against a site, driven by instructions a tenant wrote, with a test account's credentials. It is the riskiest thing Vel does: untrusted pages are rendered, and the tenant controls the script. The runner must never become a way into Vel's network, another tenant's data, or the customer's other systems.

## Decisions
1. **Steps are data, not code.** A check is JSON with at most 20 steps from a closed list: `goto` (a path, never a URL), `click`, `fill`, `press` (six keys), `expect_text`, `expect_url`, `expect_visible`, `wait_ms` (≤ 5 s). No JavaScript evaluation, no file upload or download, no arbitrary URLs. Selectors are CSS or `text=`; `xpath`, `js=`, `internal:`, chained `>>` and `role=` engines are refused. The same rules exist twice, in `pkg/synthetic` (API) and `browser-runner/src/spec.mjs` (runner), and both are tested against one shared case file, so they cannot drift apart.
2. **Verified domains only.** A check belongs to a verified watched domain (Step 13). It is scheduled only while the domain stays verified (re-checked when queued and when claimed), and it can visit only that exact host.
3. **Three layers keep a run on the host.**
   - *Browser pin:* before launch the runner resolves the host once, refuses the whole name if any answer is private, loopback, link-local, metadata, CGNAT, multicast or reserved (IPv4, IPv6 and IPv4-in-IPv6), and starts Chromium with `--host-resolver-rules=MAP host ip, MAP * ~NOTFOUND`. The browser can resolve nothing else, so DNS rebinding and `evil.example → 10.0.0.1` have no effect. IP-literal URLs bypass resolver rules, so:
   - *Request policy:* every request, including from page scripts, passes `context.route`: https only, port 443, no credentials, no IP literals, host equal to the verified host. WebSockets are checked with `routeWebSocket`; WebRTC and WebTransport are removed; popups are closed; downloads are cancelled; service workers are blocked.
   - *Network policy:* the container can reach only public web ports and the gateway (`deploy/browser-runner/egress.sh`). This is the layer that survives a browser exploit.
4. **Isolation of the process.** One fresh browser and context per run. The image runs as an unprivileged user with a read-only root, `tmpfs` for `/tmp`, all capabilities dropped, `no-new-privileges`, 1.5 GB memory, 1.5 CPUs, 256 pids, and the host's DNS hidden. Chromium's own sandbox needs privileges the container withholds, so the container is the sandbox (`--no-sandbox` is set only there). A hard timer closes the browser at the check's time limit (10–120 s); each step is capped at 15 s; at most 400 requests per run.
5. **The runner is a worker, not a client of the database.** It uses the existing mTLS gateway identity (`vel://worker/<region>/<name>`, registered in `workers`), claims runs for its own region only (region comes from the certificate), and reports results. Leases are single-answer and expire; a run handed out twice without a result is marked dead; one queued or leased run per check and region means a stalled runner cannot build a backlog.
6. **Secrets.** Test-account values are envelope-encrypted per tenant (AAD binds tenant, table, column and row), settable only by admins, never returned by the API, decrypted only by the system role at claim time, and sent to the runner over mTLS for the variables the definition actually uses. The runner keeps them in memory. Results are redacted twice (runner and API) for the value and its `+`/`%20` forms; Playwright errors keep only their first line because later lines repeat typed values. Failure screenshots mask every input and editable element before capture.
7. **Reports are untrusted.** The API bounds and validates every result (step counts, timings, a failed run must name its step, a passing run may carry no failure, the screenshot must be a PNG under 600 KB) and stores screenshots for 7 days, served with `nosniff` and `sandbox` CSP.
8. **Measurements.** Time to first byte from Navigation Timing; Largest Contentful Paint and Cumulative Layout Shift from `PerformanceObserver` in the page, reported only when the browser supplies them. They are indicative, not lab-grade Core Web Vitals.

## Not done (stated honestly)
- Subdomains and third-party assets (CDNs, analytics) are blocked by design; pages that need them to render will fail their checks. Allowing a listed set of extra hosts would need the same ownership proof and is a later decision.
- `egress.sh` and the compose hardening were written and the container was run with those flags (Chromium starts, screenshots work, other names do not resolve), but the firewall rules need root on a Linux Docker host and are **not executed in CI**. The launch checklist (Step 18) must run the verification commands.
- Run results do not open incidents yet; failures are visible on the page, in the API and in the history. Wiring consecutive failures into incident creation is part of Step 16 (insights).
- Plan limits count checks (`synthetic_checks`); per-month run quotas arrive with billing (Step 15).

## Attacker's view
| Goal | Attempt | Outcome |
|---|---|---|
| Reach cloud metadata or the internal network | Point a check at `http://169.254.169.254`, or navigate/fetch/WebSocket/WebRTC to it from the page | `goto` takes only paths; IP literals, other hosts, other ports and non-https are refused by the request policy (tested with real Chrome); the browser cannot resolve any other name; the firewall drops private ranges. |
| DNS rebinding | Make the verified name resolve to 10.x on the second lookup | The runner resolves once, refuses mixed answers, and the browser is pinned to that address. |
| Run code in the runner | `evaluate`, XPath, `js=`, chained engines, huge definitions | Not expressible; refused by both validators and the shared test cases. |
| Steal another tenant's credentials | Ask for variables of another check, claim another region's runs | Variables are keyed by check inside the tenant's transaction; the runner receives only the variables its definition names; the region is taken from the certificate. |
| Exfiltrate the test password | Provoke an error that echoes it; read the screenshot | First-line errors, double redaction, masked screenshot; the API never returns a value. |
| Exhaust the runner | Infinite loop, huge page, many tabs, downloads | Hard timer closes the browser; request cap; popups closed; downloads cancelled; memory, CPU and pid limits. |
| Forge results | A compromised runner reports a pass, or a giant payload | A lease is answered once for its region; results are bounded and sanitised; a runner can only affect the checks it was handed. |
| Scan a third party | Add someone else's domain | Ownership must be proven first (Step 13) and is re-proved daily; losing it stops scheduling and claiming. |
