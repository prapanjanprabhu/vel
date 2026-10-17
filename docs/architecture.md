# Vel — Architecture (Step 1)

Product name "Vel" is an assumption (taken from the project folder); it is only a string and trivially renamed.

## 1. Decisions from kickoff

| Question | Answer | Consequence |
|---|---|---|
| Target users | Startups and small teams | Teams/roles first-class; free tier = 1 team, few monitors; agencies/students fit inside this |
| Regions | India + Europe + US (e.g. Mumbai, Frankfurt, Virginia) | 3 independent hosts/providers where possible; WireGuard mesh |
| Scale | ≤ ~500 tenants / ~5k monitors | One Postgres primary, no NATS, no replicas in v1 |

### Sizing arithmetic (drives partitioning/retention)
- 5,000 monitors × 3 regions × 1 check/min = **15,000 results/min = 250 results/s** peak-ish. Trivial for Postgres if inserts are batched.
- Raw `check_results` at ~150 B/row: 21.6 M rows/day ≈ 3 GB/day. **Raw retention 7 days (daily partitions, ~22 GB)**; hourly rollups kept 400 days. Free plan minimum interval 5 min, paid 1 min (cuts real load ~2–3×).
- Customer-facing data is external checks only (uptime, latency, certificates, domains, synthetic runs). Vel collects no server CPU/RAM/disk/load/container metrics; see ADR-0023.
- Job queue: 250 claims/s with `FOR UPDATE SKIP LOCKED` on an indexed table is well within a single primary. Re-evaluate NATS only if sustained > ~2k jobs/s.

## 2. Trust zones and components

```mermaid
flowchart LR
  subgraph Internet["Untrusted: Internet"]
    U[Browser users]
    V[Status page visitors]
    TGT[Monitored targets]
    EXT[External monitor for Vel itself]
  end

  subgraph Edge["Edge host (public)"]
    CADDY[Caddy: TLS, Let's Encrypt, rate limit, headers]
  end

  subgraph App["App zone (private network)"]
    WEB[web: Next.js, strict CSP]
    API["api: Go modular monolith<br/>auth, RBAC, monitors, incidents,<br/>alerts, scheduler, audit, billing"]
    SP["statuspage: Go read-only service<br/>separate domain, cache"]
  end

  subgraph Data["Data zone"]
    PG[("PostgreSQL<br/>RLS, partitions, job queue")]
  end

  subgraph Regions["Regional workers (stateless, NO DB access)"]
    W1[worker IN]
    W2[worker EU]
    W3[worker US]
  end

  subgraph Isolated["Isolated runner zone (no internal network)"]
    BR["browser-runner<br/>Playwright containers"]
  end

  U -->|HTTPS| CADDY
  V -->|HTTPS custom domains| CADDY
  CADDY --> WEB
  CADDY --> API
  CADDY --> SP
  WEB -->|"session cookie, same-site API calls"| API
  API --> PG
  SP -->|"limited read-only role"| PG
  W1 & W2 & W3 -->|"mTLS: pull jobs / push results"| API
  W1 & W2 & W3 -->|"SSRF-safe dialer"| TGT
  BR -->|"mTLS: pull runs / push results"| API
  BR -->|"egress allow-list + SSRF-safe proxy"| TGT
  EXT -->|"HTTPS health"| CADDY
```

Rules the diagram encodes:
- Only Caddy is internet-facing. api/web/statuspage/PG have no public ports.
- Workers and runners never hold DB credentials; the API is the only DB client besides `statuspage` (read-only role, separate DSN, separate host process).
- Nothing is installed on customer servers: every check starts from Vel and goes out to the target. Healer (a separate product) is optional and not connected (ADR-0023).
- Signing keys: incident-link HMAC keys and the audit anchoring are held by the API/system role only where needed; the audit log is additionally anchored outside Vel (ADR-0022).

## 3. Check flow with 2-of-3 confirmation

```mermaid
sequenceDiagram
  participant S as Scheduler (in api)
  participant Q as jobs table (PG)
  participant W as Regional worker
  participant T as Target
  participant A as api (results ingest)
  participant E as Evaluator
  participant N as Alerting

  S->>Q: INSERT 3 jobs per due monitor (one per region), next_run advanced in same tx
  W->>A: POST /v1/worker/claim (mTLS, region from cert)
  A->>Q: SELECT ... FOR UPDATE SKIP LOCKED WHERE region = cert region
  A-->>W: job (target, type, limits, lease_id, expiry)
  W->>W: SSRF-safe resolve once, validate IP, dial verified IP
  W->>T: check (size, time, redirect caps)
  W->>A: POST /v1/worker/result (mTLS, lease_id)
  A->>Q: store check_result, complete job
  A->>E: evaluate monitor
  E->>E: last result per region within 2x interval; >=2 fail -> DOWN, >=2 pass -> UP
  E->>N: state change (deduplicated) -> incident open / resolve
```

Quorum semantics (ADR-0013): stale results (older than 2× interval) count as *unknown*, never as agreement. If a region is unhealthy (worker heartbeat missing), the monitor needs all remaining healthy regions to agree, minimum 2, so a single region can never open an incident alone.

## 4. Not in this product

Customer-server agents, server metrics, deployments, scaling, restarts, auto-heal and remote commands are excluded (ADR-0023). Deployment-event webhooks from Healer are an optional future integration and are not built.

## 5. Deployment shape (v1)

Single Compose stack per environment: `caddy`, `web`, `api`, `statuspage`, `postgres`, plus per-region `worker` (3 small VPS) and `browser-runner` on its own host/VM (Step 14). Observability: Prometheus, Grafana, Loki. Details in Step 18.

## 6. Items to verify (uncertainties)

1. Exact versions of Go, Postgres, Next.js, go-webauthn, etc. are pinned in Step 2 after checking current releases — none are asserted here.
2. gVisor (`runsc`) as the browser-runner sandbox: confirm it runs Chromium under your chosen host OS/kernel; fallback is rootless Docker + seccomp + dedicated VM.
3. Partition management: custom Go job (default) vs `pg_partman` extension. Custom chosen to avoid an extension dependency; verify you are happy with that.
4. OpenTimestamps: confirm current Go client options or shell out to the official `ots` CLI (Python). Decide in Step 12.
5. mTLS CA tooling: small in-repo Go CLI using `crypto/x509` vs `step-ca`. Decide in Step 6.
