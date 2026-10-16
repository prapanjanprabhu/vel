# Vel — Repository Tree (target; created progressively from Step 2)

```
vel/
├── README.md
├── SECURITY.md
├── Makefile
├── .pre-commit-config.yaml
├── .gitleaks.toml
├── .editorconfig
├── go.work                      # Go workspace tying modules together
├── pkg/                         # shared Go module (added Step 2): httpsec, buildinfo; safenet in Step 5
│   ├── httpsec/  buildinfo/  safenet/
├── api/                         # Go modular monolith
│   ├── cmd/
│   │   ├── api/                 # main HTTP API + scheduler
│   │   ├── signer/              # Ed25519 task signer (separate host)
│   │   ├── auditverify/         # public audit verify CLI
│   │   └── migrate/             # runs /migrations as vel_owner
│   ├── internal/
│   │   ├── safenet/             # SSRF-safe dialer/HTTP client (ADR-0009)
│   │   ├── auth/  rbac/  session/  ratelimit/
│   │   ├── tenant/              # WithTenantTx helper
│   │   ├── monitors/  checks/  scheduler/  quorum/
│   │   ├── incidents/  oncall/  escalation/  signedlink/  postmortem/
│   │   ├── alerting/            # email, telegram, slack, webhook
│   │   ├── agentgw/  autoheal/  metrics/
│   │   ├── watch/               # domain/DNS/TLS/CT/headers/ports/change
│   │   ├── audit/  crypto/      # hash chain, merkle, envelope encryption
│   │   ├── billing/
│   │   └── httpx/               # middleware, headers, validation, errors
│   └── go.mod
├── worker/                      # regional stateless worker (Go)
│   ├── cmd/worker/
│   ├── internal/
│   └── go.mod
├── agent/                       # v1 agent (Go); Rust rewrite later
│   ├── cmd/agent/
│   ├── internal/                # collectors, autoheal executor, verifier
│   ├── PROTOCOL.md
│   └── go.mod
├── browser-runner/              # Playwright runner + sandbox config
│   ├── src/  schema/  Dockerfile  seccomp.json
├── statuspage/                  # read-only status page service (Go)
│   ├── cmd/statuspage/  internal/  go.mod
├── web/                         # Next.js (TypeScript) dashboard
│   ├── src/  public/  next.config.ts  tailwind.config.ts  package.json
├── migrations/                  # numbered SQL (up/down), RLS, roles, tests
│   └── tests/                   # tenant-isolation tests
├── deploy/
│   ├── compose/                 # dev + prod Compose files
│   ├── caddy/  wireguard/  sops/
│   ├── observability/           # prometheus, grafana, loki
│   └── tofu/                    # OpenTofu (later)
├── docs/
│   ├── architecture.md  threat-model.md  data-model.md  repo-tree.md
│   ├── adr/
│   ├── runbooks/                # incident response, restore, key rotation
│   ├── privacy/                 # retention, export, deletion
│   └── security.txt.md
├── scripts/                     # dev helpers, CA tooling, seed data
└── .github/
    └── workflows/               # ci, security, release (sign + SBOM)
```

Import rule: modules under `api/internal/*` may not import each other's storage packages; cross-module access goes through exported interfaces (enforced with a lint rule in Step 2).
