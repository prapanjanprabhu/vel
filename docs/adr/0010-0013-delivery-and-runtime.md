# ADR-0010: Status page as a separate read-only service on a separate domain
Status: Accepted
- **Decision:** `statuspage` is its own Go binary/container, own DSN with role `vel_statuspage` (SELECT on `public_*` views only), served from a distinct registrable domain (and customer custom domains). No cookies, no write endpoints, rendered HTML cached with short TTL; serves last-good cache if DB is unreachable. Custom domains require DNS TXT verification before Caddy on-demand TLS issues certs.
- **Consequences:** Status pages survive API outages and cannot be used to pivot into the app session domain.

# ADR-0011: Browser runner isolation
Status: Accepted (sandbox choice flagged for verification)
- **Decision:** One ephemeral container per run on a dedicated host/VM: Playwright Chromium headless, non-root, read-only rootfs, tmpfs scratch, `--cap-drop=ALL`, seccomp, pids/memory/CPU limits, hard wall-clock kill. Preferred runtime gVisor (`runsc`) if it works on the chosen host; otherwise rootless Docker/Podman. Network: only an egress proxy applying `safenet` rules plus optional per-check domain allow-list; no route to private ranges or the API (runner talks to API via a separate sidecar-free control channel outside the sandbox).
- **Step format:** declarative JSON/YAML, schema-validated, no user JS execution.
- **Verify:** gVisor + Chromium compatibility, and Playwright's guidance for running as non-root with the sandbox flag enabled (never `--no-sandbox` without compensating isolation).

# ADR-0012: Time-series partitioning and retention
Status: Accepted
- **Decision:** Native declarative range partitioning by day. A Go maintenance job (leader-elected via advisory lock) creates partitions 3 days ahead and drops expired ones; rollup jobs run before drop. Avoids a hard dependency on `pg_partman`; revisit if partition logic grows.
- **Consequences:** Retention is O(1) `DROP`; per-partition indexes stay small. Inserts must be batched (COPY/multi-row).

# ADR-0013: 2-of-3 quorum semantics
Status: Accepted
- **Decision:** For each monitor keep the latest result per region. A result older than 2× the monitor interval is *unknown*. State DOWN when ≥ 2 regions report failure; UP when ≥ 2 report success; otherwise keep prior state. If a region is unhealthy by worker heartbeat, quorum shrinks to "all remaining healthy regions, minimum 2" — one region alone never opens an incident. A configurable consecutive-failure count (default 1 quorum round) and a flap-damping window reduce noise. Heartbeat (cron) monitors are not region-quorum based; they use a grace period.
- **Consequences:** Fewer false positives from regional network issues; slightly slower detection (up to one interval).
