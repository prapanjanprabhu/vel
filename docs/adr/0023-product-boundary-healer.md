# ADR-0023: Product boundary — Vel is independent of Ferirex Healer

Status: accepted · Date: 2026-10-17 · Supersedes: ADR-0006; parts of ADR-0001 and the Step 1 plan for agents, metrics and auto-heal

## Context
The owner's company already ships Ferirex Healer: an agent-based deployment and infrastructure manager (host metrics, deployments, instances, self-healing, gateway, logs). Vel's early plan included a customer-server agent, server metrics, signed auto-heal and a later Rust agent. That duplicates Healer and enlarges the attack surface (a remote-execution path into customer servers). Vel's purpose is different: **external reliability monitoring, synthetic transaction testing, domain and website security monitoring, incident intelligence, alerting and public status pages.**

## Decisions
1. **No agent, in any language.** Removed: the `agent/` module, agent enrollment, agent credentials and protocol, the `signer` design, signed auto-heal tasks, and the planned Rust agent. Tables `agents`, `enrollment_tokens`, `metric_samples`, `metric_rollups_5m`, `autoheal_tasks`, `autoheal_results` and `signing_keys` are dropped by migration 0016 (they never held data in a release). RBAC permissions `agent:*` and `autoheal:run` are removed.
2. **Nothing runs on customer servers.** Every check starts from Vel's workers or browser runner and goes outward to a customer-authorised target through the SSRF-safe network library. Heartbeat monitors are URLs the customer's own scheduled jobs call; they are not a host heartbeat.
3. **No server metrics.** Customer-facing data is limited to external checks: availability, response time, TLS, domain, DNS, headers, content change, synthetic runs and incidents. No CPU, RAM, disk, load, network or container data is collected or shown.
4. **No remediation.** Vel never deploys, restarts, scales, rolls back or runs commands anywhere. Incident acknowledge/resolve links change only Vel's own incident records.
5. **Healer remains optional and unconnected.** Vel is fully functional if Healer is never installed. Nothing reads Healer's database or reuses its protocol.
6. **Future (deferred, not built): deployment-event webhooks from Healer.** If ever implemented: a documented, narrow endpoint; per-tenant scoped credential; Ed25519 (or HMAC) signature over the raw body; signed timestamp with a short window; replay protection with stored event ids; tenant derived from the credential; events only annotate uptime charts and incident timelines; Vel makes no call back to Healer. Vel will not claim a deployment caused an incident unless such events actually exist.
7. **Revised roadmap.** 13 domain and website security watch; 14 sandboxed Playwright runner; 15 billing and plan enforcement; 16 reliability insights and reports; 17 hardening and release readiness; 18 production deployment and operations.

## Consequences
- The threat model loses the agent and signer components (and their hardest risks: remote execution, Docker-socket exposure, agent hijack) and gains an inbound-webhook section (billing; optional Healer events).
- Existing signed links (HMAC), mTLS workers, quorum and the audit log are unaffected.
- `audit_log.actor_kind` still allows the value `agent` in its CHECK constraint because the log is append-only and the constraint is harmless; no code emits it.

## Attacker's view
| Goal | Attempt | Outcome |
|---|---|---|
| Run code on a customer's server through Vel | Compromise the API or a worker | There is no agent, no inbound channel and no signing key for remote tasks; workers only dial out to public targets under SSRF controls. |
| Use Vel to pivot through the customer's network | Point a monitor at an internal address | Blocked by the SSRF-safe library at creation and at connect time; workers have no route to private ranges. |
| Abuse a future Healer webhook | Forge, replay or cross-tenant an event | Signature, timestamp window, stored event ids and credential-derived tenant (design only; not built). |
| Learn server internals | Look for metrics or process data | None is collected. |
