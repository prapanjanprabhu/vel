# ADR-0022: Tamper-evident audit log, Merkle batches and OpenTimestamps (Step 12)

Status: accepted · Date: 2026-10-17

## Context
Step 3 gave every tenant an append-only, hash-chained `audit_log` written through the SECURITY DEFINER function `audit_append`. A chain alone cannot show that someone with database superuser rights did not rewrite the whole chain, or drop its newest entries. Step 12 adds independent verification, a periodic external anchor, and a way for a customer to check evidence without trusting Vel.

## Decisions
1. **Entry hash.** `entry_hash = SHA256(prev_hash || UTF8(lp(tenant) lp(seq) lp(at_micros_Z) lp(actor_kind) lp(actor_id) lp(action) lp(resource)) || payload)` where `lp(x)` is the byte length of `x`, a colon, then `x`. Length prefixes make field boundaries unambiguous. One definition lives in `pkg/auditlog`; the browser verifier is a port of it and both are tested against the same golden vector (`pkg/auditlog/testdata/bundle_vector.json`, regenerate with `UPDATE_GOLDEN=1 go test ./auditlog`).
2. **Hourly global Merkle batches.** Every hour (UTC) the `audit-batches` task (every 5 minutes, advisory-locked, idempotent) hashes all entries of the hour into one RFC 6962 tree: leaf = `SHA256(0x00 || tenant(16) || seq(8, BE) || entry_hash)`. One tree for all tenants means one stamp per hour regardless of tenant count; a tenant learns nothing about others from its own proof because the path contains only opaque hashes. Leaves are stored so inclusion proofs are cheap, and `audit_batches` rows are immutable except for the OTS columns (trigger plus column-level `UPDATE` grant).
3. **Per-tenant batch summaries.** `audit_batch_tenants` records, per batch and tenant, the entry count and first/last sequence and hash. Verification compares them to the live chain, so deletion, insertion or rewrite *after* a batch was built is reported even when the chain still hashes correctly.
4. **OpenTimestamps without a new dependency.** A small, strict reader/serialiser for the `.ots` subset Vel needs (SHA-256, RIPEMD-160, append, prepend, pending and Bitcoin attestations) and a client for the public calendars (`POST /digest`, `GET /timestamp/<hex>`). RIPEMD-160 is implemented locally because `golang.org/x/crypto/ripemd160` is deprecated and breaks the gosec package loader; it passes the specification vectors and verifies a real Bitcoin-anchored proof. Calendar and block-explorer traffic goes through the SSRF-safe client, to operator-configured hosts only (`VEL_AUDIT_CALENDARS`, `VEL_AUDIT_BITCOIN_API`). With no calendars configured batches are still built and published, just not stamped, and the API logs a warning.
5. **Bitcoin check.** For a Bitcoin attestation the verifier fetches the block header at the stated height and checks the Merkle root against the proof's result and the header's proof of work. It does not know whether that header is on the best chain; the CLI says so. The explorer is a convenience, not a trust anchor: use your own node for high stakes.
6. **Evidence a customer can hold.** Admins download a proof bundle (`GET /v1/audit/{seq}/proof`, JSON version 1: entry, path, root, optional OTS). `velaudit proof` checks it offline except for the header lookup; the public `/verify` page checks hashes and the Merkle path in the browser and never uploads anything. `velaudit chain` verifies a full NDJSON export. `GET /v1/public/audit/batches` publishes batch roots without authentication so anyone can compare.
7. **Verification endpoint.** `GET /v1/audit/verify` re-reads the whole tenant chain (bounded paging, read-only) and cross-checks hourly batches. Reads are rate-limited and require `audit:read` (admin and owner).
8. **No secrets in the log.** Payloads are built from allow-listed fields by each caller; there is no generic "log the request" path. Passwords, tokens, API keys, webhook URLs/secrets and test credentials are never passed in.

## What this does and does not protect against
| Threat | Protected? |
|---|---|
| Application bug or SQL injection editing or deleting entries | Yes: roles cannot UPDATE/DELETE; triggers refuse; chain and batch summaries show it |
| Insider with database admin rewriting entries and recomputing the chain | Detected **only** for hours already anchored (the rewritten root no longer matches the Bitcoin-timestamped one) or if you hold an earlier head/bundle |
| Dropping the newest entries (truncation) | A chain cannot prove it. Anchored hours catch it after the next batch; save the head from the verify page |
| Backdating an entry | An anchored batch proves existence *before* a Bitcoin block, not the claimed time inside the hour |
| Proving an action *did not* happen | No. The log shows what Vel recorded |
| Operator who restores an old backup | Rolling back to before an anchored hour is detected via summaries/published roots; within the current hour it is not |
| Availability of calendars / explorers | Not guaranteed; timestamps stay pending and are retried; third parties are free but may change |

## Consequences
- Anchoring depends on public OpenTimestamps calendars (free, run by volunteers); we document that and keep the feature optional.
- Proofs for the current hour exist only after the hour closes and the batch is built, and a Bitcoin attestation usually takes hours after that.

## Attacker's view
| Goal | Attempt | Outcome |
|---|---|---|
| Hide an action | `UPDATE`/`DELETE` on `audit_log` as the app or system role | Privileges absent and trigger raises; `audit_append` is the only writer. |
| Hide an action as DBA | Rewrite the row and recompute every later hash | Chain verifies, but the hour's Merkle root and `audit_batch_tenants` summary no longer match the batch (and its Bitcoin proof). Reported with the hour and kind of problem. |
| Forge a proof | Edit a bundle's entry, path, index or root | Entry hash, Merkle path and OTS digest checks each fail (unit tests cover every field; Go and browser agree). |
| Replay a proof for another tenant | Change `tenant_id` | The tenant is hashed into the entry and the leaf: fails. |
| Abuse the verifier | Huge or malformed bundle, `.ots` with giant ops, deep paths | Size caps (1 MB browser, 2 MB CLI), path length ≤ 64, op/attestation limits in the OTS parser, strict canonical formats; fuzz-style tests for the parser. |
| SSRF through calendar/explorer URLs | Point config at metadata or internal hosts | Config is operator-only, and requests use the SSRF-safe client; plain `https://` URLs only (validated at startup). |
| Learn other tenants' activity | Read a proof path | Path contains only hashes; the public list publishes roots and counts, never tenants. |
| Spam proofs/verify to burn CPU | Repeated `verify`/`export` | Auth + RBAC + rate limit; verification is streaming and bounded. |
