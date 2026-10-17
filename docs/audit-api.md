# Audit log API and verification (Step 12)

Design and limits: [ADR-0022](adr/0022-audit-anchoring.md). Schema: migrations `0004` (chain), `0015` (anchoring).

## Configuration
| Variable | Meaning |
|---|---|
| `VEL_AUDIT_CALENDARS` | Comma-separated `https://` OpenTimestamps calendar URLs, e.g. `https://alice.btc.calendar.opentimestamps.org,https://bob.btc.calendar.opentimestamps.org,https://finney.calendar.eternitywall.com`. Empty: batches are built but not stamped (the API logs a warning). |
| `VEL_AUDIT_BITCOIN_API` | Esplora-compatible `https://` base for block headers (default `https://blockstream.info`), or `off` to skip the header check. |

Calendars are third-party, free, volunteer-run services; they can disappear or change. Stamping retries until one answers.

## Authenticated routes (`audit:read`: admin, owner; session or API key)
| Route | Notes |
|---|---|
| `GET /v1/audit?after=<seq>&limit=<1..500>` | Entries, oldest first; `next_after` is null on the last page. |
| `GET /v1/audit/verify` | Re-verifies the whole chain and cross-checks hourly batches. Returns `ok`, `entries`, `head {seq, hash}`, `problem {seq, reason}` and `anchors {hours_checked, hours_anchored_in_bitcoin, issues[]}` (`kind`: `history_changed` or `added_after_anchor`). |
| `GET /v1/audit/export` | NDJSON of every entry (`application/x-ndjson`, attachment). If the stream dies mid-way the file is truncated, never silently complete. |
| `GET /v1/audit/{seq}/proof` | Proof bundle JSON (version 1). `409 not_anchored_yet` until the entry's hour has closed and its batch is built. |

All are rate-limited; errors use the standard `{error:{code,message}}` envelope.

## Public routes (no authentication, per-IP rate limit)
| Route | Notes |
|---|---|
| `GET /v1/public/audit/batches?before=<RFC3339 hour>&limit=<n>` | Hour, root, entry count, anchoring state. No tenant information. |
| `GET /v1/public/audit/batches/{hour}/ots` | The raw `.ots` proof, once stamped (`hour` like `2026-10-17T13:00:00Z`). |

## Proof bundle (version 1)
```json
{
  "version": 1,
  "entry": {"tenant_id": "...", "seq": 42, "at": "2026-10-17T12:20:00.123456Z",
            "actor_kind": "user", "actor_id": "...", "action": "monitor.create",
            "resource": "monitor:...", "payload_b64": "...", "prev_hash": "<64 hex>", "entry_hash": "<64 hex>"},
  "batch": {"hour": "2026-10-17T12:00:00Z", "root": "<64 hex>", "leaf_index": 3, "leaf_count": 6, "path": ["<64 hex>", "..."]},
  "ots_base64": "optional"
}
```
Timestamps have exactly six fractional digits and a `Z`. The parser rejects everything else.

## Verifying
```
# Whole chain from an export (offline). Exit 0 intact, 1 broken, 2 usage/IO error.
velaudit chain vel-audit.ndjson
velaudit chain -tenant <uuid> -        # read stdin

# One entry from a bundle; checks entry hash, Merkle path, and the OTS proof incl. the Bitcoin header.
velaudit proof bundle.json
velaudit proof -bitcoin off bundle.json         # fully offline, no header lookup
velaudit proof -ots 20261017T1200Z.ots bundle.json

# A raw proof for a file (e.g. a downloaded batch .ots)
velaudit ots -file batch-root.bin proof.ots
```
Build: `cd api && go build -o ../bin/velaudit ./cmd/velaudit`. The browser page `/verify` checks entry and path only and says plainly that the Bitcoin step needs the CLI.

## Tests
- `cd pkg && go test ./auditlog` (chain, Merkle vectors, OTS parser against real proofs, RIPEMD-160 vectors, golden bundle).
- `bash scripts/test-db.sh ./internal/audit/...` from `api` (tamper cases: altered, missing, reordered, inserted entries; batch immutability; tenant isolation; proof for each seq).
- `cd web && npm test` (browser verifier against the Go golden vector).
