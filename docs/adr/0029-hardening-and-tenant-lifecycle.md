# ADR-0029: Hardening, tenant lifecycle and key rotation

Status: accepted (Step 17)

## Goal
Make Vel safe to run and to leave: prove the whole API's security properties automatically, show that recovery works, let teams export and delete their data, and rotate keys without downtime.

## Decisions
1. **Route inventory from source.** The hardening test scans `mux.HandleFunc` registrations; a new route must be in the explicit public allow-list or it is tested for anonymous denial and CSRF. A forgotten check fails the build.
2. **Shared HTTP wrapper** (`httpapi`): production headers, no-store, 1 MiB body limit, `/healthz` (liveness) and `/readyz` (database). Tests use the same wrapper, so they see what clients see.
3. **Database outage is 503, not 500**, with `Retry-After`; the status page caches the slug lookup as well as the page.
4. **Deletion is enforced in the database**: a trigger sets the 14-day schedule and limits state transitions for the API role; deleting the tenant row removes the wrapped key (crypto-shredding of retained audit entries).
5. **Export is table-driven** with a test that fails on any unlisted tenant table; secrets never leave.
6. **Key rotation is a tool** (`velkeys`), re-wrapping with optimistic concurrency, tested against a real database with only the new key.
7. Cross-Origin-Embedder-Policy `require-corp` added (ZAP finding); verified the dashboard still works.

## Attacker's view
| Attempt | How | Why it fails |
|---|---|---|
| Use a route nobody tested | Find an unprotected new endpoint | Inventory test fails CI unless it is declared public |
| Forge a request from another site | CSRF on mutations | Origin and token required on every authenticated mutation, tested for all of them |
| Get a stack trace or SQL error | Hostile input in path, query, body | Tested never to 5xx or leak; errors are generic |
| Skip the deletion grace period | Edit `purge_after` through the API | Column not writable by the API role; trigger sets it |
| Delete a team as a non-owner or from a stolen old session | Call deletion | Owner and fresh sign-in and slug confirmation required |
| Read an export meant for another team | Call export | Runs inside the caller's tenant transaction |
| Steal secrets via export | Look for keys, hashes | Secret columns excluded in SQL and by test |
| Recover a deleted team from backup | Restore an old dump | Data key is destroyed in production; the old dump still contains it until expiry (accepted, documented) |
| Corrupt rotation | Modify a row during re-wrap | Update only applies if the bytes are unchanged |
| Take Vel down through the database | Overload or stop it | 503 with retry, status pages keep serving; load and chaos drills cover it |
