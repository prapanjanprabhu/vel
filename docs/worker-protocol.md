# Worker protocol (v1) and operations

Workers are stateless and outbound-only. They pull jobs from the API's worker gateway and push results back.

## Transport
HTTPS, TLS 1.3, mutual authentication. The worker verifies the gateway's certificate against `VEL_GATEWAY_CA`;
the gateway verifies the worker's certificate against the CA configured in `VEL_GATEWAY_CLIENT_CA` **and** the
`workers` registry. Do not publish the gateway port on the internet: route it over WireGuard between regions.

## Endpoints (`pkg/workerapi`)
| Path | Body | Answer |
|---|---|---|
| `POST /w1/claim` | `{"max": 1..50}` | `{"jobs":[{"lease_id","type","target","timeout_s","config","lease_expires_at"}]}` |
| `POST /w1/result` | `{"lease_id","result":{ok,status_code,latency_ms,ttfb_ms,error_class,cert_not_after,bytes,detail}}` | `204`; `409 unknown_lease` (wrong region, unknown, or already answered); `422 invalid_result` |
| `POST /w1/heartbeat` | `{"version"}` | `204` |

Errors: `401 client_certificate_required`, `403 not_a_worker_certificate | worker_not_authorized`, `429 rate_limited`.
A lease lasts 90 s; an unanswered job is retried up to 3 times.

## Operating the CA (`velca`)
```bash
velca init          -dir ca                                   # once; back up ca.key offline
velca issue-server  -dir ca -dns gateway.internal -ip 10.8.0.1 -out gateway
VEL_MIGRATE_DSN=... velca issue-worker -dir ca -region eu -name worker-eu-1 -out worker-eu-1
VEL_MIGRATE_DSN=... velca revoke -serial <hex serial>         # effective within ~30 s
```
Rotate worker certificates before their 30-day expiry by issuing a new one (new name or after revoking the old
serial) and replacing the files; workers pick up the new files without a restart.

## Local simulation
```bash
bash scripts/dev-bootstrap.sh     # creates CA, gateway cert, dev-in/dev-eu/dev-us worker certs, api.env
bash scripts/run-api-dev.sh       # API + scheduler + gateway
bash scripts/run-workers-dev.sh   # three workers, one per region
```
The automated equivalent is `api/internal/gateway/e2e_test.go`: three workers with their own certificates and
network views run against a real Postgres, one region is cut off from the target, and the test walks UP -> DOWN ->
recovery while asserting that a single dissenting region never changes the confirmed status.
