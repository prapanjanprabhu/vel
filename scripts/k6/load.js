// k6 load test for the Vel API, the public status page and the heartbeat endpoint (Step 17, docs/hardening.md).
//
//   docker run --rm -i -e API=http://host.docker.internal:8080 -e SP=http://host.docker.internal:8081 \
//     -e SP_HOST=status.localhost:8081 -e SLUG=demo-status -e EMAIL=... -e PASSWORD=... grafana/k6 run - < scripts/k6/load.js
//
// It is sized for the design target (about 500 teams and 5,000 monitors: a few hundred requests per second across all
// teams, most of them public status-page views and heartbeat pings). Each scenario has its own thresholds; the test
// fails if the service answers with a 5xx, slows down, or lets an unauthenticated caller in.
import http from "k6/http";
import { check, sleep } from "k6";
import { Counter, Rate } from "k6/metrics";

const API = __ENV.API || "http://host.docker.internal:8080";
const SP = __ENV.SP || "http://host.docker.internal:8081";
const SP_HOST = __ENV.SP_HOST || "status.localhost:8081";
const SLUG = __ENV.SLUG || "demo-status";
const ORIGIN = __ENV.ORIGIN || "http://localhost:3000";

export const serverErrors = new Rate("server_errors"); // any 5xx, in any scenario
export const rateLimited = new Counter("rate_limited_responses"); // informational: how often the limiter answered
export const unexpectedAccess = new Counter("unexpected_access"); // an anonymous request that was served as if signed in

export const options = {
  scenarios: {
    status_page_viewers: { executor: "ramping-arrival-rate", exec: "statusPage", startRate: 20, timeUnit: "1s", preAllocatedVUs: 50, maxVUs: 200, stages: [{ target: 150, duration: "20s" }, { target: 150, duration: "40s" }, { target: 0, duration: "5s" }] },
    dashboard_users: { executor: "constant-vus", exec: "dashboard", vus: 10, duration: "60s" },
    heartbeat_pings: { executor: "constant-arrival-rate", exec: "heartbeat", rate: 60, timeUnit: "1s", duration: "60s", preAllocatedVUs: 20, maxVUs: 60 },
    forged_webhooks: { executor: "constant-arrival-rate", exec: "forgedWebhook", rate: 30, timeUnit: "1s", duration: "30s", startTime: "10s", preAllocatedVUs: 10, maxVUs: 30 },
    anonymous_probing: { executor: "constant-arrival-rate", exec: "anonymousProbe", rate: 20, timeUnit: "1s", duration: "40s", preAllocatedVUs: 10, maxVUs: 30 },
  },
  thresholds: {
    server_errors: ["rate==0"],
    unexpected_access: ["count==0"],
    "http_req_duration{scenario:status_page_viewers}": ["p(95)<250", "p(99)<600"],
    "http_req_duration{scenario:dashboard_users}": ["p(95)<800"],
    "http_req_duration{scenario:heartbeat_pings}": ["p(95)<300"],
    "http_req_duration{scenario:forged_webhooks}": ["p(95)<300"],
    "checks{scenario:status_page_viewers}": ["rate>0.99"],
    "checks{scenario:dashboard_users}": ["rate>0.99"],
  },
};

export function setup() {
  const login = http.post(`${API}/v1/auth/login`, JSON.stringify({ email: __ENV.EMAIL || "demo@vel.test", password: __ENV.PASSWORD || "a perfectly fine passphrase 7" }), { headers: { "Content-Type": "application/json", Origin: ORIGIN } });
  if (login.status !== 200) throw new Error(`setup: sign-in failed (${login.status}); set EMAIL and PASSWORD`);
  const cookie = login.cookies.vel_sid ? login.cookies.vel_sid[0].value : login.cookies["__Host-vel_sid"][0].value;
  const name = login.cookies.vel_sid ? "vel_sid" : "__Host-vel_sid";
  const csrf = login.json("csrf_token");
  // A heartbeat monitor to ping.
  const hb = http.post(`${API}/v1/monitors`, JSON.stringify({ name: `k6 heartbeat ${Date.now()}`, type: "heartbeat", config: { expected_every_s: 3600 } }), { headers: { "Content-Type": "application/json", Origin: ORIGIN, "X-CSRF-Token": csrf, Cookie: `${name}=${cookie}` } });
  return { cookie: `${name}=${cookie}`, token: hb.status === 201 ? hb.json("ping_token") : "", monitor: hb.status === 201 ? hb.json("id") : "", csrf };
}

export function teardown(data) {
  if (data.monitor) http.del(`${API}/v1/monitors/${data.monitor}`, null, { headers: { Origin: ORIGIN, "X-CSRF-Token": data.csrf, Cookie: data.cookie } });
}

function track(res) {
  serverErrors.add(res.status >= 500);
  return res;
}

export function statusPage() {
  const res = track(http.get(`${SP}/${SLUG}`, { headers: { Host: SP_HOST } }));
  check(res, { "status page 200": (r) => r.status === 200 || r.status === 429, "no script in the page": (r) => !/<script/i.test(r.body || ""), "CSP present": (r) => (r.headers["Content-Security-Policy"] || "").includes("default-src 'none'") });
}

export function dashboard(data) {
  const params = { headers: { Cookie: data.cookie, Accept: "application/json" } };
  for (const path of ["/v1/me", "/v1/monitors?limit=100", "/v1/incidents", "/v1/insights/report?days=7", "/v1/security/domains"]) {
    const res = track(http.get(`${API}${path}`, params));
    if (res.status === 429) rateLimited.add(1);
    check(res, { "dashboard request ok": (r) => r.status === 200 || r.status === 429 });
  }
  sleep(1);
}

export function heartbeat(data) {
  if (!data.token) return;
  track(http.get(`${API}/hb/${data.token}`));
}

export function forgedWebhook() {
  const res = track(http.post(`${API}/v1/billing/webhook/stripe`, JSON.stringify({ id: "evt_k6", type: "customer.subscription.updated", created: Math.floor(Date.now() / 1000), data: { object: {} } }), { headers: { "Content-Type": "application/json", "Stripe-Signature": "t=1,v1=" + "0".repeat(64) } }));
  check(res, { "forged webhook refused": (r) => r.status === 400 || r.status === 429 || r.status === 404 });
}

export function anonymousProbe() {
  for (const path of ["/v1/monitors", "/v1/incidents", "/v1/billing", "/v1/tenant/export", "/v1/audit"]) {
    const res = track(http.get(`${API}${path}`));
    if (res.status === 200) unexpectedAccess.add(1);
    check(res, { "anonymous request refused": (r) => r.status === 401 || r.status === 403 || r.status === 429 });
  }
}
