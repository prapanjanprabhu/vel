// End-to-end smoke test against a running dev stack (scripts/run-api-dev.sh, run-workers-dev.sh, web `npm start`).
// It drives the real HTTP API through the web proxy exactly as the dashboard does and prints one line per check.
// Usage: node scripts/e2e-smoke.mjs [baseUrl]    (default http://localhost:3000)
// Creates a throwaway account and team; it never prints credentials.
import { randomBytes } from "node:crypto";

const base = process.argv[2] ?? "http://localhost:3000";
const origin = base;
let cookie = "";
let csrf = "";
let failed = 0;

async function call(method, path, body) {
  const headers = { Origin: origin };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (cookie) headers.Cookie = cookie;
  if (csrf && method !== "GET") headers["X-CSRF-Token"] = csrf;
  const res = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: "manual" });
  const set = res.headers.getSetCookie?.() ?? [];
  for (const c of set) if (c.startsWith("__Host-vel_sid=") || c.startsWith("vel_sid=")) cookie = c.split(";")[0];
  const text = await res.text();
  let json;
  try {
    json = text ? JSON.parse(text) : undefined;
  } catch {
    json = undefined;
  }
  return { status: res.status, json, text };
}

function check(name, ok, detail = "") {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${ok || !detail ? "" : "  -> " + detail}`);
  if (!ok) failed++;
}

const email = `smoke-${randomBytes(4).toString("hex")}@example.test`;
const password = `smoke ${randomBytes(9).toString("hex")} pass`;

let r = await call("POST", "/v1/auth/register", { email, password, team_name: "Smoke Team" });
check("register a new team", r.status === 201 && r.json?.csrf_token, `${r.status} ${r.text.slice(0, 120)}`);
csrf = r.json?.csrf_token ?? "";
r = await call("GET", "/v1/me");
check("session works (/v1/me)", r.status === 200 && r.json?.role === "owner", String(r.status));

// monitors
r = await call("POST", "/v1/monitors", { name: "Smoke site", type: "http", target: "https://example.com", interval_s: 300 });
check("create HTTP monitor", r.status === 201, `${r.status} ${r.text.slice(0, 120)}`);
const monitorId = r.json?.id;
r = await call("POST", "/v1/monitors", { name: "Local metadata", type: "http", target: "http://169.254.169.254/latest/meta-data" });
check("SSRF: cloud metadata target is refused", r.status === 422, String(r.status));
r = await call("POST", "/v1/monitors", { name: "Loopback", type: "tcp", target: "127.0.0.1:5432" });
check("SSRF: loopback TCP target is refused", r.status === 422, String(r.status));

// worker results (needs run-workers-dev.sh); allow up to ~60 s
let results = [];
for (let i = 0; i < 30 && results.length === 0; i++) {
  await new Promise((s) => setTimeout(s, 2000));
  const rr = await call("GET", `/v1/monitors/${monitorId}/results?limit=5`);
  results = rr.json?.results ?? [];
}
check("a regional worker ran the check and reported a result", results.length > 0, "no results after 60 s: is run-workers-dev.sh running?");
r = await call("GET", `/v1/monitors/${monitorId}`);
check("monitor shows a state", !!r.json?.state?.status, JSON.stringify(r.json?.state));

// incidents
r = await call("POST", "/v1/incidents", { title: "Smoke incident", severity: "minor", monitor_id: monitorId });
check("open an incident", r.status === 201, `${r.status} ${r.text.slice(0, 100)}`);
const incidentId = r.json?.id;
r = await call("POST", `/v1/incidents/${incidentId}/acknowledge`, {});
check("acknowledge the incident", r.status === 200, `${r.status} ${r.text.slice(0, 100)}`);
r = await call("POST", `/v1/incidents/${incidentId}/resolve`, {});
check("resolve the incident", r.status === 200, `${r.status} ${r.text.slice(0, 100)}`);

// alert channel + maintenance
r = await call("POST", "/v1/alert-channels", { name: "ops mail", kind: "email", config: { to: "ops@example.com" } });
check("create an e-mail alert channel (needs verification before use)", r.status === 201, `${r.status} ${r.text.slice(0, 100)}`);
const start = new Date(Date.now() + 3600e3).toISOString();
const end = new Date(Date.now() + 7200e3).toISOString();
r = await call("POST", "/v1/maintenance-windows", { name: "Smoke window", starts_at: start, ends_at: end, recurrence: "none", suppress_alerts: true, monitor_ids: [] });
check("schedule a maintenance window", r.status === 201, `${r.status} ${r.text.slice(0, 100)}`);

// status page
const slug = `smoke-${randomBytes(3).toString("hex")}`;
r = await call("POST", "/v1/status-pages", { slug, title: "Smoke status", is_public: true, components: [{ monitor_id: monitorId, display_name: "Website" }] });
check("create a public status page", r.status === 201, `${r.status} ${r.text.slice(0, 160)}`);
const statusHost = process.env.STATUS_URL ?? "http://status.localhost:8081";
try {
  const sp = await fetch(`${statusHost}/${slug}`);
  const html = await sp.text();
  check("public status page renders", sp.status === 200 && html.includes("Smoke status") && html.includes("Website"), String(sp.status));
  check("status page never shows the monitor target or name", !html.includes("example.com") && !html.includes("Smoke site"));
  check("status page ships no script and a strict CSP", !/<script/i.test(html) && (sp.headers.get("content-security-policy") ?? "").includes("default-src 'none'"));
} catch (e) {
  check("public status page reachable", false, `${statusHost}: ${e.message}`);
}

// audit log
r = await call("GET", "/v1/audit/verify");
check("audit chain verifies", r.status === 200 && r.json?.ok === true && r.json?.entries > 0, `${r.status} ${r.text.slice(0, 120)}`);
r = await call("GET", "/v1/audit?limit=5");
check("audit entries are listed", r.status === 200 && (r.json?.entries?.length ?? 0) > 0);

// security watch
r = await call("POST", "/v1/security/domains", { hostname: "localhost" });
check("security watch refuses localhost", r.status === 422, String(r.status));
r = await call("POST", "/v1/security/domains", { hostname: "smoke-test.example.org", method: "dns_txt" });
check("add a security-watch domain: proof instructions returned", r.status === 201 && r.json?.verification?.name === "_vel-verify.smoke-test.example.org", `${r.status} ${r.text.slice(0, 120)}`);
const domainId = r.json?.id;
r = await call("POST", `/v1/security/domains/${domainId}/verify`, {});
check("an unproven domain is not verified", r.status === 422 && r.json?.error?.code === "domain_not_verified", `${r.status} ${r.text.slice(0, 100)}`);
r = await call("POST", `/v1/security/domains/${domainId}/scan`, {});
check("an unverified domain cannot be scanned", r.status === 409, String(r.status));

// isolation / auth
const anon = await fetch(`${base}/v1/monitors`, { headers: { Origin: origin } });
check("anonymous API access is refused", anon.status === 401, String(anon.status));
const noCsrf = await fetch(`${base}/v1/monitors`, { method: "POST", headers: { Origin: origin, Cookie: cookie, "Content-Type": "application/json" }, body: JSON.stringify({ name: "x", type: "http", target: "https://example.com" }) });
check("a state-changing request without the CSRF token is refused", noCsrf.status === 403 || noCsrf.status === 401, String(noCsrf.status));
const home = await fetch(`${base}/login`);
const csp = home.headers.get("content-security-policy") ?? "";
check("dashboard sends a strict CSP (script-src 'self', no unsafe-inline)", csp.includes("script-src 'self'") && !csp.includes("unsafe-inline"), csp);

r = await call("DELETE", `/v1/security/domains/${domainId}`);
check("remove the security-watch domain", r.status === 204, String(r.status));
r = await call("DELETE", `/v1/monitors/${monitorId}`);
check("delete the monitor", r.status === 204, String(r.status));

console.log(failed === 0 ? "\nAll checks passed." : `\n${failed} check(s) failed.`);
process.exit(failed === 0 ? 0 : 1);
