// Vel browser runner. Pulls browser checks from the API gateway over mTLS, runs each in a fresh headless
// Chromium pinned to the one validated address of the verified host, and reports the result. It holds no
// database access and no secrets besides its client certificate; test-account values arrive with each job and are
// never written to disk or logs.
//
// Configuration (environment; every value may also be given as <NAME>_FILE for the three paths):
//   VEL_GATEWAY_URL        https://gateway.internal:8443
//   VEL_RUNNER_CERT        client certificate (PEM), identity vel://worker/<region>/<name>
//   VEL_RUNNER_KEY         its private key
//   VEL_GATEWAY_CA         CA that signed the gateway's certificate
//   VEL_RUNNER_CONCURRENCY simultaneous browsers (1-4, default 1)
//   VEL_CHROME_PATH        Chromium executable (default: the one baked into the image)
//   VEL_RUNNER_NO_SANDBOX  "1" inside the locked-down container, whose own isolation replaces Chromium's sandbox
import { readFileSync } from "node:fs";
import { request } from "node:https";
import { chromium } from "playwright-core";
import { execute } from "./execute.mjs";
import { makePolicy, pinnedHostRules, resolveSafe } from "./policy.mjs";

const log = (level, msg, extra = {}) => process.stdout.write(JSON.stringify({ time: new Date().toISOString(), level, msg, ...extra }) + "\n");

function need(name) {
  const v = process.env[name];
  if (!v) {
    log("error", "missing configuration", { var: name });
    process.exit(2);
  }
  return v;
}

const gateway = new URL(need("VEL_GATEWAY_URL"));
if (gateway.protocol !== "https:") {
  log("error", "VEL_GATEWAY_URL must be https");
  process.exit(2);
}
const tls = { cert: readFileSync(need("VEL_RUNNER_CERT")), key: readFileSync(need("VEL_RUNNER_KEY")), ca: readFileSync(need("VEL_GATEWAY_CA")), minVersion: "TLSv1.3" };
const concurrency = Math.min(Math.max(Number(process.env.VEL_RUNNER_CONCURRENCY ?? 1) || 1, 1), 4);

function call(path, body) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(body);
    const req = request(
      { host: gateway.hostname, port: gateway.port || 443, path, method: "POST", ...tls, headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(data) }, timeout: 30000 },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString() }));
      },
    );
    req.on("timeout", () => req.destroy(new Error("gateway timeout")));
    req.on("error", reject);
    req.end(data);
  });
}

async function runJob(job) {
  const policy = makePolicy(job.host);
  let ip;
  try {
    ip = await resolveSafe(job.host);
  } catch (e) {
    return { ok: false, duration_ms: 0, failed_step: 1, error: `the host cannot be checked: ${e.message}`, steps: [] };
  }
  const args = [
    pinnedHostRules(job.host, ip),
    "--disable-dev-shm-usage", "--disable-gpu", "--disable-extensions", "--disable-background-networking", "--disable-component-update",
    "--no-first-run", "--mute-audio", "--disable-sync", "--no-default-browser-check", "--disable-features=Translate,MediaRouter",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--deny-permission-prompts",
  ];
  if (process.env.VEL_RUNNER_NO_SANDBOX === "1") args.push("--no-sandbox");
  return execute(job, {
    policy,
    newBrowser: () => chromium.launch({ headless: true, executablePath: process.env.VEL_CHROME_PATH || undefined, args, handleSIGINT: false, handleSIGTERM: false, handleSIGHUP: false }),
  });
}

let stopping = false;
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => (stopping = true));

async function worker(n) {
  while (!stopping) {
    let jobs = [];
    try {
      const r = await call("/w1/synthetic/claim", { max: 1 });
      if (r.status === 200) jobs = JSON.parse(r.body).jobs ?? [];
      else if (r.status !== 429) log("warn", "claim refused", { status: r.status, worker: n });
    } catch (e) {
      log("warn", "gateway unreachable", { error: String(e.message), worker: n });
    }
    if (jobs.length === 0) {
      await new Promise((ok) => setTimeout(ok, 5000));
      continue;
    }
    for (const job of jobs) {
      const result = await runJob(job).catch((e) => ({ ok: false, duration_ms: 0, failed_step: 1, error: "the runner failed unexpectedly", steps: [] }));
      try {
        const r = await call("/w1/synthetic/result", { lease_id: job.lease_id, result });
        log(r.status === 204 ? "info" : "warn", "result reported", { ok: result.ok, status: r.status, ms: result.duration_ms });
      } catch (e) {
        log("warn", "could not report result", { error: String(e.message) });
      }
    }
  }
}

log("info", "browser runner started", { concurrency });
await Promise.all(Array.from({ length: concurrency }, (_, i) => worker(i)));
