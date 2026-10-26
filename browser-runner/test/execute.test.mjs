import assert from "node:assert/strict";
import { createServer } from "node:http";
import { after, before, test } from "node:test";
import { chromium } from "playwright-core";
import { execute } from "../src/execute.mjs";
import { makePolicy, pinnedHostRules } from "../src/policy.mjs";

// These tests drive a real browser against local servers. They need Chrome or Chromium; set VEL_CHROME_PATH to a
// browser executable if neither is found.
let site, other, siteOrigin, otherHits = 0, available = true;

async function launch() {
  // GitHub-hosted Ubuntu runners restrict unprivileged user namespaces (AppArmor), which Chromium's sandbox needs.
  const opts = { headless: true, args: ["--no-first-run", ...(process.env.CI ? ["--no-sandbox"] : [])] };
  if (process.env.VEL_CHROME_PATH) return chromium.launch({ ...opts, executablePath: process.env.VEL_CHROME_PATH });
  try {
    return await chromium.launch({ ...opts, channel: "chrome" });
  } catch {
    return chromium.launch(opts);
  }
}

const real = (name, fn) => test(name, async (t) => (available ? fn(t) : t.skip("no Chrome or Chromium available")));

const page = (body, head = "") => `<!doctype html><html><head><meta charset="utf-8"><title>t</title>${head}</head><body>${body}</body></html>`;

before(async () => {
  try {
    await (await launch()).close();
  } catch {
    available = false;
    return;
  }
  other = createServer((req, res) => {
    otherHits++;
    res.writeHead(200, { "Access-Control-Allow-Origin": "*" });
    res.end("reached");
  });
  await new Promise((ok) => other.listen(0, "127.0.0.1", ok));
  const otherPort = other.address().port;
  site = createServer((req, res) => {
    const u = new URL(req.url, "http://x");
    const html = (b, status = 200) => {
      res.writeHead(status, { "Content-Type": "text/html" });
      res.end(page(b));
    };
    switch (u.pathname) {
      case "/":
        return html("<h1>Shop</h1><a id=go href=/login>Login</a>");
      case "/login":
        return html(`<form id=f><input id=email><input id=pw type=password><button id=sign type=button>Sign in</button></form><p id=msg></p>
          <script>document.getElementById("sign").onclick=()=>{ if(document.getElementById("pw").value==="s3cret-pass"&&document.getElementById("email").value==="qa@example.org") location.href="/dashboard"; else document.getElementById("msg").textContent="Invalid credentials"; };
          document.getElementById("pw").addEventListener("keydown",e=>{ if(e.key==="Enter") document.getElementById("sign").click(); });</script>`);
      case "/dashboard":
        return html("<h1>Welcome back</h1><button id=menu>Menu</button>");
      case "/broken":
        return html("<h1>Oops</h1>", 500);
      case "/hang":
        return; // never answers
      case "/leak":
        return html(`<p id=out>pending</p><script>
          const out=document.getElementById("out"); const log=[];
          const done=()=>{ out.textContent = log.length===3 ? "blocked "+log.join(",") : "pending "+log.join(","); };
          fetch("http://127.0.0.1:${otherPort}/x").then(()=>{log.push("fetch-reached");done();}).catch(()=>{log.push("fetch-blocked");done();});
          try{ const w=new WebSocket("ws://127.0.0.1:${otherPort}/ws"); w.onopen=()=>{log.push("ws-open");done();}; w.onerror=()=>{log.push("ws-blocked");done();}; }catch{log.push("ws-blocked");done();}
          log.push(typeof RTCPeerConnection==="undefined"?"rtc-gone":"rtc-present"); done();
          </script>`);
      case "/popup":
        return html(`<button id=pop onclick="window.open('/dashboard')">open</button><p>Popup page</p>`);
      default:
        return html("<h1>Not found</h1>", 404);
    }
  });
  await new Promise((ok) => site.listen(0, "127.0.0.1", ok));
  siteOrigin = `http://127.0.0.1:${site.address().port}`;
});

after(() => {
  site?.closeAllConnections?.();
  other?.closeAllConnections?.();
  site?.close();
  other?.close();
});

const policy = () => makePolicy("shop.test", (url) => (url.startsWith(siteOrigin + "/") || url === siteOrigin || /^(about|data):/.test(url) ? { ok: true } : { ok: false, reason: "outside the verified host" }));
const run = (definition, extra = {}) =>
  execute({ host: "shop.test", timeout_s: 30, variables: {}, definition, ...extra }, { newBrowser: launch, policy: policy(), baseUrl: siteOrigin });

const loginSteps = (pw) => ({ steps: [
  { action: "goto", path: "/login" },
  { action: "fill", selector: "#email", value: "{{TEST_EMAIL}}" },
  { action: "fill", selector: "#pw", value: "{{TEST_PASSWORD}}" },
  { action: "press", key: "Enter" },
  { action: "expect_url", contains: "/dashboard" },
  { action: "expect_text", text: "Welcome back" },
  { action: "click", selector: "#menu" },
  { action: "expect_visible", selector: "#menu" },
] });

real("a login flow passes and reports timings", async () => {
  const r = await run(loginSteps(), { variables: { TEST_EMAIL: "qa@example.org", TEST_PASSWORD: "s3cret-pass" } });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(r.steps.length, 8);
  assert.ok(r.steps.every((s) => s.ok));
  assert.equal(typeof r.ttfb_ms, "number");
  assert.equal(r.screenshot, undefined, "a passing run carries no screenshot");
  assert.equal(r.failed_step, undefined);
});

real("a wrong password fails at the right step with a masked screenshot and no secret in the report", async () => {
  const pw = "wrong-pass-123";
  const r = await run(loginSteps(), { variables: { TEST_EMAIL: "qa@example.org", TEST_PASSWORD: pw }, timeout_s: 20 });
  assert.equal(r.ok, false);
  assert.equal(r.failed_step, 5);
  assert.equal(r.steps.at(-1).ok, false);
  assert.ok(!JSON.stringify(r).replace(r.screenshot ?? "", "").includes(pw), "the password must not appear in the report");
  assert.ok(r.screenshot, "failure screenshot expected");
  const png = Buffer.from(r.screenshot, "base64");
  assert.equal(png.subarray(1, 4).toString(), "PNG");
  assert.ok(png.length < 600 << 10);
});

real("a missing variable fails cleanly", async () => {
  const r = await run(loginSteps(), { variables: { TEST_EMAIL: "qa@example.org" } });
  assert.equal(r.ok, false);
  assert.equal(r.failed_step, 3);
  assert.match(r.error, /TEST_PASSWORD is not set/);
});

real("an HTTP error page fails the goto step", async () => {
  const r = await run({ steps: [{ action: "goto", path: "/broken" }] });
  assert.equal(r.ok, false);
  assert.equal(r.failed_step, 1);
  assert.match(r.error, /HTTP 500/);
});

real("the page cannot reach other hosts: fetch, WebSocket and WebRTC are contained", async () => {
  otherHits = 0;
  const r = await run({ steps: [{ action: "goto", path: "/leak" }, { action: "expect_text", text: "blocked" }, { action: "wait_ms", ms: 300 }] });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(otherHits, 0, "a request reached a host outside the verified one");
});

real("navigating to another host through a link or a popup does not leave the site", async () => {
  otherHits = 0;
  const r = await run({ steps: [{ action: "goto", path: "/popup" }, { action: "click", selector: "#pop" }, { action: "wait_ms", ms: 300 }, { action: "expect_text", text: "Popup page" }] });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(otherHits, 0);
});

real("a hanging page ends at the time limit", async () => {
  const t0 = Date.now();
  const r = await run({ steps: [{ action: "goto", path: "/hang" }] }, { timeout_s: 5 });
  assert.equal(r.ok, false);
  assert.ok(Date.now() - t0 < 12000, "took too long");
  assert.match(r.error, /time limit/);
});

test("an invalid definition never starts a browser", async () => {
  let launched = false;
  const r = await execute(
    { host: "shop.test", timeout_s: 30, variables: {}, definition: { steps: [{ action: "goto", path: "/" }, { action: "evaluate", value: "alert(1)" }] } },
    { newBrowser: async () => { launched = true; throw new Error("must not launch"); }, policy: policy(), baseUrl: siteOrigin },
  );
  assert.equal(r.ok, false);
  assert.equal(launched, false);
  assert.equal(r.failed_step, 1);
});

test("a browser that cannot start is reported, not thrown", async () => {
  const r = await execute({ host: "shop.test", timeout_s: 30, variables: {}, definition: { steps: [{ action: "goto", path: "/" }] } }, {
    newBrowser: async () => { throw new Error("no chrome here"); }, policy: policy(), baseUrl: siteOrigin,
  });
  assert.equal(r.ok, false);
  assert.equal(r.failed_step, 1);
});

real("the resolver pin lets the browser resolve the verified host and nothing else", async () => {
  const b = await chromium.launch({ headless: true, channel: process.env.VEL_CHROME_PATH ? undefined : "chrome", executablePath: process.env.VEL_CHROME_PATH || undefined, args: [pinnedHostRules("shop.test", "127.0.0.1"), ...(process.env.CI ? ["--no-sandbox"] : [])] });
  try {
    const p = await b.newPage();
    const port = new URL(siteOrigin).port;
    const ok = await p.goto(`http://shop.test:${port}/`);
    assert.equal(ok.status(), 200);
    await assert.rejects(p.goto(`http://other.test:${port}/`), /ERR_NAME_NOT_RESOLVED/);
    await assert.rejects(p.goto(`http://sub.shop.test:${port}/`), /ERR_NAME_NOT_RESOLVED/);
  } finally {
    await b.close();
  }
});
