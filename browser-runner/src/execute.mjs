import { parse, variableOf } from "./spec.mjs";

const MAX_SCREENSHOT = 600 << 10;
const MAX_REQUESTS = 400;
const STEP_CAP_MS = 15000;
export const USER_AGENT = "VelBrowserCheck/1.0 (+https://vel.example/bot)";

const redact = (s, secrets) => {
  let out = String(s);
  for (const sec of secrets) {
    if (sec.length < 3) continue;
    for (const form of [sec, sec.replaceAll(" ", "+"), sec.replaceAll(" ", "%20")]) out = out.split(form).join("[redacted]");
  }
  return out;
};

// Only the first line of a Playwright error is kept: later lines are a call log that repeats typed values.
const briefError = (e, secrets) => redact(String(e?.message ?? e).split("\n")[0].slice(0, 300), secrets).slice(0, 500);

const OBSERVERS = () => {
  const v = (window.__vel = { lcp: null, cls: 0 });
  try {
    new PerformanceObserver((l) => {
      for (const e of l.getEntries()) v.lcp = Math.round(e.startTime);
    }).observe({ type: "largest-contentful-paint", buffered: true });
    new PerformanceObserver((l) => {
      for (const e of l.getEntries()) if (!e.hadRecentInput) v.cls += e.value;
    }).observe({ type: "layout-shift", buffered: true });
  } catch {
    /* unsupported metric: left empty */
  }
};

/**
 * Runs one job in a fresh, isolated browser context and returns the report for the API.
 * @param {{host:string, definition:unknown, timeout_s:number, variables:Record<string,string>}} job
 * @param {{ newBrowser: () => Promise<import("playwright-core").Browser>, policy: {check:(u:string)=>{ok:boolean,reason?:string}, site:string}, baseUrl?: string, now?: () => number }} deps
 */
export async function execute(job, deps) {
  const now = deps.now ?? Date.now;
  const t0 = now();
  const secrets = Object.values(job.variables ?? {});
  const parsed = parse(job.definition);
  const result = { ok: false, duration_ms: 0, steps: [] };
  const finish = () => {
    result.duration_ms = Math.min(now() - t0, 600000);
    return result;
  };
  if (parsed.error) {
    result.failed_step = 1;
    result.error = "the definition is not valid";
    return finish();
  }
  const steps = parsed.spec.steps;
  const base = deps.baseUrl ?? `https://${deps.policy.site}`;
  const deadline = t0 + Math.min(Math.max(job.timeout_s, 5), 120) * 1000;

  let browser;
  let timedOut = false;
  let timer;
  let context;
  let page;
  let blockedCount = 0;
  let requests = 0;
  try {
    browser = await deps.newBrowser();
    timer = setTimeout(() => {
      timedOut = true;
      browser.close().catch(() => {});
    }, Math.max(deadline - now(), 1000));
    context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      acceptDownloads: false,
      serviceWorkers: "block",
      permissions: [],
      userAgent: USER_AGENT,
      locale: "en-US",
      timezoneId: "UTC",
      ignoreHTTPSErrors: false,
      bypassCSP: false,
      offline: false,
    });
    await context.addInitScript(OBSERVERS);
    await context.route("**/*", (route) => {
      requests++;
      const verdict = deps.policy.check(route.request().url());
      if (!verdict.ok || requests > MAX_REQUESTS) {
        blockedCount++;
        return route.abort("blockedbyclient");
      }
      return route.continue();
    });
    // WebSockets bypass request routing, so they are checked explicitly; WebRTC is removed (it can open UDP paths).
    await context.routeWebSocket(/.*/, (ws) => {
      if (deps.policy.check(ws.url().replace(/^ws/, "http")).ok) ws.connectToServer();
      else {
        blockedCount++;
        ws.close({ code: 1008, reason: "blocked" });
      }
    });
    await context.addInitScript(() => {
      for (const k of ["RTCPeerConnection", "webkitRTCPeerConnection", "WebTransport"]) {
        try {
          Object.defineProperty(window, k, { value: undefined, configurable: false });
        } catch {
          /* already locked */
        }
      }
    });
    let mainOpened = false;
    context.on("page", (p) => {
      // The first page is ours; popups and new tabs are not part of a check. (The event fires before newPage() resolves.)
      if (!mainOpened) mainOpened = true;
      else p.close().catch(() => {});
    });
    page = await context.newPage();
    page.on("download", (d) => d.cancel().catch(() => {}));
    page.on("dialog", (d) => d.dismiss().catch(() => {}));
    page.on("filechooser", () => {});

    for (const [i, st] of steps.entries()) {
      const started = now();
      const left = deadline - started;
      const rec = { index: i, action: st.action, ok: false, ms: 0 };
      result.steps.push(rec);
      try {
        if (left <= 0 || timedOut) throw new Error("the time limit for this check was reached");
        await runStep(page, st, { base, variables: job.variables ?? {}, timeout: Math.min(STEP_CAP_MS, left) });
        rec.ok = true;
        rec.ms = now() - started;
        if (i === 0) {
          const t = await page.evaluate(() => performance.getEntriesByType("navigation")[0]?.responseStart ?? null).catch(() => null);
          if (typeof t === "number" && t >= 0) result.ttfb_ms = Math.round(t);
        }
      } catch (e) {
        rec.ms = now() - started;
        rec.error = timedOut ? "the time limit for this check was reached" : briefError(e, secrets);
        if (blockedCount > 0 && !timedOut) rec.error += ` (${blockedCount} request(s) outside the verified host were blocked)`;
        result.failed_step = i + 1;
        result.error = `step ${i + 1} (${st.action}) failed: ${rec.error}`;
        result.screenshot = await shoot(page);
        return finish();
      }
    }
    result.ok = true;
    const m = await page.evaluate(() => window.__vel ?? null).catch(() => null);
    if (m && typeof m.lcp === "number" && m.lcp >= 0) result.lcp_ms = m.lcp;
    if (m && typeof m.cls === "number") result.cls = Math.round(m.cls * 1000) / 1000;
    return finish();
  } catch (e) {
    result.ok = false;
    result.failed_step = result.failed_step ?? Math.max(result.steps.length, 1);
    result.error = timedOut ? "the time limit for this check was reached" : briefError(e, secrets);
    return finish();
  } finally {
    clearTimeout(timer);
    await context?.close().catch(() => {});
    await browser?.close().catch(() => {});
  }
}

async function runStep(page, st, { base, variables, timeout }) {
  switch (st.action) {
    case "goto": {
      const res = await page.goto(new URL(st.path, base).toString(), { waitUntil: "load", timeout });
      if (res && res.status() >= 400) throw new Error(`the page answered HTTP ${res.status()}`);
      return;
    }
    case "click":
      return page.locator(st.selector).first().click({ timeout });
    case "fill": {
      const name = variableOf(st.value);
      const value = name === null ? st.value : variables[name];
      if (value === undefined) throw new Error(`variable ${name} is not set`);
      return page.locator(st.selector).first().fill(value, { timeout });
    }
    case "press":
      return page.keyboard.press(st.key);
    case "expect_text":
      return page.getByText(st.text).first().waitFor({ state: "visible", timeout });
    case "expect_visible":
      return page.locator(st.selector).first().waitFor({ state: "visible", timeout });
    case "expect_url":
      return page.waitForURL((u) => u.href.includes(st.contains), { timeout });
    case "wait_ms":
      return page.waitForTimeout(Math.min(st.ms, timeout));
    default:
      throw new Error("unknown action");
  }
}

/** Failure screenshot with every input masked, so typed values cannot appear in the image. Omitted when too large. */
async function shoot(page) {
  try {
    const buf = await page.screenshot({ type: "png", fullPage: false, animations: "disabled", mask: [page.locator("input, textarea, [contenteditable]")], maskColor: "#6b7280", timeout: 5000 });
    return buf.length <= MAX_SCREENSHOT ? buf.toString("base64") : undefined;
  } catch {
    return undefined;
  }
}
