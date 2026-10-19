// @vitest-environment node
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createServer, request } from "node:http";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createHandler, loadHeaders, resolveFile } from "./serve.mjs";

let root;
let secretDir;
let web;
let upstream;
let lastUpstream;

function get(port, path, { method = "GET", headers = {}, body } = {}) {
  return new Promise((ok, fail) => {
    const req = request({ host: "127.0.0.1", port, path, method, headers }, (res) => {
      let data = "";
      res.on("data", (c) => (data += c));
      res.on("end", () => ok({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on("error", fail);
    req.end(body);
  });
}

beforeAll(async () => {
  const base = mkdtempSync(join(tmpdir(), "vel-web-"));
  root = join(base, "out");
  secretDir = join(base, "secret");
  mkdirSync(join(root, "_next", "static"), { recursive: true });
  mkdirSync(secretDir);
  writeFileSync(join(secretDir, "key.txt"), "TOP SECRET");
  writeFileSync(join(root, "index.html"), "<h1>home</h1>");
  writeFileSync(join(root, "monitors.html"), "<h1>monitors</h1>");
  writeFileSync(join(root, "404.html"), "<h1>nf</h1>");
  writeFileSync(join(root, "_next", "static", "a.js"), "1");

  upstream = createServer((req, res) => {
    lastUpstream = { url: req.url, headers: req.headers };
    res.writeHead(200, { "Content-Type": "application/json", "Set-Cookie": "a=b" });
    res.end('{"ok":true}');
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  web = createServer(createHandler({ root, api: `http://127.0.0.1:${upstream.address().port}`, headers: loadHeaders() }));
  await new Promise((r) => web.listen(0, "127.0.0.1", r));
});

afterAll(() => {
  web.close();
  upstream.close();
  rmSync(resolve(root, ".."), { recursive: true, force: true });
});

describe("static serving", () => {
  it("serves pages without extension and applies the security headers", async () => {
    const r = await get(web.address().port, "/monitors");
    expect(r.status).toBe(200);
    expect(r.body).toContain("monitors");
    expect(r.headers["content-security-policy"]).toContain("script-src 'self'");
    expect(r.headers["content-security-policy"]).not.toContain("unsafe-inline");
    expect(r.headers["x-content-type-options"]).toBe("nosniff");
    expect(r.headers["cache-control"]).toBe("no-store");
  });

  it("caches hashed assets immutably", async () => {
    const r = await get(web.address().port, "/_next/static/a.js");
    expect(r.headers["cache-control"]).toContain("immutable");
    expect(r.headers["content-type"]).toContain("javascript");
  });

  it("returns the 404 page with headers for unknown paths", async () => {
    const r = await get(web.address().port, "/nope");
    expect(r.status).toBe(404);
    expect(r.body).toContain("nf");
    expect(r.headers["content-security-policy"]).toBeDefined();
  });

  it("refuses non-GET methods on static paths", async () => {
    expect((await get(web.address().port, "/", { method: "POST" })).status).toBe(405);
  });

  it.each(["/../secret/key.txt", "/%2e%2e/secret/key.txt", "/..%2fsecret/key.txt", "/_next/../../secret/key.txt", "/%00", "/%E0%A4%A"])("does not escape the root via %s", async (p) => {
    const r = await get(web.address().port, p);
    expect(r.body).not.toContain("TOP SECRET");
  });
});

describe("resolveFile", () => {
  it("never returns a path outside the root", () => {
    expect(resolveFile(resolve(root), "/../secret/key.txt")).toBeNull();
    expect(resolveFile(resolve(root), "/index")).toBe(resolve(root, "index.html"));
  });
});

describe("API proxy", () => {
  it("forwards /v1, /hb and /l and keeps upstream headers", async () => {
    for (const p of ["/v1/me", "/hb/abc", "/l/xyz"]) {
      const r = await get(web.address().port, p);
      expect(r.status).toBe(200);
      expect(r.headers["set-cookie"]).toEqual(["a=b"]);
      expect(lastUpstream.url).toBe(p);
    }
  });

  it("replaces client-supplied forwarding headers instead of trusting them", async () => {
    await get(web.address().port, "/v1/me", { headers: { "X-Forwarded-For": "6.6.6.6", "X-Real-IP": "6.6.6.6", Forwarded: "for=6.6.6.6" } });
    expect(lastUpstream.headers["x-forwarded-for"]).toBe("127.0.0.1");
    expect(lastUpstream.headers["x-real-ip"]).toBeUndefined();
    expect(lastUpstream.headers["forwarded"]).toBeUndefined();
  });

  it("answers 502 JSON when the API is down", async () => {
    const dead = createServer(createHandler({ root, api: "http://127.0.0.1:1", headers: loadHeaders() }));
    await new Promise((r) => dead.listen(0, "127.0.0.1", r));
    const r = await get(dead.address().port, "/v1/me");
    dead.close();
    expect(r.status).toBe(502);
    expect(JSON.parse(r.body).error.code).toBe("bad_gateway");
  });

  it("can send IP-address visitors to localhost, where the API's origin check passes", async () => {
    const redirecting = createServer(createHandler({ root, api: "http://127.0.0.1:9", headers: {}, redirectLoopback: true }));
    await new Promise((ok) => redirecting.listen(0, "127.0.0.1", ok));
    const port = redirecting.address().port;
    const r = await get(port, "/login?x=1");
    redirecting.close();
    expect(r.status).toBe(308);
    expect(r.headers.location).toBe(`http://localhost:${port}/login?x=1`);
  });
});
