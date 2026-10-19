// Production-like server for the static dashboard: serves out/ with the strict headers from security-headers.json
// and proxies /v1, /hb and /l to the API so everything is same-origin (cookies, CSRF and the Origin check then work
// exactly as behind Caddy). Caddy is the real production front door (Step 19); this exists for local runs and tests.
import { createServer, request as httpRequest } from "node:http";
import { createReadStream, existsSync, readFileSync, statSync } from "node:fs";
import { extname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};
const PROXIED = ["/v1/", "/hb/", "/l/"];
const HOP = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "host", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "forwarded", "x-real-ip"]);

/** Resolves a URL path to a file under root, or null. Never leaves root. */
export function resolveFile(root, urlPath) {
  let p;
  try {
    p = decodeURIComponent(urlPath.split("?")[0]);
  } catch {
    return null;
  }
  if (p.includes("\0")) return null;
  const candidates = p.endsWith("/") ? [`${p}index.html`] : [p, `${p}.html`, `${p}/index.html`];
  for (const c of candidates) {
    // normalize("/" + c) cannot climb above "/", so ".." segments collapse instead of escaping root.
    const full = resolve(root, `.${normalize(`/${c}`)}`);
    if (full !== root && !full.startsWith(root + sep)) return null;
    if (existsSync(full) && statSync(full).isFile()) return full;
  }
  return null;
}

export function createHandler({ root, api, headers, redirectLoopback = false }) {
  const rootAbs = resolve(root);
  const apiUrl = new URL(api);
  return (req, res) => {
    const url = req.url ?? "/";
    const withHeaders = (extra = {}) => ({ ...headers, ...extra });

    // The API accepts requests only from its configured origin (http://localhost:PORT in development). Opening the
    // app by IP address would make every sign-in fail with "cross-origin request refused", so send the browser to the
    // right name instead.
    const host = (req.headers.host ?? "").toLowerCase();
    if (redirectLoopback && (host.startsWith("127.0.0.1") || host.startsWith("[::1]"))) {
      res.writeHead(308, withHeaders({ Location: `http://localhost:${host.split(":").pop()}${url}`, "Cache-Control": "no-store" }));
      res.end();
      return;
    }

    if (PROXIED.some((p) => url.startsWith(p))) {
      const upstream = httpRequest(
        { host: apiUrl.hostname, port: apiUrl.port || 80, method: req.method, path: url, headers: Object.fromEntries(Object.entries(req.headers).filter(([k]) => !HOP.has(k))) },
        (up) => {
          res.writeHead(up.statusCode ?? 502, up.headers);
          up.pipe(res);
        },
      );
      // The proxy sets forwarding headers itself; client-supplied ones are dropped above so they cannot be spoofed.
      upstream.setHeader("X-Forwarded-For", req.socket.remoteAddress ?? "");
      upstream.setHeader("X-Forwarded-Proto", "https");
      upstream.on("error", () => {
        if (!res.headersSent) res.writeHead(502, withHeaders({ "Content-Type": "application/json", "Cache-Control": "no-store" }));
        res.end('{"error":{"code":"bad_gateway","message":"The API is not reachable."}}');
      });
      req.pipe(upstream);
      return;
    }

    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, withHeaders({ Allow: "GET, HEAD" }));
      res.end();
      return;
    }
    const file = resolveFile(rootAbs, url);
    if (!file) {
      const nf = resolveFile(rootAbs, "/404");
      res.writeHead(404, withHeaders({ "Content-Type": MIME[".html"], "Cache-Control": "no-store" }));
      res.end(nf ? readFileSync(nf) : "Not found");
      return;
    }
    const immutable = file.includes(`${sep}_next${sep}static${sep}`);
    const type = MIME[extname(file)] ?? "application/octet-stream";
    res.writeHead(200, withHeaders({ "Content-Type": type, "Cache-Control": immutable ? "public, max-age=31536000, immutable" : "no-store" }));
    if (req.method === "HEAD") res.end();
    else createReadStream(file).pipe(res);
  };
}

export function loadHeaders() {
  return JSON.parse(readFileSync(join(here, "..", "security-headers.json"), "utf8"));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT ?? 3000);
  const root = process.env.VEL_WEB_ROOT ?? join(here, "..", "out");
  const api = process.env.VEL_API_URL ?? "http://127.0.0.1:8080";
  if (!existsSync(root)) {
    console.error(`serve: ${root} does not exist; run "npm run build" first`);
    process.exit(1);
  }
  // Plain HTTP on loopback by default. HSTS and upgrade-insecure-requests only make sense behind TLS, so they are
  // dropped unless VEL_WEB_TLS_FRONTED=1 (set by the deployment that terminates TLS in front of this process).
  const headers = loadHeaders();
  if (process.env.VEL_WEB_TLS_FRONTED !== "1") {
    delete headers["Strict-Transport-Security"];
    headers["Content-Security-Policy"] = headers["Content-Security-Policy"].replace("; upgrade-insecure-requests", "");
  }
  createServer(createHandler({ root, api, headers, redirectLoopback: true })).listen(port, process.env.HOST ?? "127.0.0.1", () => {
    console.log(`serve: http://${process.env.HOST ?? "127.0.0.1"}:${port} (API ${api})`);
  });
}
