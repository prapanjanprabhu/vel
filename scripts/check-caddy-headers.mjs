// Fails when the dashboard security headers in deploy/caddy/Caddyfile differ from web/security-headers.json, which is
// what the local server and the tests use. Run in CI by scripts/check-deploy.sh.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

/** @param {string} caddyfile @returns {Record<string,string>} header name -> value inside the (secure_headers) snippet */
export function snippetHeaders(caddyfile) {
  const m = /\(secure_headers\)\s*\{\s*header\s*\{([\s\S]*?)\n\t\}\n\}/.exec(caddyfile);
  if (!m) throw new Error("(secure_headers) snippet not found in the Caddyfile");
  const out = {};
  for (const line of m[1].split("\n")) {
    const t = line.trim();
    if (!t || t.startsWith("-")) continue;
    const mm = /^([A-Za-z-]+)\s+"(.*)"$/.exec(t);
    if (!mm) throw new Error(`cannot parse header line: ${t}`);
    out[mm[1]] = mm[2];
  }
  return out;
}

/** @returns {string[]} differences, empty when identical */
export function compare(expected, actual) {
  const problems = [];
  for (const [k, v] of Object.entries(expected)) {
    if (!(k in actual)) problems.push(`Caddyfile is missing ${k}`);
    else if (actual[k] !== v) problems.push(`${k} differs:\n  web/security-headers.json: ${v}\n  Caddyfile:                  ${actual[k]}`);
  }
  for (const k of Object.keys(actual)) if (!(k in expected)) problems.push(`Caddyfile has an extra header ${k}`);
  return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const root = join(fileURLToPath(new URL(".", import.meta.url)), "..");
  const expected = JSON.parse(readFileSync(join(root, "web", "security-headers.json"), "utf8"));
  const actual = snippetHeaders(readFileSync(join(root, "deploy", "caddy", "Caddyfile"), "utf8"));
  const problems = compare(expected, actual);
  if (problems.length) {
    console.error(problems.join("\n"));
    process.exit(1);
  }
  console.log(`caddy headers match web/security-headers.json (${Object.keys(expected).length} headers)`);
}
