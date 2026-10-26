import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { compare, snippetHeaders } from "./check-caddy-headers.mjs";

const real = readFileSync(new URL("../deploy/caddy/Caddyfile", import.meta.url), "utf8");
const expected = JSON.parse(readFileSync(new URL("../web/security-headers.json", import.meta.url), "utf8"));

test("the real Caddyfile carries exactly the dashboard headers", () => {
  assert.deepEqual(compare(expected, snippetHeaders(real)), []);
});

test("a changed, missing or extra header is reported", () => {
  const actual = snippetHeaders(real);
  assert.match(compare(expected, { ...actual, "X-Frame-Options": "SAMEORIGIN" }).join(), /X-Frame-Options differs/);
  const { "Referrer-Policy": _gone, ...rest } = actual;
  assert.match(compare(expected, rest).join(), /missing Referrer-Policy/);
  assert.match(compare(expected, { ...actual, "X-Extra": "1" }).join(), /extra header X-Extra/);
});

test("a Caddyfile without the snippet is an error", () => {
  assert.throws(() => snippetHeaders("example.com { respond 200 }"), /not found/);
});
