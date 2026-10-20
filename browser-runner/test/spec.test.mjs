import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { parse, validPath } from "../src/spec.mjs";

// The same file is read by the Go tests (pkg/synthetic): the two validators must agree.
const cases = JSON.parse(readFileSync(new URL("../../pkg/synthetic/testdata/spec_cases.json", import.meta.url), "utf8"));

test("every shared valid definition is accepted", () => {
  for (const c of cases.valid) assert.equal(parse(c).error, undefined, c);
});

test("every shared invalid definition is rejected", () => {
  for (const c of cases.invalid) assert.ok(parse(c).error, `accepted: ${c}`);
});

test("oversized and malformed input is rejected", () => {
  assert.ok(parse("").error);
  assert.ok(parse("not json").error);
  assert.ok(parse(JSON.stringify({ steps: [{ action: "goto", path: "/" }], pad: "x".repeat(40000) })).error);
  const many = { steps: [{ action: "goto", path: "/" }, ...Array.from({ length: 20 }, () => ({ action: "wait_ms", ms: 1 }))] };
  assert.ok(parse(many).error, "21 steps");
  many.steps.pop();
  assert.equal(parse(many).error, undefined, "20 steps");
});

test("paths", () => {
  for (const ok of ["/", "/a/b-c_d.html", "/search?q=a+b&page=2"]) assert.ok(validPath(ok), ok);
  for (const no of ["", "x", "//x", "/a//b", "/..", "/a/./b", "/a#b", "/a b", "/%2e%2E/x", "http://x/"]) assert.ok(!validPath(no), no);
});
