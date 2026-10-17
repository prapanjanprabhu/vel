// @vitest-environment node
import { describe, expect, it } from "vitest";
import { checkHtml } from "./check-export.mjs";

describe("checkHtml", () => {
  it("accepts external scripts, JSON data scripts and stylesheets from the same origin", () => {
    const html = `<html><head><link rel="stylesheet" href="/_next/static/css/a.css"/><script src="/_next/static/chunks/a.js" defer></script></head>
      <body><div id="__next"></div><script id="__NEXT_DATA__" type="application/json">{"props":{}}</script></body></html>`;
    expect(checkHtml(html)).toEqual([]);
  });

  it.each([
    ["inline script", "<script>alert(1)</script>", "inline script"],
    ["inline module", '<script type="module">import("x")</script>', "inline script"],
    ["handler attribute", '<img src="/a.png" onerror="x()">', "event handler"],
    ["handler with spaces", '<a href="/" onClick = "x()">y</a>', "event handler"],
    ["style attribute", '<div style="color:red">x</div>', "style attribute"],
    ["style element", "<style>a{color:red}</style>", "inline <style>"],
    ["javascript url", '<a href="javascript:alert(1)">x</a>', "script URL"],
    ["JAVASCRIPT url upper-case", '<a href=" JavaScript:alert(1)">x</a>', "script URL"],
    ["cross-origin script", '<script src="https://cdn.example.com/x.js"></script>', "cross-origin"],
    ["protocol-relative stylesheet", '<link rel="stylesheet" href="//cdn.example.com/x.css">', "cross-origin"],
  ])("flags %s", (_name, html, expected) => {
    expect(checkHtml(html).join("\n")).toContain(expected);
  });

  it("does not flag the words in text content", () => {
    expect(checkHtml("<p>onclick= is just text, style=also text</p>")).toEqual([]);
  });
});
