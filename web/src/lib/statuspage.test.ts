import { describe, expect, it } from "vitest";
import { toDrafts, validatePage } from "./statuspage";

const c = { monitor_id: "m1", display_name: "Website" };

describe("validatePage", () => {
  it("accepts a good page", () => expect(validatePage("acme-status", "Acme", [c])).toBeNull());
  it("does not check the slug when editing", () => expect(validatePage(null, "Acme", [])).toBeNull());
  it.each(["ab", "-abc", "abc-", "AB_cd", "a--b", "x".repeat(41), "café-page", "a/b"])("rejects slug %s", (slug) => {
    expect(validatePage(slug, "Acme", [])).toContain("address");
  });
  it("rejects a blank title, missing monitor or name, duplicates and too many components", () => {
    expect(validatePage("acme", "  ", [])).toContain("title");
    expect(validatePage("acme", "t", [{ monitor_id: "", display_name: "x" }])).toContain("choose a monitor");
    expect(validatePage("acme", "t", [{ monitor_id: "m", display_name: " " }])).toContain("public name");
    expect(validatePage("acme", "t", [c, c])).toContain("already listed");
    expect(validatePage("acme", "t", Array.from({ length: 51 }, (_, i) => ({ monitor_id: `m${i}`, display_name: "x" })))).toContain("at most 50");
  });
});

describe("toDrafts", () => {
  it("orders by position", () => {
    const out = toDrafts([
      { id: "2", monitor_id: "b", display_name: "B", position: 1 },
      { id: "1", monitor_id: "a", display_name: "A", position: 0 },
    ]);
    expect(out.map((d) => d.monitor_id)).toEqual(["a", "b"]);
  });
});
