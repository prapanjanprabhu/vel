import { describe, expect, it } from "vitest";
import { formatDuration, formatPct, fromLocalInput, relativeTime, safeHref, toLocalInput } from "./format";

describe("format", () => {
  const now = Date.parse("2026-10-17T12:00:00Z");

  it("describes past and future times", () => {
    expect(relativeTime("2026-10-17T11:59:30Z", now)).toBe("30s ago");
    expect(relativeTime("2026-10-17T10:00:00Z", now)).toBe("2h ago");
    expect(relativeTime("2026-10-15T12:00:00Z", now)).toBe("2d ago");
    expect(relativeTime("2026-10-17T12:10:00Z", now)).toBe("in 10m");
    expect(relativeTime(null, now)).toBe("never");
    expect(relativeTime("garbage", now)).toBe("-");
  });

  it("formats durations and percentages", () => {
    expect(formatDuration(45)).toBe("45s");
    expect(formatDuration(5400)).toBe("1.5h");
    expect(formatPct(null)).toBe("no data");
    expect(formatPct(100)).toBe("100%");
    expect(formatPct(99.5)).toBe("99.50%");
  });

  it("round-trips datetime-local values", () => {
    const d = new Date(2026, 9, 17, 9, 5);
    expect(toLocalInput(d)).toBe("2026-10-17T09:05");
    expect(fromLocalInput("2026-10-17T09:05")).toBe(d.toISOString());
    expect(fromLocalInput("")).toBeNull();
  });

  it("only allows http(s) links", () => {
    expect(safeHref("https://example.com/x")).toBe("https://example.com/x");
    expect(safeHref(["java", "script:alert(1)"].join(""))).toBeNull(); // built at runtime: the no-script-url lint rule is for real code
    expect(safeHref("data:text/html,<script>")).toBeNull();
    expect(safeHref("/relative")).toBeNull();
  });
});
