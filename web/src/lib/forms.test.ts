import { describe, expect, it } from "vitest";
import { buildMonitorBody } from "@/components/MonitorForm";
import { buildScheduleBody } from "@/components/ScheduleForm";
import { sparkPoints } from "@/components/Sparkline";
import { buildChannelConfig, emptyChannelFields } from "./channels";
import { validatePolicy } from "./policy";

const mon = { name: " web ", type: "http" as const, target: " https://example.com ", interval: "300", regions: ["in", "eu"], keyword: "", keywordAbsent: false, expectedEvery: "86400", grace: "600" };

describe("buildMonitorBody", () => {
  it("trims and includes regions for http", () => {
    expect(buildMonitorBody(mon)).toEqual({ name: "web", type: "http", target: "https://example.com", interval_s: 300, regions: ["in", "eu"] });
  });
  it("adds keyword config", () => {
    expect(buildMonitorBody({ ...mon, type: "keyword", keyword: "ok", keywordAbsent: true }).config).toEqual({ keyword: "ok", keyword_absent: true });
  });
  it("sends only heartbeat config for heartbeats", () => {
    expect(buildMonitorBody({ ...mon, type: "heartbeat" })).toEqual({ name: "web", type: "heartbeat", config: { expected_every_s: 86400, grace_s: 600 } });
  });
});

describe("buildScheduleBody", () => {
  const v = { name: "Primary", timeZone: "Asia/Kolkata", startLocal: "2026-10-19T00:00", shiftHours: "168", handoff: "09:00", memberIds: ["u1"] };

  it("builds a UTC rotation", () => {
    const r = buildScheduleBody(v);
    expect(r.error).toBeUndefined();
    expect(r.body).toMatchObject({ name: "Primary", time_zone: "Asia/Kolkata", rotation: { shift_hours: 168, handoff_time: "09:00", member_ids: ["u1"] } });
  });

  it.each([
    [{ shiftHours: "0" }, "Shift length"],
    [{ shiftHours: "745" }, "Shift length"],
    [{ shiftHours: "1.5" }, "Shift length"],
    [{ handoff: "9am" }, "Handoff"],
    [{ memberIds: [] }, "at least one"],
    [{ startLocal: "" }, "start time"],
  ])("rejects %j", (patch, text) => {
    expect(buildScheduleBody({ ...v, ...patch }).error).toContain(text);
  });
});

describe("validatePolicy", () => {
  const step = { target_kind: "user" as const, target_id: "u", wait_minutes: 5 };

  it("accepts a good policy", () => expect(validatePolicy("p", [step])).toBeNull());

  it("rejects empty name, no steps, unselected targets, bad waits and too many steps", () => {
    expect(validatePolicy(" ", [step])).toContain("name");
    expect(validatePolicy("p", [])).toContain("at least one");
    expect(validatePolicy("p", [{ ...step, target_id: "" }])).toContain("Step 1");
    expect(validatePolicy("p", [{ ...step, wait_minutes: -1 }])).toContain("wait");
    expect(validatePolicy("p", [{ ...step, wait_minutes: 1441 }])).toContain("wait");
    expect(validatePolicy("p", Array(11).fill(step))).toContain("at most 10");
  });
});

describe("buildChannelConfig", () => {
  it("validates per kind", () => {
    expect(buildChannelConfig("email", { ...emptyChannelFields, to: "a@example.com" }).config).toEqual({ to: "a@example.com" });
    expect(buildChannelConfig("email", { ...emptyChannelFields, to: "nope" }).error).toBeDefined();
    expect(buildChannelConfig("telegram", { ...emptyChannelFields, botToken: "t", chatId: "-1" }).config).toEqual({ bot_token: "t", chat_id: "-1" });
    expect(buildChannelConfig("slack", { ...emptyChannelFields, webhookUrl: "http://insecure" }).error).toBeDefined();
    expect(buildChannelConfig("webhook", { ...emptyChannelFields, url: "https://x.example", secret: "short" }).error).toContain("16");
    expect(buildChannelConfig("webhook", { ...emptyChannelFields, url: "https://x.example" }).config).toEqual({ url: "https://x.example" });
    expect(buildChannelConfig("webhook", { ...emptyChannelFields, url: "ftp://x" }).error).toBeDefined();
  });
});

describe("sparkPoints", () => {
  it("skips failed checks and scales to the maximum", () => {
    const pts = sparkPoints([100, null, 200], 100, 50).split(" ");
    expect(pts).toHaveLength(2);
    expect(pts[1]?.startsWith("100.0,")).toBe(true);
  });
  it("is safe on empty and flat input", () => {
    expect(sparkPoints([], 100, 50)).toBe("");
    expect(sparkPoints([0, 0], 100, 50)).not.toContain("NaN");
  });
});
