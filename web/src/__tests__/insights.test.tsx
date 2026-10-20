import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setCsrf } from "@/lib/api";
import { SessionProvider } from "@/lib/session";
import { mockFetch } from "@/lib/testutil";
import type { InsightReport, InsightTrend, Me } from "@/lib/types";

vi.mock("next/router", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn(), pathname: "/insights", query: {}, isReady: true, reload: vi.fn() }) }));
vi.mock("next/head", () => ({ default: ({ children }: { children: ReactNode }) => <>{children}</> }));

import Insights from "@/pages/insights";

const me: Me = {
  kind: "session", user_id: "u1", tenant_id: "t1", role: "viewer", csrf_token: "c", fresh: true,
  profile: { email: "me@example.test", memberships: [{ tenant_id: "t1", name: "Acme", role: "viewer" }], totp_enabled: false, passkeys: 0 },
};
const report: InsightReport = {
  period: { from: "2026-09-20T00:00:00Z", to: "2026-10-20T00:00:00Z", days: 30 }, slo: 99.9,
  totals: { monitors: 2, incidents: 3, downtime_minutes: 45, mttr_minutes: 15, uptime: 99.896, findings: 2 },
  monitors: [
    { id: "m1", name: "Web", type: "http", paused: false, checks: 8640, success_rate: 99.5, uptime: 99.896, downtime_minutes: 45, incidents: 3, mttr_minutes: 15, p50_typical_ms: 90, p95_typical_ms: 200, p95_worst_ms: 900, last_incident_at: "2026-10-19T00:00:00Z" },
    { id: "m2", name: "Quiet", type: "http", paused: false, checks: 0, success_rate: null, uptime: null, downtime_minutes: 0, incidents: 0, mttr_minutes: null, p50_typical_ms: null, p95_typical_ms: null, p95_worst_ms: null, last_incident_at: null },
  ],
  insights: [
    { id: "below_slo", severity: "medium", monitor_id: "m1", monitor: "Web", title: "Confirmed uptime was 99.896%, below the 99.90% target", detail: "Uptime counts the time incidents were open.", inputs: { uptime_percent: 99.896, target_percent: 99.9, incidents: 3 } },
    { id: "expiry_certificate", severity: "high", title: "The certificate of Web expires in 5 days", detail: "Expires 2026-10-25.", inputs: { days_left: 5 } },
  ],
  clusters: [{ start: "2026-10-10T10:00:00Z", end: null, monitors: ["API", "Web"], shared_host: "shop.example.com", detail: "2 monitors opened incidents within 10 minutes of each other." }],
  expiries: [{ kind: "certificate", subject: "Web", expires_at: "2026-10-25T00:00:00Z", days_left: 5, severity: "high" }],
  synthetic: [], notes: ["Vel receives no deployment events, so it never attributes an incident to a deployment."],
};
const trend: InsightTrend = {
  period: report.period, monitor: "Web",
  days: [{ date: "2026-10-18", checks: 288, success_rate: 100, p95_ms: 200, downtime_minutes: 0 }, { date: "2026-10-19", checks: 0, success_rate: null, p95_ms: null, downtime_minutes: 0 }, { date: "2026-10-20", checks: 100, success_rate: 97, p95_ms: 600, downtime_minutes: 45 }],
  annotations: [{ kind: "incident", title: "down", start: "2026-10-20T01:00:00Z", end: null, note: "major" }, { kind: "maintenance", title: "Patching", start: "2026-10-18T02:00:00Z", end: "2026-10-18T03:00:00Z" }],
};

function setup() {
  return mockFetch((c) => {
    if (c.path === "/v1/me") return { body: me };
    if (c.path.startsWith("/v1/insights/report")) return { body: report };
    if (c.path.startsWith("/v1/insights/monitors/m1")) return { body: trend };
  });
}
const wrap = () => render(<SessionProvider><Insights /></SessionProvider>);

beforeEach(() => setCsrf(""));
afterEach(() => vi.unstubAllGlobals());

describe("reports page", () => {
  it("shows totals, findings with their inputs, honest 'no data' and the caveats", async () => {
    setup();
    wrap();
    expect(await screen.findByText("Confirmed uptime was 99.896%, below the 99.90% target")).toBeTruthy();
    expect(screen.getByText("uptime percent:")).toBeTruthy();
    expect(screen.getAllByText("no data").length).toBeGreaterThan(0); // the quiet monitor never reads 100%
    expect(screen.getByText(/never attributes an incident to a deployment/)).toBeTruthy();
    expect(screen.getByText(/shop\.example\.com|2 monitors opened incidents/)).toBeTruthy();
    const csv = screen.getByRole("link", { name: /Incidents CSV/ });
    expect(csv.getAttribute("href")).toBe("/v1/insights/export?kind=incidents&days=30");
  });

  it("changes the period and target through the server, never locally", async () => {
    const user = userEvent.setup();
    const calls = setup();
    wrap();
    await screen.findByText("What needs attention");
    await user.selectOptions(screen.getByLabelText("Period"), "90");
    await user.selectOptions(screen.getByLabelText("Uptime target"), "99.99");
    await waitFor(() => expect(calls.some((c) => c.path === "/v1/insights/report?days=90&slo=99.99")).toBe(true));
  });

  it("opens a monitor trend with its incidents and maintenance listed as text too", async () => {
    const user = userEvent.setup();
    setup();
    wrap();
    await user.click(await screen.findByRole("button", { name: "Trend for Web" }));
    expect(await screen.findByRole("img", { name: /1 incident\(s\) and 1 maintenance window\(s\) marked/ })).toBeTruthy();
    expect(screen.getByText("Incidents (1)")).toBeTruthy();
    expect(screen.getByText("still open")).toBeTruthy();
    expect(screen.getByText(/Patching/)).toBeTruthy();
  });
});
