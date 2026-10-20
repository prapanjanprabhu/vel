import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setCsrf } from "@/lib/api";
import { SessionProvider } from "@/lib/session";
import { mockFetch } from "@/lib/testutil";
import type { BrowserCheck, Me, Role, SecurityDomain } from "@/lib/types";

vi.mock("next/router", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn(), pathname: "/browser", query: {}, isReady: true, reload: vi.fn() }) }));
vi.mock("next/head", () => ({ default: ({ children }: { children: ReactNode }) => <>{children}</> }));

import BrowserChecks from "@/pages/browser";

const me = (role: Role): Me => ({
  kind: "session", user_id: "u1", tenant_id: "t1", role, csrf_token: "c", fresh: true,
  profile: { email: "me@example.test", memberships: [{ tenant_id: "t1", name: "Acme", role }], totp_enabled: false, passkeys: 0 },
});
const domain = { id: "d1", hostname: "shop.example.org", verified: true } as SecurityDomain;
const check: BrowserCheck = {
  id: "c1", name: "Customer login", domain_id: "d1", hostname: "shop.example.org", interval_s: 900, timeout_s: 60, regions: ["eu"], paused: false,
  next_run_at: "2026-10-20T00:00:00Z", last_run_at: "2026-10-19T23:50:00Z", last_ok: false, created_at: "2026-10-19T00:00:00Z",
  variables: [{ name: "TEST_PASSWORD", is_secret: true }],
  definition: { steps: [{ action: "goto", path: "/login" }, { action: "fill", selector: "#pw", value: "{{TEST_PASSWORD}}" }] },
};

function setup(role: Role) {
  return mockFetch((c) => {
    if (c.path === "/v1/me") return { body: me(role) };
    if (c.path === "/v1/synthetic/checks" && c.method === "GET") return { body: { checks: [check] } };
    if (c.path === "/v1/synthetic/checks" && c.method === "POST") return { status: 201, body: { ...check, id: "c2" } };
    if (c.path === "/v1/security/domains") return { body: { domains: [domain] } };
    if (c.path.startsWith("/v1/synthetic/checks/c1/runs")) return { body: { runs: [{ id: "r1", region: "eu", started_at: "2026-10-19T23:50:00Z", ok: false, duration_ms: 1200, ttfb_ms: 90, lcp_ms: null, cls: null, failed_step: 2, error: "step 2 (fill) failed: timeout", steps: [], has_screenshot: true }] } };
    if (c.path.startsWith("/v1/synthetic/checks/c1/variables/")) return { body: {} };
  });
}
const wrap = () => render(<SessionProvider><BrowserChecks /></SessionProvider>);

beforeEach(() => setCsrf(""));
afterEach(() => vi.unstubAllGlobals());

describe("browser checks page", () => {
  it("lists checks, shows runs with a screenshot link and never shows a secret value", async () => {
    const user = userEvent.setup();
    setup("admin");
    wrap();
    expect(await screen.findByText("Customer login")).toBeTruthy();
    expect(screen.getByText("failing")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Details for Customer login" }));
    expect(await screen.findByText("failed at step 2")).toBeTruthy();
    const link = screen.getByRole("link", { name: "Failure screenshot" });
    expect(link.getAttribute("href")).toBe("/v1/synthetic/runs/r1/screenshot");
    expect(link.getAttribute("rel")).toContain("noopener");
    expect(screen.getByText("{{TEST_PASSWORD}}", { selector: "code" })).toBeTruthy();
  });

  it("creates a check with the chosen domain, steps and regions", async () => {
    const user = userEvent.setup();
    const calls = setup("member");
    wrap();
    await user.click(await screen.findByRole("button", { name: "New browser check" }));
    await user.type(screen.getByLabelText("Name"), "Checkout");
    await user.click(screen.getByRole("button", { name: "Create check" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path === "/v1/synthetic/checks")).toBe(true));
    const body = calls.find((c) => c.method === "POST" && c.path === "/v1/synthetic/checks")?.body as { name: string; domain_id: string; regions: string[]; definition: { steps: unknown[] } };
    expect(body).toMatchObject({ name: "Checkout", domain_id: "d1", regions: ["eu"] });
    expect(body.definition.steps.length).toBeGreaterThan(3);
  });

  it("rejects steps that are not JSON without calling the server", async () => {
    const user = userEvent.setup();
    const calls = setup("member");
    wrap();
    await user.click(await screen.findByRole("button", { name: "New browser check" }));
    await user.type(screen.getByLabelText("Name"), "Bad");
    const steps = screen.getByLabelText("Steps (JSON)");
    await user.clear(steps);
    await user.type(steps, "not json");
    await user.click(screen.getByRole("button", { name: "Create check" }));
    expect(await screen.findByText("The steps are not valid JSON.")).toBeTruthy();
    expect(calls.some((c) => c.method === "POST")).toBe(false);
  });

  it("only admins can manage test-account values; viewers cannot change anything", async () => {
    const user = userEvent.setup();
    setup("viewer");
    wrap();
    await user.click(await screen.findByRole("button", { name: "Details for Customer login" }));
    await screen.findByText("Test-account values");
    expect(screen.queryByRole("button", { name: "New browser check" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Run .* now/ })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Remove TEST_PASSWORD/ })).toBeNull();
    expect(screen.queryByLabelText("Value")).toBeNull();
  });
});
