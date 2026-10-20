import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setCsrf } from "@/lib/api";
import { SessionProvider } from "@/lib/session";
import { mockFetch } from "@/lib/testutil";
import type { BillingSummary, Me, Role } from "@/lib/types";

const query: Record<string, string> = {};
vi.mock("next/router", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn(), pathname: "/billing", query, isReady: true, reload: vi.fn() }) }));
vi.mock("next/head", () => ({ default: ({ children }: { children: ReactNode }) => <>{children}</> }));

import Billing from "@/pages/billing";

const me = (role: Role): Me => ({
  kind: "session", user_id: "u1", tenant_id: "t1", role, csrf_token: "c", fresh: true,
  profile: { email: "me@example.test", memberships: [{ tenant_id: "t1", name: "Acme", role }], totp_enabled: false, passkeys: 0 },
});
const lim = { monitors: 5, min_interval_s: 300, status_pages: 1, members: 2, synthetic_checks: 0, security_domains: 1 };
const base: BillingSummary = {
  plan: "free", plan_name: "Free", limits: lim, usage: { monitors: 5, status_pages: 1, members: 1, synthetic_checks: 0, security_domains: 0 }, over_limit: [], status: "none",
  current_period_end: null, cancel_at_period_end: false, past_due_since: null, grace_ends_at: null, billing_configured: true, has_customer: false,
  plans: [
    { id: "free", name: "Free", limits: lim, available: false, current: true },
    { id: "team", name: "Team", limits: { ...lim, monitors: 50, min_interval_s: 60 }, available: true, current: false },
  ],
};

function setup(role: Role, summary: Partial<BillingSummary> = {}) {
  return mockFetch((c) => {
    if (c.path === "/v1/me") return { body: me(role) };
    if (c.path === "/v1/billing") return { body: { ...base, ...summary } };
    if (c.path === "/v1/billing/checkout") return { body: { url: "about:blank#checkout" } };
  });
}
const wrap = () => render(<SessionProvider><Billing /></SessionProvider>);

beforeEach(() => {
  setCsrf("");
  delete query.checkout;
});
afterEach(() => vi.unstubAllGlobals());

describe("billing page", () => {
  it("shows usage against limits and offers purchasable plans", async () => {
    const user = userEvent.setup();
    const calls = setup("owner");
    wrap();
    expect(await screen.findByText("Free plan")).toBeTruthy();
    expect(screen.getByLabelText("Monitors: 5 of 5 used")).toBeTruthy();
    expect(screen.getByText("no subscription")).toBeTruthy();
    const assign = vi.fn();
    Object.defineProperty(window, "location", { value: { ...window.location, assign }, configurable: true });
    await user.click(screen.getByRole("button", { name: "Choose Team" }));
    await waitFor(() => expect(calls.find((c) => c.path === "/v1/billing/checkout")?.body).toEqual({ plan: "team" }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith("about:blank#checkout"));
  });

  it("explains an over-limit team without alarm and a failed payment with its deadline", async () => {
    setup("owner", { over_limit: ["monitors"], status: "past_due", grace_ends_at: "2026-10-27T00:00:00Z", has_customer: true, usage: { ...base.usage, monitors: 9 } });
    wrap();
    expect(await screen.findByText(/over the limit of this plan for: monitors/)).toBeTruthy();
    expect(screen.getByText(/last payment failed/)).toBeTruthy();
    expect(screen.getByRole("button", { name: /Manage payment/ })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Choose Team" })).toBeNull(); // plan changes go through the portal
  });

  it("says plainly when online payments are not set up", async () => {
    setup("owner", { billing_configured: false, plans: base.plans.map((p) => ({ ...p, available: false })) });
    wrap();
    expect(await screen.findByText(/Online payments are not set up/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Choose/ })).toBeNull();
  });

  it("is closed to everyone but the owner and never asks the server", async () => {
    const calls = setup("admin");
    wrap();
    expect(await screen.findByText("Only the team owner can see and change billing.")).toBeTruthy();
    expect(calls.some((c) => c.path === "/v1/billing")).toBe(false);
  });

  it("confirms a returning checkout", async () => {
    query.checkout = "success";
    setup("owner");
    wrap();
    expect(await screen.findByText(/payment is being confirmed/)).toBeTruthy();
  });
});
