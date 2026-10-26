import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setCsrf } from "@/lib/api";
import { DialogProvider } from "@/components/dialogs";
import { DeletionBanner, TeamData } from "@/components/TeamLifecycle";
import { SessionProvider } from "@/lib/session";
import { mockFetch } from "@/lib/testutil";
import type { Me, Role, TeamState } from "@/lib/types";

vi.mock("next/router", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn(), pathname: "/settings", query: {}, isReady: true, reload: vi.fn() }) }));
vi.mock("next/head", () => ({ default: ({ children }: { children: ReactNode }) => <>{children}</> }));

const me = (role: Role): Me => ({
  kind: "session", user_id: "u1", tenant_id: "t1", role, csrf_token: "c", fresh: true,
  profile: { email: "me@example.test", memberships: [{ tenant_id: "t1", name: "Acme", role }], totp_enabled: false, passkeys: 0 },
});
const active: TeamState = { status: "active", deletion_requested_at: null, purge_after: null, slug: "acme-corp", name: "Acme Corp" };
const deleting: TeamState = { ...active, status: "deleting", deletion_requested_at: "2026-10-20T00:00:00Z", purge_after: "2026-11-03T00:00:00Z" };

function setup(role: Role, state: TeamState) {
  return mockFetch((c) => {
    if (c.path === "/v1/me") return { body: me(role) };
    if (c.path === "/v1/tenant" && c.method === "GET") return { body: state };
    if (c.path === "/v1/tenant/deletion" && c.method === "POST") return { status: 202, body: deleting };
    if (c.path === "/v1/tenant/deletion" && c.method === "DELETE") return { body: active };
  });
}
const wrap = (ui: ReactNode) => render(<SessionProvider><DialogProvider>{ui}</DialogProvider></SessionProvider>);

beforeEach(() => {
  setCsrf("");
  Object.defineProperty(window, "location", { value: { ...window.location, reload: vi.fn() }, configurable: true });
});
afterEach(() => vi.unstubAllGlobals());

describe("team lifecycle UI", () => {
  it("only enables deletion after the team address is typed exactly, then asks again in a dialog", async () => {
    const user = userEvent.setup();
    const calls = setup("owner", active);
    wrap(<TeamData />);
    const button = await screen.findByRole("button", { name: "Schedule deletion" });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    await user.type(screen.getByLabelText(/Type the team address/), "acme-cor");
    expect((button as HTMLButtonElement).disabled).toBe(true);
    await user.type(screen.getByLabelText(/Type the team address/), "p");
    expect((button as HTMLButtonElement).disabled).toBe(false);
    await user.click(button);
    expect(await screen.findByRole("dialog")).toBeTruthy();
    expect(calls.some((c) => c.path === "/v1/tenant/deletion")).toBe(false); // nothing is sent before the second confirmation
    const dialog = screen.getByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Schedule deletion" }));
    await waitFor(() => expect(calls.find((c) => c.path === "/v1/tenant/deletion")?.body).toEqual({ confirm: "acme-corp" }));
  });

  it("offers an export that never needs more than a link", async () => {
    setup("owner", active);
    wrap(<TeamData />);
    const link = await screen.findByRole("link", { name: /Download my data/ });
    expect(link.getAttribute("href")).toBe("/v1/tenant/export");
    expect(link.hasAttribute("download")).toBe(true);
  });

  it("warns the owner on every page while deletion is scheduled and lets them cancel", async () => {
    const user = userEvent.setup();
    const calls = setup("owner", deleting);
    wrap(<DeletionBanner />);
    expect(await screen.findByText(/scheduled for deletion/)).toBeTruthy();
    expect(screen.getByRole("link", { name: /Export data/ })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Cancel deletion" }));
    await waitFor(() => expect(calls.some((c) => c.method === "DELETE" && c.path === "/v1/tenant/deletion")).toBe(true));
  });

  it("shows nothing to a healthy team, and never asks non-owners", async () => {
    const calls = setup("admin", active);
    wrap(<DeletionBanner />);
    await waitFor(() => expect(calls.some((c) => c.path === "/v1/me")).toBe(true));
    expect(screen.queryByText(/scheduled for deletion/)).toBeNull();
    expect(calls.some((c) => c.path === "/v1/tenant")).toBe(false);
  });
});
