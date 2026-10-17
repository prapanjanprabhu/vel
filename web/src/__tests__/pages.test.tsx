import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setCsrf } from "@/lib/api";
import { SessionProvider } from "@/lib/session";
import { mockFetch } from "@/lib/testutil";
import type { Incident, Me, Monitor, Role } from "@/lib/types";

const replace = vi.fn(() => Promise.resolve(true));
const push = vi.fn(() => Promise.resolve(true));
vi.mock("next/router", () => ({
  useRouter: () => ({ replace, push, pathname: "/monitors", query: {}, isReady: true, reload: vi.fn() }),
}));
vi.mock("next/head", () => ({ default: ({ children }: { children: ReactNode }) => <>{children}</> }));

import Incidents from "@/pages/incidents";
import Login from "@/pages/login";
import Monitors from "@/pages/monitors";

const me = (role: Role): Me => ({
  kind: "session",
  user_id: "u1",
  profile: { email: "me@example.test", memberships: [{ tenant_id: "t1", name: "Acme", role }], totp_enabled: false, passkeys: 0 },
  tenant_id: "t1",
  role,
  csrf_token: "csrf-1",
  fresh: true,
});

const monitor: Monitor = { id: "11111111-1111-4111-8111-111111111111", name: "Marketing site", type: "http", target: "https://example.com", interval_s: 300, timeout_s: 10, config: {}, regions: ["in", "eu", "us"], paused: false, created_at: "2026-10-17T00:00:00Z", updated_at: "2026-10-17T00:00:00Z", state: { status: "up", since: "2026-10-17T00:00:00Z" } };

const wrap = (ui: ReactNode) => render(<SessionProvider>{ui}</SessionProvider>);

beforeEach(() => {
  setCsrf("");
  replace.mockClear();
  push.mockClear();
});
afterEach(() => vi.unstubAllGlobals());

describe("login", () => {
  it("walks through password, then MFA, then lands on the dashboard", async () => {
    const calls = mockFetch((c) => {
      if (c.path === "/v1/me") return loggedIn ? { body: me("owner") } : { status: 401, body: { error: { code: "unauthenticated", message: "no" } } };
      if (c.path === "/v1/auth/login") return { body: { status: "mfa_required", mfa_token: "mfa-tok" } };
      if (c.path === "/v1/auth/login/mfa") {
        loggedIn = true;
        return { body: { status: "ok", csrf_token: "csrf-1" } };
      }
    });
    let loggedIn = false;
    const user = userEvent.setup();
    wrap(<Login />);
    await user.type(await screen.findByLabelText("Email"), "me@example.test");
    await user.type(screen.getByLabelText("Password"), "correct horse battery staple");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    const code = await screen.findByLabelText("Authentication code");
    expect(screen.queryByLabelText("Password")).toBeNull(); // the password is not kept around
    await user.type(code, "123456");
    await user.click(screen.getByRole("button", { name: "Verify" }));

    await waitFor(() => expect(replace).toHaveBeenCalledWith("/monitors"));
    expect(calls.find((c) => c.path === "/v1/auth/login/mfa")?.body).toEqual({ mfa_token: "mfa-tok", code: "123456" });
    expect(calls.find((c) => c.path === "/v1/auth/login")?.body).toEqual({ email: "me@example.test", password: "correct horse battery staple" });
  });

  it("shows the server's message on bad credentials and stays on the page", async () => {
    mockFetch((c) => {
      if (c.path === "/v1/me") return { status: 401, body: { error: { code: "unauthenticated", message: "no" } } };
      if (c.path === "/v1/auth/login") return { status: 401, body: { error: { code: "invalid_credentials", message: "Email or password is incorrect." } } };
    });
    const user = userEvent.setup();
    wrap(<Login />);
    await user.type(await screen.findByLabelText("Email"), "me@example.test");
    await user.type(screen.getByLabelText("Password"), "wrong");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Email or password is incorrect.");
    expect(replace).not.toHaveBeenCalled();
  });
});

describe("monitors page", () => {
  const server = (role: Role) =>
    mockFetch((c) => {
      if (c.path === "/v1/me") return { body: me(role) };
      if (c.path.startsWith("/v1/monitors")) return { body: { monitors: [monitor], next_cursor: null } };
    });

  it("lists monitors with their status and offers creation to members", async () => {
    server("member");
    wrap(<Monitors />);
    expect(await screen.findByRole("link", { name: "Marketing site" })).toBeTruthy();
    expect(screen.getByText("up")).toBeTruthy();
    expect(screen.getByRole("button", { name: "New monitor" })).toBeTruthy();
  });

  it("hides write actions from viewers", async () => {
    server("viewer");
    wrap(<Monitors />);
    await screen.findByRole("link", { name: "Marketing site" });
    expect(screen.queryByRole("button", { name: "New monitor" })).toBeNull();
  });

  it("redirects anonymous visitors to the login page", async () => {
    mockFetch(() => ({ status: 401, body: { error: { code: "unauthenticated", message: "no" } } }));
    wrap(<Monitors />);
    await waitFor(() => expect(replace).toHaveBeenCalledWith("/login"));
  });

  it("renders hostile monitor names as text, never as markup", async () => {
    mockFetch((c) => {
      if (c.path === "/v1/me") return { body: me("owner") };
      return { body: { monitors: [{ ...monitor, name: '<img src=x onerror="window.__pwned=1">' }], next_cursor: null } };
    });
    wrap(<Monitors />);
    expect(await screen.findByText('<img src=x onerror="window.__pwned=1">')).toBeTruthy();
    expect(document.querySelector("img")).toBeNull();
  });
});

describe("incidents page", () => {
  it("shows active incidents and the empty state", async () => {
    const inc: Incident = { id: "22222222-2222-4222-8222-222222222222", monitor_id: null, title: "API is down", severity: "major", state: "open", source: "monitor", owner_user_id: null, opened_at: "2026-10-17T00:00:00Z", acknowledged_at: null, mitigated_at: null, resolved_at: null };
    let list: Incident[] = [inc];
    mockFetch((c) => {
      if (c.path === "/v1/me") return { body: me("member") };
      if (c.path.startsWith("/v1/incidents")) return { body: { incidents: list, next_cursor: null } };
    });
    wrap(<Incidents />);
    expect(await screen.findByRole("link", { name: "API is down" })).toBeTruthy();
    expect(screen.getByText("major")).toBeTruthy();
    list = [];
    await userEvent.setup().click(screen.getByRole("button", { name: "Resolved" }));
    expect(await screen.findByText("No incidents.")).toBeTruthy();
  });
});
