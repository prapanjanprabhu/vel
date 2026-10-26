import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setCsrf } from "@/lib/api";
import { mockFetch } from "@/lib/testutil";

vi.mock("next/head", () => ({ default: ({ children }: { children: ReactNode }) => <>{children}</> }));

import ForgotPassword from "@/pages/forgot-password";

// The page keeps the one-time token in module state, so every test gets a fresh copy of the module.
async function loadReset() {
  vi.resetModules();
  return (await import("@/pages/reset-password")).default;
}

beforeEach(() => {
  setCsrf("");
  window.history.replaceState(null, "", "/");
});
afterEach(() => vi.unstubAllGlobals());

describe("forgot password page", () => {
  it("shows the same confirmation whatever the address, and sends only the e-mail", async () => {
    const calls = mockFetch((c) => {
      if (c.path === "/v1/auth/password-reset/start") return { status: 202, body: { status: "accepted" } };
    });
    const user = userEvent.setup();
    render(<ForgotPassword />);
    await user.type(screen.getByLabelText("Email"), "someone@example.test");
    await user.click(screen.getByRole("button", { name: "Send reset link" }));
    await waitFor(() => expect(screen.getByText(/If an account exists for that address/)).toBeTruthy());
    const call = calls.find((c) => c.path === "/v1/auth/password-reset/start");
    expect(call?.body).toEqual({ email: "someone@example.test" });
  });
});

describe("reset password page", () => {
  it("takes the token from the fragment, removes it from the address bar and submits it", async () => {
    window.history.replaceState(null, "", "/reset-password#token=abc123_TOKEN-value");
    const calls = mockFetch((c) => {
      if (c.path === "/v1/auth/password-reset/finish") return { status: 204 };
    });
    const user = userEvent.setup();
    const ResetPassword = await loadReset();
    render(<ResetPassword />);
    await waitFor(() => expect(screen.getByLabelText("New password")).toBeTruthy());
    expect(window.location.hash).toBe(""); // the token is no longer in the URL or the history entry
    await user.type(screen.getByLabelText("New password"), "a brand new passphrase 482");
    await user.type(screen.getByLabelText("Repeat the new password"), "a brand new passphrase 482");
    await user.click(screen.getByRole("button", { name: "Change password" }));
    await waitFor(() => expect(screen.getByText(/signed out everywhere/)).toBeTruthy());
    const call = calls.find((c) => c.path === "/v1/auth/password-reset/finish");
    expect(call?.body).toEqual({ token: "abc123_TOKEN-value", password: "a brand new passphrase 482" });
  });

  it("refuses mismatching passwords without calling the server", async () => {
    window.history.replaceState(null, "", "/reset-password#token=tok");
    const calls = mockFetch(() => undefined);
    const user = userEvent.setup();
    const ResetPassword = await loadReset();
    render(<ResetPassword />);
    await waitFor(() => expect(screen.getByLabelText("New password")).toBeTruthy());
    await user.type(screen.getByLabelText("New password"), "a brand new passphrase 482");
    await user.type(screen.getByLabelText("Repeat the new password"), "something else entirely 111");
    await user.click(screen.getByRole("button", { name: "Change password" }));
    expect(screen.getByText("The two passwords do not match.")).toBeTruthy();
    expect(calls.length).toBe(0);
  });

  it("explains a missing token and offers a new link", async () => {
    const ResetPassword = await loadReset();
    render(<ResetPassword />);
    await waitFor(() => expect(screen.getByText(/needs the link from your e-mail/)).toBeTruthy());
    expect(screen.getByRole("link", { name: "Request a new link" })).toBeTruthy();
  });

  it("shows the server's reason when the link is no longer valid", async () => {
    window.history.replaceState(null, "", "/reset-password#token=old");
    mockFetch((c) => {
      if (c.path === "/v1/auth/password-reset/finish") return { status: 401, body: { error: { code: "invalid_code", message: "The code is invalid or has expired." } } };
    });
    const user = userEvent.setup();
    const ResetPassword = await loadReset();
    render(<ResetPassword />);
    await waitFor(() => expect(screen.getByLabelText("New password")).toBeTruthy());
    await user.type(screen.getByLabelText("New password"), "a brand new passphrase 482");
    await user.type(screen.getByLabelText("Repeat the new password"), "a brand new passphrase 482");
    await user.click(screen.getByRole("button", { name: "Change password" }));
    await waitFor(() => expect(screen.getByText(/invalid or has expired/)).toBeTruthy());
  });
});
