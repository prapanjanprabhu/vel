import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setCsrf } from "@/lib/api";
import { SessionProvider } from "@/lib/session";
import { mockFetch } from "@/lib/testutil";
import type { Me, Role, SecurityDetail, SecurityDomain, SecurityFinding } from "@/lib/types";

vi.mock("next/router", () => ({
  useRouter: () => ({ replace: vi.fn(), push: vi.fn(), pathname: "/security", query: {}, isReady: true, reload: vi.fn() }),
}));
vi.mock("next/head", () => ({ default: ({ children }: { children: ReactNode }) => <>{children}</> }));

import Security from "@/pages/security";

const me = (role: Role): Me => ({
  kind: "session",
  user_id: "u1",
  profile: { email: "me@example.test", memberships: [{ tenant_id: "t1", name: "Acme", role }], totp_enabled: false, passkeys: 0 },
  tenant_id: "t1",
  role,
  csrf_token: "csrf-1",
  fresh: true,
});

const unverified: SecurityDomain = {
  id: "d1",
  hostname: "shop.example.org",
  method: "dns_txt",
  verified: false,
  verified_at: null,
  last_checked_at: null,
  created_at: "2026-10-17T00:00:00Z",
  dns_record_types: ["A", "NS"],
  port_check_enabled: false,
  open_findings: 0,
  header_score: null,
  tls_grade: null,
  domain_expires_at: null,
  verification: { method: "dns_txt", record_type: "TXT", name: "_vel-verify.shop.example.org", value: "vel-verify=abc" },
};
const verifiedDomain: SecurityDomain = { ...unverified, id: "d2", hostname: "www.example.org", verified: true, verified_at: "2026-10-17T00:00:00Z", verification: undefined, tls_grade: "A", header_score: 73, open_findings: 1 };

const finding: SecurityFinding = {
  id: "f1",
  domain_id: "d2",
  hostname: "www.example.org",
  source: "headers",
  rule: "headers.hsts_missing",
  severity: "medium",
  title: "Strict-Transport-Security is not set",
  evidence: { detail: "Browsers may reach the site over plain HTTP." },
  auto_resolve: true,
  status: "open",
  first_seen_at: "2026-10-17T00:00:00Z",
  last_seen_at: "2026-10-17T01:00:00Z",
  status_note: null,
};

const detailFor = (d: SecurityDomain): SecurityDetail => ({
  domain: d,
  dns: null,
  tls: d.verified ? { taken_at: "2026-10-17T00:00:00Z", grade: "A", details: { score: 95, rules: [{ id: "tls.no_tls13", severity: "info", title: "TLS 1.3 is not supported", points: 5 }] } } : null,
  headers: null,
  expiry: null,
  certificates: [],
  ports: null,
  urls: [],
  schedule: [],
});

function setup(role: Role) {
  let list = [unverified, verifiedDomain];
  return mockFetch((c) => {
    if (c.path === "/v1/me") return { body: me(role) };
    if (c.path === "/v1/security/domains" && c.method === "GET") return { body: { domains: list } };
    if (c.path === "/v1/security/domains" && c.method === "POST") {
      const d = { ...unverified, id: "d3", hostname: (c.body as { hostname: string }).hostname };
      list = [...list, d];
      return { status: 201, body: d };
    }
    if (c.path === "/v1/security/domains/d1/verify") return { body: { ...unverified, verified: true } };
    if (c.path === "/v1/security/domains/d1") return { body: detailFor(unverified) };
    if (c.path === "/v1/security/domains/d2") return { body: detailFor(verifiedDomain) };
    if (c.path.startsWith("/v1/security/findings") && c.method === "GET") return { body: { findings: [finding], next_before: null } };
    if (c.path === "/v1/security/findings/f1/status") return { body: { ...finding, status: (c.body as { status: string }).status } };
    if (c.path === "/v1/security/settings" && c.method === "GET") return { body: { min_severity: "medium", digest_enabled: true, channel_ids: [] } };
    if (c.path === "/v1/security/settings" && c.method === "PUT") return { body: c.body };
    if (c.path === "/v1/alert-channels") return { body: { channels: [{ id: "c1", name: "Ops Slack", kind: "slack", summary: "", verified: true, verified_at: "x", created_at: "x" }] } };
    if (c.path === "/v1/security/digests") return { body: { digests: [{ id: "g1", period_start: "2026-10-12", body: { summary: "2 domain(s): 1 open finding(s)." } }] } };
  });
}

const wrap = () =>
  render(
    <SessionProvider>
      <Security />
    </SessionProvider>,
  );

beforeEach(() => setCsrf(""));
afterEach(() => vi.unstubAllGlobals());

describe("security page", () => {
  it("shows domains, grades, findings and what the checks do and do not do", async () => {
    setup("owner");
    wrap();
    expect(await screen.findByText("shop.example.org")).toBeTruthy();
    expect(screen.getByText("needs verification")).toBeTruthy();
    expect(screen.getByText("73/100")).toBeTruthy();
    expect(await screen.findByText("Strict-Transport-Security is not set")).toBeTruthy();
    expect(screen.getByText(/not a complete security audit/)).toBeTruthy();
    expect(await screen.findByText(/2 domain\(s\): 1 open finding/)).toBeTruthy();
  });

  it("adds a domain with the chosen ownership method", async () => {
    const user = userEvent.setup();
    const calls = setup("admin");
    wrap();
    await user.type(await screen.findByLabelText("Domain"), "blog.example.org");
    await user.click(screen.getByRole("button", { name: "Add domain" }));
    await waitFor(() => expect(calls.find((c) => c.path === "/v1/security/domains" && c.method === "POST")?.body).toEqual({ hostname: "blog.example.org", method: "dns_txt" }));
  });

  it("explains the DNS record for an unverified domain and verifies on request", async () => {
    const user = userEvent.setup();
    const calls = setup("admin");
    wrap();
    await user.click(await screen.findByRole("button", { name: "Details for shop.example.org" }));
    expect(await screen.findByText("_vel-verify.shop.example.org")).toBeTruthy();
    expect(screen.getByText("vel-verify=abc")).toBeTruthy();
    expect(screen.getByText(/Nothing is scanned until this succeeds/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Verify shop.example.org" }));
    await waitFor(() => expect(calls.some((c) => c.path === "/v1/security/domains/d1/verify" && c.method === "POST")).toBe(true));
  });

  it("lets a writer triage findings but hides management controls from them", async () => {
    const user = userEvent.setup();
    const calls = setup("member");
    wrap();
    await screen.findByText("Strict-Transport-Security is not set");
    expect(screen.queryByRole("button", { name: "Add domain" })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Verify / })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Remove / })).toBeNull();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    await user.click(screen.getByRole("button", { name: /Acknowledge: Strict-Transport-Security/ }));
    await waitFor(() => expect(calls.find((c) => c.path === "/v1/security/findings/f1/status")?.body).toEqual({ status: "acknowledged", note: "" }));
  });

  it("a viewer can read everything and change nothing", async () => {
    setup("viewer");
    wrap();
    await screen.findByText("Strict-Transport-Security is not set");
    for (const name of [/Acknowledge/, /False positive/, /Scan .* now/, /^Verify /, /^Remove /, "Add domain", "Save"]) {
      expect(screen.queryByRole("button", { name })).toBeNull();
    }
  });

  it("saves notification settings with the chosen channels", async () => {
    const user = userEvent.setup();
    const calls = setup("admin");
    wrap();
    await user.click(await screen.findByLabelText(/Ops Slack/));
    await user.selectOptions(screen.getByLabelText("Notify me about findings of at least"), "high");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls.find((c) => c.method === "PUT" && c.path === "/v1/security/settings")?.body).toEqual({ min_severity: "high", digest_enabled: true, channel_ids: ["c1"] }));
  });
});
