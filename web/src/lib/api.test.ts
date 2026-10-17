import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, errorMessage, qs, setCsrf, setUnauthenticatedHandler } from "./api";
import { mockFetch } from "./testutil";

beforeEach(() => setCsrf(""));
afterEach(() => {
  vi.unstubAllGlobals();
  setUnauthenticatedHandler(null);
});

describe("api client", () => {
  it("sends the CSRF token on unsafe methods only", async () => {
    const calls = mockFetch(() => ({ body: {} }));
    setCsrf("tok123");
    await api("GET", "/v1/me");
    await api("POST", "/v1/monitors", { a: 1 });
    await api("DELETE", "/v1/monitors/x");
    expect(calls[0]?.headers["X-CSRF-Token"]).toBeUndefined();
    expect(calls[1]?.headers["X-CSRF-Token"]).toBe("tok123");
    expect(calls[2]?.headers["X-CSRF-Token"]).toBe("tok123");
  });

  it("uses same-origin credentials, no caching and refuses redirects", async () => {
    mockFetch(() => ({ body: {} }));
    await api("GET", "/v1/me");
    const init = vi.mocked(fetch).mock.calls[0]?.[1] as RequestInit;
    expect(init.credentials).toBe("same-origin");
    expect(init.cache).toBe("no-store");
    expect(init.redirect).toBe("error");
  });

  it("maps the error envelope and Retry-After", async () => {
    mockFetch(() => ({ status: 429, body: { error: { code: "rate_limited", message: "slow down" } }, headers: { "Retry-After": "30" } }));
    const err = await api("POST", "/v1/auth/login", {}).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 429, code: "rate_limited", retryAfter: 30 });
    expect(errorMessage(err)).toContain("30 seconds");
  });

  it("handles 204 and non-JSON error bodies", async () => {
    mockFetch((c) => (c.method === "DELETE" ? { status: 204 } : { status: 502 }));
    await expect(api("DELETE", "/v1/x")).resolves.toBeUndefined();
    await expect(api("GET", "/v1/x")).rejects.toMatchObject({ status: 502, code: "error" });
  });

  it("calls the signed-out handler on 401 unless quiet", async () => {
    const out = vi.fn();
    setUnauthenticatedHandler(out);
    mockFetch(() => ({ status: 401, body: { error: { code: "unauthenticated", message: "no" } } }));
    await api("GET", "/v1/monitors").catch(() => undefined);
    expect(out).toHaveBeenCalledTimes(1);
    await api("GET", "/v1/me", undefined, { quiet: true }).catch(() => undefined);
    expect(out).toHaveBeenCalledTimes(1);
  });

  it("turns network failures into a friendly error", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    await expect(api("GET", "/v1/me")).rejects.toMatchObject({ status: 0, code: "network" });
  });

  it("never leaks raw exceptions through errorMessage", () => {
    expect(errorMessage(new Error("SELECT * FROM secrets"))).toBe("Something went wrong. Please try again.");
  });

  it("builds query strings without empty values", () => {
    expect(qs({ a: "1", b: "", c: undefined, d: null, e: 0 })).toBe("?a=1&e=0");
    expect(qs({})).toBe("");
  });
});
