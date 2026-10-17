import { vi } from "vitest";

export interface Call {
  method: string;
  path: string;
  headers: Record<string, string>;
  body: unknown;
}

type Handler = (call: Call) => { status?: number; body?: unknown; headers?: Record<string, string> } | undefined;

/** Replaces global fetch with a router; unknown requests fail the test loudly. Returns the recorded calls. */
export function mockFetch(handler: Handler): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init: RequestInit = {}) => {
      const call: Call = {
        method: (init.method ?? "GET").toUpperCase(),
        path: String(input),
        headers: Object.fromEntries(Object.entries((init.headers ?? {}) as Record<string, string>)),
        body: init.body ? JSON.parse(String(init.body)) : undefined,
      };
      calls.push(call);
      const r = handler(call);
      if (!r) throw new Error(`unexpected request ${call.method} ${call.path}`);
      const status = r.status ?? 200;
      // A 204 response must have a null body.
      const text = status === 204 ? null : r.body === undefined ? "" : JSON.stringify(r.body);
      return new Response(text, { status, headers: { "Content-Type": "application/json", ...r.headers } });
    }),
  );
  return calls;
}
