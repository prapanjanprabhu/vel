// Typed, same-origin API client. The session lives in an HttpOnly cookie the page cannot read; the CSRF token is
// kept in memory only (never in storage) and sent as X-CSRF-Token on unsafe methods.

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public retryAfter?: number,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

let csrfToken = "";
let onUnauthenticated: (() => void) | null = null;

export function setCsrf(token: string): void {
  csrfToken = token;
}

export function getCsrf(): string {
  return csrfToken;
}

/** The session provider registers a callback that sends the user to the login page when a request gets a 401. */
export function setUnauthenticatedHandler(fn: (() => void) | null): void {
  onUnauthenticated = fn;
}

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

interface ErrorEnvelope {
  error?: { code?: string; message?: string };
}

export interface RequestOptions {
  /** Do not trigger the global "signed out" redirect on 401 (login and bootstrap calls). */
  quiet?: boolean;
  signal?: AbortSignal;
}

export async function api<T = unknown>(method: string, path: string, body?: unknown, opts: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (!SAFE_METHODS.has(method.toUpperCase()) && csrfToken) headers["X-CSRF-Token"] = csrfToken;

  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal: opts.signal,
    });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new ApiError(0, "network", "Cannot reach the server. Check your connection and try again.");
  }

  if (res.status === 204) return undefined as T;

  let data: unknown = null;
  const text = await res.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    const env = (data ?? {}) as ErrorEnvelope;
    const retry = Number(res.headers.get("Retry-After"));
    const err = new ApiError(
      res.status,
      env.error?.code ?? "error",
      env.error?.message ?? `Request failed (${res.status}).`,
      Number.isFinite(retry) && retry > 0 ? retry : undefined,
    );
    if (res.status === 401 && !opts.quiet && onUnauthenticated) onUnauthenticated();
    throw err;
  }
  return data as T;
}

export const get = <T>(path: string, opts?: RequestOptions) => api<T>("GET", path, undefined, opts);
export const post = <T>(path: string, body?: unknown, opts?: RequestOptions) => api<T>("POST", path, body ?? {}, opts);
export const put = <T>(path: string, body: unknown) => api<T>("PUT", path, body);
export const patch = <T>(path: string, body: unknown) => api<T>("PATCH", path, body);
export const del = (path: string) => api<void>("DELETE", path);

/** Human-readable message for any thrown value. */
export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.code === "bad_origin") return "This address is not allowed to sign in. Open the app at its configured address (http://localhost:3000 when running locally).";
    if (e.code === "rate_limited" && e.retryAfter) return `Too many attempts. Try again in ${e.retryAfter} seconds.`;
    return e.message;
  }
  return "Something went wrong. Please try again.";
}

/** Query-string builder that skips empty values. */
export function qs(params: Record<string, string | number | undefined | null>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}
