import type { NextConfig } from "next";
import { PHASE_DEVELOPMENT_SERVER } from "next/constants";

// Production builds are a static export (no Node runtime, no inline scripts) served by Caddy or
// scripts/serve.mjs with the strict headers in security-headers.json. The dev server proxies the API so that
// cookies and the Origin check behave exactly as in production (everything is same-origin).
export default function config(phase: string): NextConfig {
  const base: NextConfig = {
    reactStrictMode: true,
    poweredByHeader: false,
    trailingSlash: false,
    images: { unoptimized: true },
  };
  if (phase === PHASE_DEVELOPMENT_SERVER) {
    const api = process.env.VEL_API_URL ?? "http://127.0.0.1:8080";
    return {
      ...base,
      async rewrites() {
        return ["v1", "hb", "l"].map((p) => ({ source: `/${p}/:path*`, destination: `${api}/${p}/:path*` }));
      },
    };
  }
  return { ...base, output: "export" };
}
