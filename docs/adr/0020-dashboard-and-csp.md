# ADR-0020: Dashboard architecture and strict CSP

Status: accepted (Step 10)

## Context
The dashboard handles sessions, API keys, recovery codes and incident controls. A script-injection bug anywhere would be a full account takeover, so the goal is a Content-Security-Policy with **no `unsafe-inline` and no `unsafe-eval`** that the application actually satisfies, plus a build step that proves it.

## Decisions
1. **Next.js 16 Pages Router, static export** (`output: 'export'`). There is no Node runtime in production: the output is plain files served by Caddy (Step 19) or `web/scripts/serve.mjs`. No server-side rendering means no server-side injection surface and no second backend to secure.
2. **Webpack for production builds** (`next build --webpack`). Turbopack's production output embeds an inline bootstrap `<script>`, which `script-src 'self'` blocks. The webpack output has only external scripts plus the JSON `__NEXT_DATA__` block (a data block, not executed). Revisit when Turbopack can emit external-only bootstraps.
3. **CSP**: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'` and friends, kept in one file (`web/security-headers.json`) that both `serve.mjs` and the production Caddyfile read. No nonces are needed because nothing is inline.
4. **`scripts/check-export.mjs` fails the build** if any exported page has an inline script (other than JSON data blocks), an `on*=` handler, a `style=` attribute, an inline `<style>`, a `javascript:` URL, or a cross-origin resource. CI runs it on every change. ESLint additionally bans `dangerouslySetInnerHTML`, `eval`, `new Function` and script URLs.
5. **Same origin for everything.** `/v1`, `/hb` and `/l` are reverse-proxied to the API, so the session cookie is `__Host-` prefixed and `SameSite`, there is no CORS configuration at all, and `connect-src 'self'` is enough. The dev server proxies the same paths (`next.config.ts` rewrites, development only).
6. **Session handling.** The cookie is HttpOnly, so scripts cannot read it. The CSRF token lives only in memory (re-fetched from `/v1/me` after a reload) and is sent as `X-CSRF-Token` on unsafe methods. Nothing sensitive is written to `localStorage`/`sessionStorage`. API keys, recovery codes, webhook secrets and heartbeat tokens are shown once, held in component state, and discarded when the user dismisses them.
7. **Rendering untrusted data.** All server strings are rendered as React text children (never as HTML). Links from data go through `safeHref`. Hostile monitor names are covered by a test.
8. **Authorization in the UI is a convenience, not a control.** Buttons are hidden for roles that cannot use them, but every action is enforced by the API's RBAC and RLS. A 401 from any call clears the session and returns to the login page.
9. **Routes use query parameters** (`/monitor?id=…`, `/incident?id=…`) because a static export cannot know ids at build time. Ids are validated as UUIDs before use.
10. **No third-party runtime dependencies** beyond Next and React: no UI kit, no data-fetching library, no charting library (a small SVG sparkline), no analytics, no web fonts or CDN assets. This keeps `connect-src`/`font-src`/`img-src` at `'self'` and the supply-chain surface small. All dependency versions are pinned exactly and installed with `npm ci --ignore-scripts`.

## Consequences
- Pages are client-rendered: a brief "Loading" state on first paint. Acceptable for an authenticated tool.
- The signed-link confirmation pages (`/l/<token>`) stay in the Go API with their own nonce-based CSP, so acknowledging from a phone never depends on the dashboard.
- The public status page (Step 11) is a separate Go service rendering plain HTML with no JavaScript.

## Attacker's view
- **Stored XSS via a monitor/incident/channel name or note:** rendered as text; even if a bug let markup through, `script-src 'self'` blocks inline execution and `check-export` guarantees no inline allowances exist.
- **Injecting a script from another origin:** `script-src 'self'`, `connect-src 'self'` and `base-uri 'none'` block loading and exfiltration to other hosts; `form-action 'self'` blocks form hijacks.
- **Clickjacking the "Resolve incident" or "Delete" buttons:** `frame-ancestors 'none'` and `X-Frame-Options: DENY`.
- **Stealing the session via script:** the cookie is HttpOnly and `__Host-` prefixed; the CSRF token is in memory only. A successful XSS could still act as the user while the page is open, which is why sensitive actions also require a recently verified session (`reauth_required`).
- **Supply chain (a malicious npm package):** exact pins, lockfile-only installs without lifecycle scripts, OSV scanning in CI, and no runtime packages beyond Next/React, but the build still runs third-party code; reviewing lockfile diffs is part of dependency updates.
- **Open redirect / `javascript:` links:** the only navigations are internal routes with validated ids; `safeHref` rejects non-http(s) schemes.
