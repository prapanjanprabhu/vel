# Dashboard (web/)

Next.js 16 (Pages Router) + React 19 + Tailwind 4, statically exported. See ADR-0020 for the design and the CSP.

## Pages
| Route | What it does | Min. role |
|---|---|---|
| `/login`, `/register` | password, TOTP / recovery code, passkey sign-in; account creation | - |
| `/monitors` | list with live status; create http/keyword/ssl/tcp/heartbeat monitors | viewer (create: member) |
| `/monitor?id=` | status, 24 h / 7 d uptime, per-region uptime, latency chart, recent checks, pause/resume, delete, rotate heartbeat token | viewer (changes: member) |
| `/incidents`, `/incident?id=` | active/resolved lists, declare, acknowledge/mitigate/resolve, timeline, notes, postmortem draft | viewer (changes: member) |
| `/oncall` | schedules, who is on call, overrides, upcoming shifts | viewer (changes: member) |
| `/escalation` | escalation policies (schedule, person or channel per step) | viewer (changes: member) |
| `/alerts` | channels (verify e-mail, send test), routes, delivery log | viewer (changes: member) |
| `/maintenance` | one-off and weekly maintenance windows | viewer (changes: member) |
| `/settings` | TOTP, recovery codes, passkeys, "how I get paged", API keys, members | any (API keys: admin) |

The UI hides actions a role cannot use; the API enforces them regardless.

## Develop
```bash
bash scripts/dev-bootstrap.sh && bash scripts/run-api-dev.sh   # API on :8080 (needs the dev database)
cd web && npm ci --ignore-scripts && npm run dev                # http://localhost:3000, proxies /v1 /hb /l to the API
```
`VEL_API_URL` changes the proxy target. Use `http://localhost:3000` (not 127.0.0.1): the API's dev origin and WebAuthn RP ID are `localhost`.

## Verify and run production-like
```bash
cd web
npm run verify          # lint, typecheck, unit tests, static export, CSP check
npm start               # serves out/ with the strict headers and proxies the API (PORT, VEL_API_URL, VEL_WEB_ROOT)
```
Behind TLS set `VEL_WEB_TLS_FRONTED=1` to keep HSTS and `upgrade-insecure-requests`; they are removed for plain-HTTP localhost use only.

## Conventions
- All API shapes are in `src/lib/types.ts`; every request goes through `src/lib/api.ts` (CSRF, error envelope, 401 handling).
- Server text is only ever rendered as React children. Do not add `dangerouslySetInnerHTML`, inline `<script>`/`<style>`, `style=` attributes or event-handler attributes (lint and `check:export` fail).
- Secrets shown once (API keys, recovery codes, webhook secrets, heartbeat URLs) live in component state only.
- New dependencies: pin the exact version, justify it in the PR, keep `connect-src`/`font-src`/`img-src` at `'self'`.

## Design system and look and feel (ADR-0025)
- Tokens, themes, gradients and motion: `web/src/styles/globals.css`. Components: `web/src/components/ui.tsx` (kit), `AppShell.tsx` (sidebar, account menu), `AuthLayout.tsx` + `HeroScene.tsx` (three.js globe, sign-in pages only), `dialogs.tsx` (`useDialogs().confirm/ask`), `toast.tsx` (`useToast().push`), `ThemeToggle.tsx`.
- Theme: light, dark or system, chosen from the header; applied before first paint by `/theme.js`.
- Everything must keep the CSP intact: no inline script or style, including from libraries. `npm run check:export` enforces it for the exported HTML; when adding a Radix component, also load the page in a real browser and watch for `securitypolicyviolation` events (modal Radix dialogs and the toast viewport needed workarounds, see the ADR).
- Live end-to-end check of the whole product against a running stack: `node scripts/e2e-smoke.mjs` (registers a throwaway team, exercises monitors, SSRF refusals, worker results, incidents, alerts, maintenance, status page, audit verification, security watch and CSRF/CSP checks).
