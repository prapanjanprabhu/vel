# ADR-0025: Dashboard design system (Radix UI, three.js, animated gradients) under a strict CSP

Status: accepted · Date: 2026-10-19

## Context
The first dashboard (Step 10) was functional but plain. The product is sold to teams that judge reliability tooling by how calm and precise it looks. The redesign must not weaken what makes the dashboard safe: `script-src 'self'; style-src 'self'`, no inline script or style, a static export, and accessibility.

## Decisions
1. **One design system, not per-page styling.** Tokens live in `globals.css` (Tailwind v4 `@theme`: brand palette, radii, shadows, animations, light and dark surfaces). All screens use `components/ui.tsx` (Card, Stat, Button, Field, Badge, StatusDot, Table, Skeleton, Notice, Empty, PageHeader) so a change is made once. Base element rules sit in `@layer base` so utility classes always win.
2. **Radix UI primitives for behaviour** (accessibility, focus, keyboard): Dialog (confirm and prompt dialogs), Dropdown Menu (account and theme menus), Tabs (domain details), Switch, Toast, Tooltip, Focus Scope. Versions are exact-pinned and at least two weeks old (`@radix-ui/*` 1.1–2.1 line).
3. **No inline styles, ever, including from libraries.** Radix's modal Dialog injects a `<style>` element (via react-remove-scroll) and its Toast viewport renders a `style` attribute in server HTML; both break `style-src 'self'`. Real-browser checks caught both. The dialog therefore runs non-modal with a hand-built overlay, Radix `FocusScope` (trap and loop), Escape handling, `aria-modal`, and a `scroll-locked` body class; the toast viewport mounts only in the browser. `check-export` still fails the build on any style attribute, inline script or `<style>` in the exported HTML, and the page was driven in Chrome with CSP-violation listeners (zero violations on all pages, dialog, menus and toasts).
4. **Theme** (light, dark, system) is applied by `/theme.js`, a same-origin script loaded in `<head>` before first paint (allowed by `script-src 'self'`; no inline bootstrap, no flash). The choice is a per-browser convenience in `localStorage`.
5. **Animated gradients are CSS** (keyframes on blurred layers and `background-position`), cheap and compositor-friendly, disabled by `prefers-reduced-motion`.
6. **three.js is decoration, isolated.** One component (`HeroScene`) renders a globe of dots with the three real monitoring regions (India, Europe, US) joined by arcs with travelling pulses. It is loaded with `next/dynamic` (`ssr: false`) only on the sign-in and sign-up pages, imports only the classes it uses, is `aria-hidden`, pauses when the tab is hidden, draws one still frame under reduced motion, paces itself to about 30 fps and lowers resolution and then refresh rate when frames are slow, disposes every GPU resource on unmount and renders nothing when WebGL is unavailable (the CSS gradient remains). It reads no user data and makes no network requests.
7. **Fonts are self-hosted** (`@fontsource-variable/inter`, OFL) so `font-src 'self'` holds and no third party sees page loads.
8. **Navigation** is a grouped sidebar (Monitor, Respond, Protect, Account) with icons from `lucide-react`, a skip link, a mobile drawer, team switcher and account menu. Authorization is unchanged: the UI only hides controls; the API enforces every permission.
9. **Native `<select>`, checkbox and input elements stay native** (styled), because they are the most accessible and testable controls for forms; Radix is used where native elements do not exist (dialogs, menus, tabs, toasts, switches).

## Consequences
- jsdom tests stub `matchMedia` and `ResizeObserver` (`src/test-setup.ts`).
- `window.confirm` and `window.prompt` are gone from the app (`useDialogs()` is promise-based; it falls back to the browser dialogs only when no provider is mounted, as in single-page unit tests).
- The main JavaScript bundle grew (Radix, icons) and the sign-in pages load three.js lazily; the static export remains cacheable with immutable asset names.
- New runtime dependencies increase supply-chain surface: pinned exactly, scanned by OSV and `npm audit` (clean) in CI.

## Attacker's view
| Goal | Attempt | Outcome |
|---|---|---|
| Run script through the UI layer | Look for inline script, `eval` or `dangerouslySetInnerHTML` in new components | None: no inline script; text is rendered through React; `check-export` and the CSP block the rest. |
| Exploit a UI dependency | Compromised Radix, three.js or icon package | Exact pins, lockfile, OSV and `npm audit` in CI, `--ignore-scripts` installs; the CSP limits what injected code could load (same origin only). |
| Fingerprint or track users via the hero | Third-party fonts, analytics, remote textures | None: fonts and assets are same-origin, the scene is procedural, no network access. |
| Make the page unusable | Force heavy rendering | Frame pacing and automatic downgrade; reduced-motion support; the scene is absent on small screens (hidden below the `lg` breakpoint). |
| Trick a user with a lookalike dialog | Spoof the confirm dialog | Dialogs are rendered by the app in its own origin; destructive confirmations name the object being deleted. |
