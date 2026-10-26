# The public front door: Caddy with the static dashboard baked in. Build from the repo root:
#   docker build -f deploy/caddy/Dockerfile -t vel-edge .
# The dashboard is a static export (no Node server in production); the API and status-page services sit behind it.
# The Caddyfile is validated in CI (scripts/check-deploy.sh) and again when the container starts.

# node:24-alpine (digest verified 2026-10-26)
FROM node:24-alpine@sha256:06d7adf3e0ef61a13f1d28682726366f97a15aa1888c934d3ecec86c33918b53 AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY web ./
RUN npm run build && npm run check:export

# caddy:2-alpine = v2.11.7 (digest verified 2026-10-26)
FROM caddy@sha256:eb4d35b7452d1ab6171fbdbe8d9275b2301dad6dad92115d91e19fb9b24d510f
COPY --from=web /web/out /srv/web
COPY deploy/caddy/Caddyfile /etc/caddy/Caddyfile
