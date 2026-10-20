# syntax=docker/dockerfile:1
# Browser runner image. Build from the repository root:  docker build -f browser-runner/Dockerfile -t vel-browser-runner .
FROM node:22-bookworm-slim@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392

ENV NODE_ENV=production \
    PLAYWRIGHT_BROWSERS_PATH=/opt/browsers \
    VEL_RUNNER_NO_SANDBOX=1

WORKDIR /app
COPY browser-runner/package.json browser-runner/package-lock.json ./
# Chromium and its system libraries are installed by the pinned playwright-core, then the package manager
# caches are removed. Nothing else is installed: no shell tools beyond the base image, no compilers.
RUN npm ci --omit=dev --ignore-scripts \
 && npx --no-install playwright-core install --with-deps chromium \
 && rm -rf /var/lib/apt/lists/* /root/.npm /tmp/*
COPY browser-runner/src ./src

# Runs as an unprivileged user. Chromium's own sandbox needs privileges the container deliberately lacks
# (no capabilities, no user namespaces), so the container is the sandbox: read-only root, tmpfs for /tmp,
# no capabilities, memory/CPU/pid limits and an egress firewall (deploy/browser-runner).
USER node
ENTRYPOINT ["node", "src/main.mjs"]
