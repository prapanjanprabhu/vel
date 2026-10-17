# Security Policy

## Reporting a vulnerability
Email security@vel.example (replace with your real address before launch) with details and reproduction steps. Please do not open public issues for vulnerabilities. We aim to acknowledge within 72 hours. See `/.well-known/security.txt` once deployed.

## Scope
Vel API, web app, status pages, workers, and release artifacts. Out of scope: denial-of-service by volumetric traffic, social engineering, third-party services.

## Supply chain
- Dependencies pinned by lockfile/`go.sum`; GitHub Actions pinned by commit SHA; container base images pinned by digest.
- Release images are signed with cosign (keyless) and ship an SPDX SBOM attestation.
- Verify: `cosign verify ghcr.io/<owner>/vel-api@<digest> --certificate-identity-regexp 'https://github.com/<owner>/vel/.github/workflows/release.yml@.*' --certificate-oidc-issuer https://token.actions.githubusercontent.com`
