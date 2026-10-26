# Releasing Vel

Tag `vX.Y.Z` on `main` after CI is green. `.github/workflows/release.yml` builds each image (api, statuspage, web, browser-runner), scans it with Trivy (HIGH/CRITICAL fails the job), produces an SBOM, and signs the image and attests the SBOM with cosign (keyless).

## Before tagging
- [ ] CI green on `main`; no accepted advisory past its expiry date.
- [ ] `bash scripts/check.sh` and full tests pass locally.
- [ ] `bash scripts/backup-drill.sh` passed since the last schema change.
- [ ] Migrations are forward-only and tested on a copy of production data.
- [ ] `docs/hardening.md` known gaps reviewed; `security.txt` contact is real.

## Verify what you deploy
```
cosign verify ghcr.io/<owner>/vel-api@sha256:<digest> \
  --certificate-identity-regexp 'https://github.com/<owner>/vel/.github/workflows/release.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation --type spdxjson <same arguments>
```
Deploy by digest, never by a moving tag. Run migrations first (`go run ./cmd/migrate`), then API, then workers.

## Roll back
Redeploy the previous digest. Migrations are not reversed; a release that includes a migration must remain compatible with the previous code for one version (expand, then contract).
