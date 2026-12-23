#!/usr/bin/env bash
# Keeps one Go release across the repo: go.work, every go.mod, and the build image in deploy/go.Dockerfile.
# CI installs Go from api/go.mod, so govulncheck only vouches for the images if the image builds with the same release.
#
#   scripts/go-version.sh check            fail if any pin differs from api/go.mod
#   scripts/go-version.sh bump [X.Y.Z]     move every pin to X.Y.Z (default: newest patch of the current minor on
#                                          go.dev) and re-pin golang:X.Y.Z-alpine by its current digest
#
# Go patch releases fix standard-library advisories, and govulncheck fails until the repo moves to them;
# .github/workflows/go-toolchain.yml runs bump daily and opens a pull request. Moving to a new minor (1.28) is a
# deliberate change: run bump with the version.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
GOFILES=(go.work pkg/go.mod migrations/go.mod api/go.mod worker/go.mod statuspage/go.mod)
DOCKERFILE=deploy/go.Dockerfile
FROM_RE='^FROM golang:[0-9.]+-alpine@sha256:[0-9a-f]{64}'

go_line() { sed -nE 's/^go ([0-9.]+)$/\1/p' "$1"; }
from_line() { grep -oE "$FROM_RE" "$DOCKERFILE" || true; }

do_check() {
  local want got fail=0
  want="$(go_line api/go.mod)"
  if ! [[ "$want" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "api/go.mod: the go line must name a full release such as 1.27.5, found '${want}'" >&2
    exit 1
  fi
  for f in "${GOFILES[@]}"; do
    got="$(go_line "$f")"
    if [ "$got" != "$want" ]; then
      echo "$f: go ${got:-missing}, expected go $want (from api/go.mod)" >&2
      fail=1
    fi
  done
  got="$(from_line | sed -E 's/^FROM golang:([0-9.]+)-alpine.*/\1/')"
  if [ "$got" != "$want" ]; then
    echo "$DOCKERFILE: build image is golang:${got:-?}-alpine, expected golang:$want-alpine pinned by digest" >&2
    fail=1
  fi
  if [ "$fail" = 1 ]; then
    echo "Fix with: bash scripts/go-version.sh bump $want" >&2
    exit 1
  fi
  echo "Go $want in go.work, every go.mod and $DOCKERFILE"
}

# Newest stable release of a minor (e.g. 1.27), from the list go.dev serves of supported releases.
latest_patch() {
  curl -fsSL 'https://go.dev/dl/?mode=json' |
    grep -oE '"go[0-9]+\.[0-9]+\.[0-9]+"' | tr -d '"' | sed 's/^go//' |
    awk -F. -v m="$1" '($1 "." $2) == m' | sort -t. -k3,3n | tail -1
}

# Digest of the multi-platform index behind golang:<tag> on Docker Hub (a HEAD request; not rate limited).
image_digest() {
  local token
  token="$(curl -fsSL "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/golang:pull" |
    sed -E 's/.*"token": *"([^"]+)".*/\1/')"
  curl -fsSI -H "Authorization: Bearer $token" \
    -H 'Accept: application/vnd.oci.image.index.v1+json' \
    -H 'Accept: application/vnd.docker.distribution.manifest.list.v2+json' \
    "https://registry-1.docker.io/v2/library/golang/manifests/$1" |
    tr -d '\r' | awk -F': ' 'tolower($1) == "docker-content-digest" { print $2 }'
}

do_bump() {
  local ver="${1:-}" cur digest from
  cur="$(go_line api/go.mod)"
  if [ -z "$ver" ]; then
    ver="$(latest_patch "$(echo "$cur" | cut -d. -f1,2)")"
    [ -n "$ver" ] || { echo "go.dev lists no release of Go $(echo "$cur" | cut -d. -f1,2); move to a newer minor: bump X.Y.Z" >&2; exit 1; }
  fi
  [[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a Go release: $ver" >&2; exit 2; }

  digest="$(image_digest "$ver-alpine" || true)"
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "could not resolve golang:$ver-alpine on Docker Hub" >&2; exit 1; }

  for f in "${GOFILES[@]}"; do sed -i -E "s/^go [0-9.]+$/go $ver/" "$f"; done

  from="FROM golang:$ver-alpine@$digest"
  if [ "$(from_line)" != "$from" ]; then
    sed -i -E \
      -e "s|^# golang:.*digest verified.*$|# golang:$ver-alpine (digest verified $(date -u +%F))|" \
      -e "s|$FROM_RE|$from|" "$DOCKERFILE"
  fi

  echo "Go $cur -> $ver, golang:$ver-alpine@$digest"
  do_check
}

case "${1:-check}" in
  check) do_check ;;
  bump) do_bump "${2:-}" ;;
  *) echo "usage: scripts/go-version.sh check | bump [X.Y.Z]" >&2; exit 2 ;;
esac
