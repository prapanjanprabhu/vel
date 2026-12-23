# Shared Dockerfile for Go services. Build from the repo root:
#   docker build -f deploy/go.Dockerfile --build-arg MODULE=api --build-arg CMD=api -t vel-api .
# Result: static binary, distroless, non-root, no shell, no package manager.

# golang:1.27.5-alpine (digest verified 2026-12-23)
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG MODULE
ARG CMD
ARG VERSION=dev
WORKDIR /src
COPY go.work ./
COPY pkg ./pkg
COPY migrations ./migrations
COPY api ./api
COPY worker ./worker
COPY statuspage ./statuspage
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
RUN cd ${MODULE} && go build \
      -ldflags "-s -w -X github.com/vel-app/vel/pkg/buildinfo.Version=${VERSION}" \
      -o /out/service ./cmd/${CMD}

# distroless static-debian12:nonroot (digest verified 2026-10-16)
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/service /service
USER 65532:65532
ENTRYPOINT ["/service"]
