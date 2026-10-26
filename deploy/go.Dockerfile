# Shared Dockerfile for Go services. Build from the repo root:
#   docker build -f deploy/go.Dockerfile --build-arg MODULE=api --build-arg CMD=api -t vel-api .
# Result: static binary, distroless, non-root, no shell, no package manager.

# golang:1.27-alpine = go1.27.3 (digest verified 2026-10-26)
FROM golang:1.27-alpine@sha256:b8c9b82affbbb82a020bbcf998dad2ba9516944ac7e883524642a481a9505e9c AS build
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
