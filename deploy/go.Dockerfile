# Shared Dockerfile for Go services. Build from the repo root:
#   docker build -f deploy/go.Dockerfile --build-arg MODULE=api --build-arg CMD=api -t vel-api .
# Result: static binary, distroless, non-root, no shell, no package manager.

# golang:1.27-alpine (digest verified 2026-10-16)
FROM golang:1.27-alpine@sha256:f92b6ef800e499660581efdabdf25d9d817a9d124eaf900924f0504e7e27e12d AS build
ARG MODULE
ARG CMD
ARG VERSION=dev
WORKDIR /src
COPY go.work ./
COPY pkg ./pkg
COPY migrations ./migrations
COPY api ./api
COPY worker ./worker
COPY agent ./agent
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
