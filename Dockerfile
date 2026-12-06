# syntax=docker/dockerfile:1
ARG GO_VERSION=1.27

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS build
WORKDIR /src

COPY go.mod ./
RUN go mod download

COPY . .

ARG TARGETOS TARGETARCH TARGETVARIANT
ARG VERSION=dev COMMIT=unknown BUILD_TIME=unknown
ENV CGO_ENABLED=0

RUN --mount=type=cache,target=/root/.cache/go-build \
    LDFLAGS="-s -w -X github.com/iankvw/wol/internal/version.Version=${VERSION} -X github.com/iankvw/wol/internal/version.Commit=${COMMIT} -X github.com/iankvw/wol/internal/version.BuildTime=${BUILD_TIME}" && \
    GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} \
    go build -trimpath -ldflags="${LDFLAGS}" -o /out/wol-backend ./cmd/backend && \
    GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} \
    go build -trimpath -ldflags="${LDFLAGS}" -o /out/wol-relay ./cmd/relay

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS relay
COPY --from=build /out/wol-relay /wol-relay
USER nonroot:nonroot
EXPOSE 8009/udp
ENTRYPOINT ["/wol-relay"]

# Default target when building without --target
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS backend
COPY --from=build /out/wol-backend /wol-backend
USER nonroot:nonroot
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/wol-backend", "healthcheck"]
ENTRYPOINT ["/wol-backend"]
