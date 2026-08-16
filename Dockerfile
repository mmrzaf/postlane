ARG GO_IMAGE=golang:1.26-bookworm
ARG RUNTIME_IMAGE=postgres:17.10-bookworm

FROM ${GO_IMAGE} AS go-base

# Official Go proxy is the production default. Operators that require an
# organization-controlled module proxy can override GOPROXY at build time.
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY} \
    GOTOOLCHAIN=local

RUN set -eu; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git ca-certificates; \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify

FROM go-base AS source
COPY . .

FROM source AS build
ARG VERSION=source
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -buildvcs=false \
    -ldflags="-s -w \
      -X postlane/internal/platform/buildinfo.Version=${VERSION} \
      -X postlane/internal/platform/buildinfo.Commit=${COMMIT} \
      -X postlane/internal/platform/buildinfo.BuiltAt=${BUILD_DATE}" \
    -o /out/postlane ./cmd/postlane

# The PostgreSQL 17 Debian image is used as the runtime base on purpose: Postlane's
# backup/restore commands invoke pg_dump/pg_restore, so the runtime carries a
# client toolchain matching the supported PostgreSQL major version without
# reaching a separate PGDG package repository during the build.
FROM ${RUNTIME_IMAGE}

RUN set -eu; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates tzdata curl; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd --gid 10001 postlane; \
    useradd --uid 10001 --gid postlane --no-create-home --home-dir /var/lib/postlane --shell /usr/sbin/nologin postlane; \
    mkdir -p /var/lib/postlane/backups; \
    chown -R postlane:postlane /var/lib/postlane; \
    command -v pg_dump >/dev/null; \
    command -v pg_restore >/dev/null; \
    command -v psql >/dev/null

COPY --from=build /out/postlane /usr/local/bin/postlane

USER postlane:postlane
WORKDIR /var/lib/postlane
EXPOSE 2525 2587 8080
ENTRYPOINT ["/usr/local/bin/postlane"]
CMD ["serve"]
