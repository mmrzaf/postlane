ARG GO_IMAGE=golang:1.26-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-slim


FROM ${GO_IMAGE} AS builder

ARG DEBIAN_MIRROR=http://linux-mirror.liara.ir/repository/debian
ARG DEBIAN_SECURITY_MIRROR=http://linux-mirror.liara.ir/repository/debian-security
ARG GOPROXY=https://mirror.abrha.net/repository/go/,direct

ENV GOPROXY=${GOPROXY} \
    GOTOOLCHAIN=local

RUN set -eu; \
    rm -f /etc/apt/sources.list.d/debian.sources; \
    printf 'deb %s bookworm main\ndeb %s bookworm-updates main\ndeb %s bookworm-security main\n' \
        "$DEBIAN_MIRROR" \
        "$DEBIAN_MIRROR" \
        "$DEBIAN_SECURITY_MIRROR" \
        > /etc/apt/sources.list; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        git \
        ca-certificates; \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY go.mod go.sum ./

RUN go mod download && go mod verify

COPY . .

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -buildvcs=false \
    -ldflags="-s -w \
      -X postlane/internal/platform/buildinfo.Version=${VERSION} \
      -X postlane/internal/platform/buildinfo.Commit=${COMMIT} \
      -X postlane/internal/platform/buildinfo.BuiltAt=${BUILD_DATE}" \
    -o /postlane \
    ./cmd/postlane


FROM ${RUNTIME_IMAGE}

ARG DEBIAN_MIRROR=http://linux-mirror.liara.ir/repository/debian
ARG DEBIAN_SECURITY_MIRROR=http://linux-mirror.liara.ir/repository/debian-security

RUN set -eu; \
    rm -f /etc/apt/sources.list.d/debian.sources; \
    printf 'deb %s bookworm main\ndeb %s bookworm-updates main\ndeb %s bookworm-security main\n' \
        "$DEBIAN_MIRROR" \
        "$DEBIAN_MIRROR" \
        "$DEBIAN_SECURITY_MIRROR" \
        > /etc/apt/sources.list; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates \
        tzdata \
        curl \
        postgresql-client; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd --gid 10001 postlane; \
    useradd \
        --uid 10001 \
        --gid postlane \
        --no-create-home \
        --home-dir /var/lib/postlane \
        --shell /usr/sbin/nologin \
        postlane; \
    mkdir -p /var/lib/postlane/backups; \
    chown -R postlane:postlane /var/lib/postlane; \
    command -v pg_dump >/dev/null; \
    command -v pg_restore >/dev/null; \
    command -v psql >/dev/null

COPY --from=builder /postlane /usr/local/bin/postlane

USER postlane:postlane

WORKDIR /var/lib/postlane

EXPOSE 2525 2587 8080

ENTRYPOINT ["/usr/local/bin/postlane"]
CMD ["serve"]
