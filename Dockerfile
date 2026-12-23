ARG GO_IMAGE=golang:1.27.5-alpine
ARG RUNTIME_IMAGE=alpine:3.24


FROM ${GO_IMAGE} AS builder

# Package mirrors are a property of the build host, so they come from the
# deploy configuration as build arguments. Empty means the upstream defaults.
ARG APK_MIRROR=
ARG GOPROXY=https://proxy.golang.org,direct

ENV GOPROXY=${GOPROXY} \
    GOTOOLCHAIN=local

RUN set -eu; \
    if [ -n "$APK_MIRROR" ]; then \
      release="v$(cut -d. -f1,2 /etc/alpine-release)"; \
      printf '%s/%s/main\n%s/%s/community\n' "$APK_MIRROR" "$release" "$APK_MIRROR" "$release" > /etc/apk/repositories; \
    fi; \
    apk add --no-cache git ca-certificates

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

ARG APK_MIRROR=

# The client matches the PostgreSQL 18 server, so pg_dump can read it.
RUN set -eu; \
    if [ -n "$APK_MIRROR" ]; then \
      release="v$(cut -d. -f1,2 /etc/alpine-release)"; \
      printf '%s/%s/main\n%s/%s/community\n' "$APK_MIRROR" "$release" "$APK_MIRROR" "$release" > /etc/apk/repositories; \
    fi; \
    apk add --no-cache ca-certificates tzdata curl postgresql18-client; \
    addgroup -g 10001 postlane; \
    adduser -D -H -u 10001 -G postlane -h /var/lib/postlane -s /sbin/nologin postlane; \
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
