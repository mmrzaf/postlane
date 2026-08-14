ARG GO_IMAGE=golang:1.26-bookworm
ARG RUNTIME_IMAGE=alpine:3.24

FROM ${GO_IMAGE} AS go-base

ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY} \
    GOTOOLCHAIN=local

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify

FROM go-base AS source
COPY . .

# CI builds this target once, then runs unit/race/fuzz/integration commands
# from the exact same source/dependency image.
FROM source AS ci

FROM source AS build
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
    -o /out/postlane ./cmd/postlane

FROM ${RUNTIME_IMAGE}

ARG ALPINE_MIRROR=
RUN set -eu; \
    if [ -n "$ALPINE_MIRROR" ]; then \
      sed -i "s#https\?://[^/]*/alpine#$ALPINE_MIRROR#g" /etc/apk/repositories; \
    fi; \
    apk add --no-cache ca-certificates tzdata postgresql17-client; \
    addgroup -S -g 10001 postlane; \
    adduser -S -D -H -u 10001 -G postlane -h /var/lib/postlane postlane; \
    mkdir -p /var/lib/postlane/backups; \
    chown -R postlane:postlane /var/lib/postlane

COPY --from=build /out/postlane /usr/local/bin/postlane

USER postlane:postlane
WORKDIR /var/lib/postlane
EXPOSE 2525 2587 8080
ENTRYPOINT ["/usr/local/bin/postlane"]
CMD ["serve"]
