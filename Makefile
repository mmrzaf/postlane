SHELL := /bin/sh

BINARY := bin/postlane
TEST_DATABASE_URL ?= postgres://postlane:postlane@127.0.0.1:5432/postlane_test?sslmode=disable
VERSION ?= dev
COMMIT ?= $(shell git rev-parse --verify HEAD 2>/dev/null || printf unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X postlane/internal/platform/buildinfo.Version=$(VERSION) -X postlane/internal/platform/buildinfo.Commit=$(COMMIT) -X postlane/internal/platform/buildinfo.BuiltAt=$(BUILD_DATE)

.PHONY: all build fmt fmt-check mod-verify test test-race fuzz-smoke integration vet check clean postgres-up postgres-down migrate serve docker-build docker-server

all: check build

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags='$(LDFLAGS)' -o $(BINARY) ./cmd/postlane

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

fmt-check:
	@files="$$(gofmt -l $$(find . -name '*.go' -not -path './vendor/*'))"; \
	if [ -n "$$files" ]; then echo "unformatted Go files:"; echo "$$files"; exit 1; fi

mod-verify:
	go mod verify

test:
	go test ./...

test-race:
	go test -race ./...

fuzz-smoke:
	go test ./internal/domain/addressing -run=^$$ -fuzz=FuzzNormalizeDomain -fuzztime=5s
	go test ./internal/adapters/smtp -run=^$$ -fuzz=FuzzParseSMTPPath -fuzztime=5s
	go test ./internal/platform/mime -run=^$$ -fuzz=FuzzParser -fuzztime=5s
	go test ./internal/adapters/httpweb -run=^$$ -fuzz=FuzzHTMLIsolation -fuzztime=5s

integration:
	TEST_DATABASE_URL='$(TEST_DATABASE_URL)' go test -race -tags=integration ./...

vet:
	go vet ./...

check: fmt-check mod-verify vet test

clean:
	rm -rf bin coverage.out

postgres-up:
	docker compose up -d postgres

postgres-down:
	docker compose down

migrate:
	go run ./cmd/postlane migrate

serve:
	go run ./cmd/postlane serve

docker-build:
	docker build \
		--build-arg VERSION='$(VERSION)' \
		--build-arg COMMIT='$(COMMIT)' \
		--build-arg BUILD_DATE='$(BUILD_DATE)' \
		-t postlane:$(VERSION) .

docker-server:
	docker compose --profile server up --build
