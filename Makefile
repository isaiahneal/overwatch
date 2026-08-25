SHELL := /bin/sh

GO ?= go
NPM ?= npm
CONTAINER_ENGINE ?= docker
COMPOSE ?= $(CONTAINER_ENGINE) compose -f deploy/compose/compose.yaml

VERSION_FILE ?= VERSION
VERSION ?= $(shell sed -n '1p' $(VERSION_FILE))
GO_LDFLAGS := -X github.com/isaiahneal/overwatch/internal/version.Version=$(VERSION)
HOST_OS := $(shell uname -s)
LIVE_GO_LDFLAGS := $(GO_LDFLAGS)
ifeq ($(HOST_OS),Darwin)
# gopacket/pcap currently contributes -lpcap from two Darwin cgo files. Apple's
# linker already deduplicates them; suppress only that Darwin diagnostic while
# retaining an explicit post-build assertion that the system library resolved.
LIVE_GO_LDFLAGS += -extldflags=-Wl,-no_warn_duplicate_libraries
endif
GOLANGCI_LINT_VERSION ?= v2.13.1
SQLC_VERSION ?= v1.31.1
GOLANGCI_LINT := $(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
SQLC := $(GO) run github.com/sqlc-dev/sqlc/cmd/sqlc@$(SQLC_VERSION)

OVERWATCH_TEST_DATABASE_URL ?= postgres://overwatch@127.0.0.1:54330/overwatch?sslmode=disable
INTEGRATION_TEST_PATTERN ?= ^(TestMigrationAndIdempotentVerticalSlice|TestV12.*|TestV13.*)$$

CONTAINER_SERVER_IMAGE ?= overwatch:$(VERSION)
CONTAINER_SENSOR_REPLAY_IMAGE ?= overwatch-sensor-replay:$(VERSION)

GO_SOURCE_DIRS := cmd internal pkg migrations fixtures/pcaps docs/api
WEB_EMBED_DIR := internal/api/webdist

.PHONY: bootstrap dev test test-go test-web integration integration-test lint lint-go lint-web \
	check race e2e build build-go build-web build-cli build-server build-sensor \
	build-sensor-replay build-sensor-live build-containers container-build \
	container-build-server container-build-sensor-replay clean db-up db-down migrate \
	fmt fmt-go fmt-web format-check format-go-check format-web-check generate \
	generate-go generate-sqlc generate-openapi generated-check benchmark proto security \
	benchmark-db benchmark-db-full release-builds release-check verify

bootstrap:
	$(GO) mod download
	cd web && $(NPM) ci

db-up:
	@database_major=""; \
	if command -v psql >/dev/null 2>&1; then \
		database_major="$$(psql -X '$(OVERWATCH_TEST_DATABASE_URL)' -Atqc \
			"SELECT current_setting('server_version_num')::integer / 10000" 2>/dev/null || true)"; \
	fi; \
	if test "$$database_major" = "18"; then \
		echo "PostgreSQL 18 is already ready at the configured test URL"; \
	else \
		$(COMPOSE) up -d --wait postgres; \
	fi

db-down:
	$(COMPOSE) down

migrate:
	OVERWATCH_DATABASE_URL='$(OVERWATCH_TEST_DATABASE_URL)' $(GO) run ./cmd/overwatch migrate up

dev: db-up
	@echo "Run \"OVERWATCH_DATABASE_URL='$(OVERWATCH_TEST_DATABASE_URL)' go run ./cmd/overwatch server run\" and 'cd web && npm run dev' in separate terminals."

fmt: fmt-go fmt-web

fmt-go:
	gofmt -w $$(find $(GO_SOURCE_DIRS) -name '*.go' -type f)

fmt-web:
	cd web && $(NPM) run format

format-check: format-go-check format-web-check

format-go-check:
	test -z "$$(gofmt -l $$(find $(GO_SOURCE_DIRS) -name '*.go' -type f))"

format-web-check:
	cd web && $(NPM) run format:check

test: test-go test-web

test-go:
	$(GO) test ./...

test-web:
	cd web && $(NPM) test -- --run

lint: lint-go lint-web

lint-go: format-go-check
	$(GOLANGCI_LINT) run ./...

lint-web: format-web-check
	cd web && $(NPM) run lint
	cd web && $(NPM) run typecheck

integration: db-up integration-test

integration-test:
	OVERWATCH_TEST_DATABASE_URL='$(OVERWATCH_TEST_DATABASE_URL)' $(GO) test -count=1 -run '$(INTEGRATION_TEST_PATTERN)' ./internal/storage/postgres

proto:
	protoc -I proto --descriptor_set_out=/tmp/overwatch-proto.pb --include_imports proto/overwatch/v1/events.proto

benchmark:
	$(GO) test -run '^$$' -bench 'Benchmark(FlowAggregationWorkload|FlowTableCapacityPressure)$$' -benchmem -benchtime=1x ./internal/flows
	$(GO) test -run '^$$' -bench 'Benchmark(AggregatorUpdate|AggregateSerialization|SyntheticPCAPReplay)$$' -benchmem -benchtime=100x ./internal/flows ./internal/capture
	$(GO) test -run '^$$' -bench '^BenchmarkSuricataEVEParsing$$' -benchmem -benchtime=100x ./internal/adapters

benchmark-db: db-up
	OVERWATCH_TEST_DATABASE_URL='$(OVERWATCH_TEST_DATABASE_URL)' $(GO) test -run '^TestV12RepresentativeQueryPlans$$' -bench '^BenchmarkV12' -benchmem -benchtime=1x ./internal/storage/postgres
	OVERWATCH_TEST_DATABASE_URL='$(OVERWATCH_TEST_DATABASE_URL)' $(GO) test -run '^$$' -bench '^BenchmarkV13ControlPlaneFlowIngest$$/events_1000$$' -benchmem -benchtime=1x ./internal/storage/postgres

# The complete control-plane ingestion measurement is intentionally opt-in: it
# persists and verifies 111,000 production-path events across the three fixed
# scales and can take tens of minutes on a local PostgreSQL instance.
benchmark-db-full: db-up
	OVERWATCH_TEST_DATABASE_URL='$(OVERWATCH_TEST_DATABASE_URL)' $(GO) test -timeout 90m -run '^$$' -bench '^BenchmarkV13ControlPlaneFlowIngest$$' -benchmem -benchtime=1x ./internal/storage/postgres

security:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@v1.7.0 ./...
	cd web && $(NPM) audit --audit-level=high

race:
	$(GO) test -race ./...

check: lint generated-check test build proto race

e2e: db-up build
	cd web && $(NPM) run e2e

build: build-web
	$(MAKE) build-go

build-go: build-cli build-server build-sensor

build-cli:
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(GO_LDFLAGS)" -o bin/overwatch ./cmd/overwatch

build-server:
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(GO_LDFLAGS)" -o bin/overwatch-server ./cmd/overwatch-server

# The default sensor remains replay-only so development and CI do not require
# libpcap headers. The explicit artifact name prevents it from being mistaken
# for a live-capture build.
build-sensor-replay:
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(GO_LDFLAGS)" -o bin/overwatch-sensor-replay ./cmd/overwatch-sensor

# Keep the historical path for installers while making its replay-only nature
# traceable to the build-sensor-replay prerequisite.
build-sensor: build-sensor-replay
	cp bin/overwatch-sensor-replay bin/overwatch-sensor

# macOS and Linux require libpcap development headers for this target. Building
# the binary proves the backend is linked; capture permissions are still a
# runtime concern and are reported by sensor status and doctor.
build-sensor-live:
	mkdir -p bin
	CGO_ENABLED=1 $(GO) build -trimpath -tags libpcap -ldflags "$(LIVE_GO_LDFLAGS)" -o bin/overwatch-sensor-live ./cmd/overwatch-sensor
ifeq ($(HOST_OS),Darwin)
	@otool -L bin/overwatch-sensor-live | grep -Eq '^[[:space:]]*/usr/lib/libpcap\.[A-Za-z0-9._-]*dylib ' || { echo "live sensor did not link Apple's system libpcap" >&2; exit 1; }
else ifeq ($(HOST_OS),Linux)
	@ldd bin/overwatch-sensor-live | grep -Eq 'libpcap\.so' || { echo "live sensor did not link libpcap" >&2; exit 1; }
endif

build-web:
	cd web && $(NPM) run build
	rm -rf $(WEB_EMBED_DIR)
	mkdir -p $(WEB_EMBED_DIR)
	cp -R web/dist/. $(WEB_EMBED_DIR)/

container-build-server:
	$(CONTAINER_ENGINE) build --build-arg VERSION='$(VERSION)' --target server -t '$(CONTAINER_SERVER_IMAGE)' .

container-build-sensor-replay:
	$(CONTAINER_ENGINE) build --build-arg VERSION='$(VERSION)' --target sensor-replay -t '$(CONTAINER_SENSOR_REPLAY_IMAGE)' .

container-build build-containers: container-build-server container-build-sensor-replay

generate: generate-go generate-sqlc generate-openapi

generate-go:
	$(GO) generate ./...

generate-sqlc:
	$(SQLC) generate

generate-openapi:
	cd web && $(NPM) run generate:api

generated-check:
	GO='$(GO)' NPM='$(NPM)' SQLC_VERSION='$(SQLC_VERSION)' sh scripts/check-generated.sh

release-builds: build build-sensor-live container-build

# Full local release acceptance. It intentionally includes the database-backed,
# browser, dependency, benchmark, live-capture, and container gates that are too
# environment-specific for the fast check target.
release-check: check integration e2e security benchmark benchmark-db benchmark-db-full build-sensor-live container-build

verify: check

clean:
	rm -rf bin web/dist coverage
