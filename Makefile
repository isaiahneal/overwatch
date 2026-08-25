SHELL := /bin/sh
GO ?= go
NPM ?= npm
COMPOSE ?= docker compose -f deploy/compose/compose.yaml

.PHONY: bootstrap dev test integration lint check e2e build clean db-up db-down migrate fmt format-check generate benchmark proto security

bootstrap:
	$(GO) mod download
	cd web && $(NPM) ci

db-up:
	$(COMPOSE) up -d postgres

db-down:
	$(COMPOSE) down

migrate:
	$(GO) run ./cmd/overwatch migrate up

dev: db-up
	@echo "Run 'go run ./cmd/overwatch server run' and 'cd web && npm run dev' in separate terminals."

fmt:
	gofmt -w $$(find cmd internal pkg migrations fixtures/pcaps -name '*.go' -type f)
	cd web && $(NPM) run format

format-check:
	test -z "$$(gofmt -l $$(find cmd internal pkg migrations fixtures/pcaps -name '*.go' -type f))"
	cd web && $(NPM) run format:check

test:
	$(GO) test ./...
	cd web && $(NPM) test -- --run

lint:
	$(GO) vet ./...
	$(MAKE) format-check
	cd web && $(NPM) run lint
	cd web && $(NPM) run typecheck

integration: db-up
	OVERWATCH_TEST_DATABASE_URL='postgres://overwatch@127.0.0.1:54329/overwatch?sslmode=disable' $(GO) test -count=1 -run TestMigrationAndIdempotentVerticalSlice ./internal/storage/postgres

proto:
	protoc -I proto --descriptor_set_out=/tmp/overwatch-proto.pb --include_imports proto/overwatch/v1/events.proto

benchmark:
	$(GO) test -run '^$$' -bench 'Benchmark(Aggregator|Aggregate|Synthetic)' -benchmem ./internal/flows ./internal/capture

security:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@v1.7.0 ./...
	cd web && $(NPM) audit --audit-level=high

check: lint test build proto
	$(GO) test -race ./...

e2e: db-up build
	cd web && $(NPM) run e2e

build:
	mkdir -p bin
	$(GO) build -trimpath -ldflags "-X github.com/isaiahneal/overwatch/internal/version.Version=$$(cat VERSION)" -o bin/overwatch ./cmd/overwatch
	$(GO) build -trimpath -ldflags "-X github.com/isaiahneal/overwatch/internal/version.Version=$$(cat VERSION)" -o bin/overwatch-server ./cmd/overwatch-server
	$(GO) build -trimpath -ldflags "-X github.com/isaiahneal/overwatch/internal/version.Version=$$(cat VERSION)" -o bin/overwatch-sensor ./cmd/overwatch-sensor
	cd web && $(NPM) run build

generate:
	$(GO) generate ./...

clean:
	rm -rf bin web/dist coverage
