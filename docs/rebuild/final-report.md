# Overcast engineering report

## Release outcome

- Product: **Overcast**.
- Version: **1.0.0-alpha.1**.
- Product identity: **Overcast**.
- Date: 2026-08-23.
- Status: coherent, runnable foundational alpha; not production-ready.
- Repository: a new local `main` branch with no remote configured. The final
  commit identity is included in the handoff rather than embedded in its own
  commit.

Overcast establishes a working local-first network asset-intelligence and
detection platform from an empty workspace. The deterministic packet and log
paths normalize evidence, authenticate it, persist it to PostgreSQL, reconcile
asset identity, aggregate flows, emit explainable detections, update the REST
API/SSE stream, render in the React console, and remain queryable from the Go
CLI. Active discovery has a bounded, replaceable backend boundary with Nmap as
the first service-enrichment implementation.

This release deliberately retains the alpha label. Remote mTLS sensor
transport, native Linux capture, hardware acceptance, database batching and
partitioning, broader behavioral detections, and several advanced operator
workflows remain incomplete.

## Before modification

The supplied directory was empty and was not a Git repository. There was no
source code, uncommitted user work, history, branch, remote, manifest, version,
database, migration, capture path, scanner, API, CLI, frontend, test, CI,
container, deployment file, configuration, or documentation to run or
preserve. The exact inventory and commands are recorded in
[`baseline.md`](baseline.md). There could therefore be no legacy test/build
pass or failure result and no recoverable database import.

What worked before modification: the local development toolchain was present,
including Go 1.27.0, Node 26.7.0, npm 11.19, Docker 29.5.2, Nmap 7.991, and a
PostgreSQL 16.15 client. What failed: no product operation was possible because
the workspace contained no product.

## Decisions

### PostgreSQL 18, not 16 or a prerelease

The development database is PostgreSQL **18.6**, pinned by exact Alpine image
digest. PostgreSQL 18 is the current stable major line in this environment;
PostgreSQL 19 is beta. The local `psql` 16 client remains compatible with the
server and did not justify choosing an older server. The schema relies only on
supported PostgreSQL behavior and uses a checksummed migration ledger, explicit
SQL, foreign keys, unique/check constraints, indexes, UTC timestamps, stable
identifiers, and transactional state transitions.

### Go-first modular monolith

One Go control plane owns identity, storage, detection, scan orchestration,
retention, REST/SSE, and the operator CLI. A separately deployable sensor owns
capture and adapter ingestion. This keeps the privileged boundary small without
adding a broker or fleet of services before measurements justify them. Python,
Redis, Kafka, NATS, ClickHouse, and Kubernetes are not required.

### Replaceable scanner, Nmap first

`scanner.Backend` records a backend name and exposes bounded version/scan
operations. The scheduler owns scope authorization, expansion, persistence,
progress, cancellation, and finding ingestion, so another backend can be added
without rewriting the product. Nmap remains the first backend because its XML
service/version evidence is mature and structured. It is not used as the
passive sensor and does not define the asset model.

Naabu is a credible high-speed port-discovery component and arp-scan is useful
for layer-2 enumeration, but neither alone replaces Nmap's normalized service
fingerprints. A measured hybrid backend is an alpha.2 option; this release does
not add another subprocess merely for tool count.

### SSE and direct PostgreSQL

SSE fits the current one-way browser invalidation stream and has bounded
subscriber queues, cancellation, and heartbeats. PostgreSQL plus a bounded
in-process scan queue and durable sensor spool supplies the current failure
semantics without a mandatory message broker.

### Metadata-first privacy

Packet payloads, credentials, request/response bodies, and cloud telemetry are
not retained. AI is disabled by default and is configuration-only in alpha.1;
there is no provider execution path. The control plane binds only to an
explicit loopback address.

## Final architecture

```text
PCAP / libpcap / Zeek JSON / Suricata EVE
                  |
          sensor normalization
       + bounded flow aggregation
       + durable disk spool/retry
                  |
          authenticated HTTP/JSON v1
                  |
     validation -> identity -> persistence
                  |              |
             detections       scan scheduler
                  |              |
             PostgreSQL 18 <- scanner.Backend
                  |
          REST / SSE / metrics
             |             |
        React console    Go CLI
```

The versioned protobuf is the compatibility contract for the future mTLS/UDS
transport, but it is not presented as an operational transport in this alpha.
The current sensor path is authenticated bearer HTTP on the local-alpha
boundary.

## Implemented system by area

### Sensor

- Synthetic PCAP replay and libpcap build-tag capture paths.
- macOS/Linux capability diagnostics with no fake capture-ready state.
- ARP, IPv6 Neighbor Discovery, DHCP, DNS, mDNS, SSDP, IPv4/IPv6, TCP, and UDP
  metadata normalization.
- Zeek `conn` JSON and Suricata EVE flow adapters with bounded records,
  unknown-field tolerance, source/version attribution, Community Flow ID when
  supplied, malformed fixture tests, and fuzz seeds.
- Bounded bidirectional flow table with deterministic keys/flush IDs, forward
  and reverse counters, idle/active/forced flush, and explicit saturation.
- Durable maximum-size spool with atomic append, oldest-first replay, jittered
  retry, corrupt-item quarantine, newest-event rejection on overflow, and
  read-only inspection for diagnostics.
- Matching per-sensor token required for control-plane ingestion; token hashes
  are stored in configuration.

### Control plane

- Strict versioned YAML configuration, unknown-key rejection, validated
  durations/sizes/profiles/scopes, environment overrides, and secret redaction.
- Idempotent normalized-event validation and ingestion.
- Transactional retention job at startup and every 24 hours, with dry-run CLI
  and durable job results.
- Structured logs, request/event/sensor/scan IDs, health/readiness endpoints,
  bounded metrics, graceful HTTP/SSE/scheduler shutdown, and explicit errors.

### Database and identity

- One checksummed, advisory-locked Overcast migration for the normalized
  domains: principals/enrollment, sensors, networks/scopes, assets/interfaces,
  MAC/IP/hostnames, vendors, services/fingerprints, observations, flows,
  DNS/protocol metadata, rules/baselines/detections/alerts, scans/batches/
  findings, identity candidates/actions, quarantine, audit, and retention.
- Deterministic MAC identity with evidence/confidence. IP-only attribution is
  intentionally weak and does not force a permanent merge.
- IP conflict detection; first/last seen and historical evidence retained.
- Manual merge and split through API/CLI, with locks, audit history, and
  reversible metadata. A merged parent view includes child address/service
  evidence.
- Parameterized pgx queries and a bounded connection pool.

### Active discovery

- Public and out-of-allowlist target rejection, maximum 4,096 expanded targets,
  and execution-time revalidation.
- Fast, routine, and conspicuously warned thorough profiles with constrained
  timeouts, batch sizes, concurrency, and service-detection settings.
- Argument-vector execution only; no shell interpolation, raw argument
  passthrough, arbitrary NSE, stealth, exploit, or credential modes.
- Bounded batch workers, deadlines, cancellation, process-group termination,
  output/stderr limits, DTD/entity rejection, structured XML parsing, exit
  status, runtime, warnings, and normalized service findings.
- Durable actual targets, backend/version/effective options, per-batch records,
  findings, progress, errors, and final scan state.

### Detections and alerts

- Deterministic new-asset, IP-conflict, new-service, and sensor-packet-drop
  rules with severity, confidence, evidence, reason, recommendation,
  deduplication, first/last occurrence, and occurrence count.
- Rule enablement is configured through a validated map.
- Acknowledge, resolve, suppress, and reopen are locked, transactional, and
  audited. Statistical novelty is never called malicious.

### API

- `/api/v1` REST surface plus SSE invalidation and checked-in OpenAPI.
- Assets/detail, flows, alerts/actions, scans/schedule/cancel, sensors, public
  config, exports, summary, events, metrics, health, and readiness.
- Cursor pagination on large evidence collections, collection caps, body limits,
  rate limits, request IDs, consistent error envelopes, strict CSP/security
  headers, output encoding, and same-origin JSON mutation enforcement.

### CLI

- One Go parser shared by `overcast`, `overcast-server`, and `overcast-sensor`.
- Version, machine-readable doctor, strict config validation, migration status/
  up, retention dry-run/run, server, sensor status/run, PCAP/Zeek/Suricata/live
  input, demo load/run/reset, asset list/show/merge/split, flow list, alert list/
  tail/actions, scan run/list/cancel, exports, and Bash/Zsh/Fish completion.
- Global JSON/config precedence, stable exit codes, signal cancellation,
  bounded HTTP timeouts, structured errors, and no routine panics.
- Doctor checks platform, configuration, capture/interface visibility, Nmap,
  database/version, clock skew, migrations, control-plane reachability/port,
  spool, disk, and host. It does not create a missing spool directory.

### Web console

- React 19.2.8, Vite 8.2.2, TypeScript 6.0.3, React Query, React Virtual, and
  Lucide with exact dependency locks.
- Premium calm dark interface with evidence-backed overview metrics, topology,
  recent identities, detections, sensor posture, and discovery state.
- Virtualized asset inventory with search, real device/confidence/service
  filters, an IP/MAC address view, service enrichment, and evidence drawer.
- Flow, signal/action, scan/progress/cancel, sensor, privacy, scope, retention,
  AI-off, and onboarding/readiness surfaces.
- Responsive desktop/mobile layouts, semantic roles, keyboard-operable controls,
  loading/empty/error/offline indicators, central typed API client/cache, and an
  error boundary. No fake frontend data path exists.

### Security

- Loopback-only validation and bind; unsafe wildcard/hostname binds rejected.
- Constant-time SHA-256 token comparison, hashes at rest, no default credential,
  and failed-closed sensor identity matching.
- Parameterized SQL, safe subprocess vectors, hardened XML/JSON bounds, React
  encoding, CSP and safe headers, cross-site mutation rejection, ingress/rate
  bounds, audit trails, secret redaction, and non-root control-plane container.
- Threat model and privacy model document the privileged capture, malicious
  input, spoofing/replay, scope, exhaustion, injection, metadata, dependency,
  and optional-AI boundaries.

### Operations

- Pinned multi-stage Dockerfile and PostgreSQL 18 Compose dependency.
- Separate launchd and systemd service definitions for unprivileged control
  plane and privileged/capability-constrained sensor.
- CI definition for Linux/macOS, PostgreSQL integration, web, builds, protobuf,
  race, dependency scanning, and container build.
- Quick start, architecture, API, security, privacy, installation, development,
  upgrade, troubleshooting, legacy, performance, limitations, and changelog
  documents.

## End-to-end acceptance evidence

### Authenticated isolated sensor path

An isolated PostgreSQL schema with a matching sensor token received the real
sensor commands against the generated PCAP, Zeek fixture, and Suricata fixture:

- PCAP: 8 packets, 8 normalized events, 0 parse errors, 776 captured frame bytes.
- Zeek: 1 normalized event.
- Suricata: 1 normalized event.
- Result: 10 observations, 9 flows, 2 assets, 2 visible alerts.
- After replaying all three inputs: observations remained 10 and aggregate flow
  packet totals remained 21, proving idempotent persistence rather than count
  inflation.
- The exact isolated schema was dropped after the check; no user data was
  touched.

The first attempt intentionally failed closed because no matching token was
configured and left evidence in the spool. That exposed a documentation gap;
the installation/README now state the required matching hash/plaintext setup.

### Demo path

The deterministic demo uses ten events through the production validation,
identity, storage, detection, API, and UI paths. It produces six assets, seven
flows, two observed services, a DNS failure-spike observation, sensor drops,
and nine explainable open signals. Re-loading is idempotent.

### UI path

The production Go server served the optimized React build against both the
deterministic fixture and a real non-demo sensor dataset. Desktop 1440x1000 and
Pixel-sized Chromium passed the overview, asset filters/address view/detail,
endpoint trace/filter interactions, critical-page accessibility, readiness,
and thorough-discovery warning scenarios. The final browser pass showed actual
ARP/TCP/UDP conversations and approximate public endpoint locations with zero
console errors or warnings.

### Live sensor and attached-network discovery

The tagged libpcap sensor captured the real macOS `en0` interface into the
authenticated local control plane. The durable spool drained to zero, only the
`sensor-local` identity remained after fixture reset, and remote internet
addresses stayed distinct from the gateway's Ethernet identity. IPv4, global
IPv6, multicast, broadcast, inbound, outbound, and east-west locality were
checked against persisted flows. A bounded fast scan of `192.168.1.0/24`
validated 254 targets in one batch, found two assets, and completed with no
warnings or errors.

## Verification ledger

| Check | Final result |
|---|---|
| `make check` | Pass: vet, gofmt, Prettier, ESLint, strict TypeScript, Go tests, Vitest, 3 Go binaries, production web build, protobuf descriptor, and Go race suite |
| `go test -count=1 -json ./...` | 38 named Go tests passed; 1 database integration test skipped because this command intentionally omitted its opt-in database URL |
| `make integration` | 1 PostgreSQL 18 integration test passed in 0.353 s; isolated schema created and removed |
| `npm test -- --run` | 2 files, 3 component/API tests passed |
| `make e2e` | 10/10 Playwright project tests passed: five scenarios on desktop and mobile; Axe A/AA clean; no browser console errors |
| `make security` | `govulncheck` found no reachable vulnerabilities; npm audit found 0 vulnerabilities |
| libpcap tagged test/build | Capture test passed; arm64 macOS sensor binary built; linker reported a harmless duplicate `-lpcap` warning |
| `docker build` | Pass; image `sha256:9b3e815a201feaa30f5ccae29f92f162860f5fe8c20b8e9669d7ccaebca6ec67`, 41,019,661 bytes, user `overcast` |
| PostgreSQL runtime | Healthy pinned `overcast-postgres-1` container; server reported 18.6; migration current=3, pending=0 |
| `overcast doctor` | 10 pass, 2 warnings: fixture-only default capture build and intentionally stopped control plane; read-only spool check proven |
| naming scan | Zero predecessor-brand or misspelled-brand matches outside ignored build/dependency output |
| `git diff --check` | Pass |

### Reproducible benchmarks

Apple M3 Max, macOS arm64, Go 1.27.0, deterministic inputs:

| Benchmark | Result |
|---|---:|
| One hot-flow lookup/update | 3,009 ns/op; 116 B/op; 7 allocs/op |
| Serialize 256 aggregate events | 190,213 ns/op; 91,196 B/op; 3 allocs/op |
| Open/read/decode 8-packet PCAP | 24,069 ns/op; 18,400 B/op; 169 allocs/op |

These are microbenchmarks, not live throughput claims. No hardware packet-loss,
kernel-buffer, database-saturation, or 10k-asset browser claim is inferred.

### Failures found and corrected during validation

1. `govulncheck` initially identified the then-pinned `golang.org/x/text`
   version as affected by GO-2026-5970. It was upgraded to v0.39.0; the final
   scan is clean.
2. Expanded Axe checks found missing cell semantics in virtualized asset rows.
   Rowgroup/cell roles were added; the final 10/10 browser run is clean.
3. The first final `make check` run reported two React hook stability warnings
   in the new filter path. The derived array is now memoized; the complete gate
   then passed.
4. A doctor check originally opened the spool and created directories. It now
   uses read-only inspection; an absent path remained absent before and after
   the command.
5. Dedicated server/sensor wrappers initially forwarded global flags in the
   wrong order. A shared argument wrapper and regression tests corrected it.
6. ARP/ND events initially entered the transport flow aggregator despite not
   having transport endpoints. They now bypass transport aggregation and are
   emitted directly.
7. Scanner history originally labeled every backend `nmap`. The backend
   contract now supplies its name, and a scheduler test proves the persisted
   effective option uses the selected implementation.

## Significant files

- `VERSION`, `CHANGELOG.md`, `README.md`: release identity and operator entry.
- `overcast.example.yaml`, `internal/config`: safe typed configuration.
- `proto/overcast/v1/events.proto`, `pkg/contracts`: versioned event boundary.
- `migrations/000001_overcast.sql`, `internal/storage/postgres`: schema,
  migration, identity, ingestion, queries, retention, and integration coverage.
- `internal/capture`, `internal/flows`, `internal/spool`, `internal/adapters`:
  sensor metadata path and failure handling.
- `internal/scanner`, `internal/scheduler`, `internal/discovery`: authorized
  discovery and replaceable enrichment.
- `internal/api`, `docs/api/openapi.yaml`: REST/SSE contract and hardening.
- `internal/command`, `cmd/overcast*`: CLI and process entry points.
- `web/src`, `web/e2e`: polished typed console and browser acceptance.
- `fixtures`: generated CC0 PCAP and bounded Nmap/Zeek/Suricata cases.
- `Dockerfile`, `deploy`, `.github/workflows/ci.yml`, `Makefile`: build,
  packaging, services, and gates.

No predecessor files were kept, refactored, removed, or archived because none
were present. The conceptual disposition is recorded in
[`legacy-migration.md`](legacy-migration.md); all product code is new.

## Start the demo

```bash
make bootstrap
# Enter your local database password. For a new volume, choose a unique one.
printf 'Database password: '
read -r -s PGPASSWORD
printf '\n'
export PGPASSWORD
make db-up
make migrate
make build
go run ./cmd/overcast demo run
```

Open `http://127.0.0.1:7842`. Expect a premium dark console showing six active
assets, nine open signals, seven flows, a real flow-derived topology, identity
confidence, two services, and degraded fixture sensor posture. Use `overcast
demo reset` only when intentionally removing the labeled deterministic dataset;
it does not drop the database.

## Run a real sensor

First configure a matching SHA-256 token hash for the sensor ID and provide the
plaintext token only to that process as `OVERCAST_SENSOR_TOKEN`.

macOS:

```bash
CGO_ENABLED=1 go build -tags libpcap -o bin/overcast-sensor ./cmd/overcast-sensor
./bin/overcast sensor status
sudo --preserve-env=OVERCAST_CONFIG,OVERCAST_SENSOR_TOKEN \
  ./bin/overcast sensor run --interface en0
```

Linux:

```bash
CGO_ENABLED=1 go build -tags libpcap -o bin/overcast-sensor ./cmd/overcast-sensor
sudo setcap cap_net_raw,cap_net_admin=eip ./bin/overcast-sensor
getcap ./bin/overcast-sensor
./bin/overcast sensor run --interface eth0
```

Interface names and privileges are examples. Run doctor/status as the final
service identity first. The control plane must not run as root. Physical NIC
capture, permission installation, packet-drop behavior, and privilege dropping
were not validated in this environment.

## Explicitly incomplete or untested

1. Remote sensor mTLS, enrollment/rotation, replay nonce enforcement, and
   Unix-domain socket transport. The protobuf boundary exists; the transport
   does not.
2. Physical macOS/Linux interface acceptance, early post-open privilege drop,
   native AF_PACKET/eBPF, fanout, and multi-sensor clock behavior.
3. Real discovery against an operator network. Scope, arguments, parser,
   persistence, process lifecycle, and cancellation were tested with fixtures
   and controlled processes; no LAN was scanned without explicit authorization.
4. Route/interface-aware ARP/ND active discovery, dead-host TTL cache, adaptive
   historical batch sizing, resource statistics, and a second scanner backend.
5. High-volume flow/observation partitioning, COPY/batched PostgreSQL writer,
   dashboard query-plan fixtures, queue/memory-growth soak tests, and stable
   end-to-end throughput numbers.
6. The broader behavioral detector catalog, rolling baselines, assignments,
   maintenance windows, per-asset tuning, and a DNS-spike detector. The demo DNS
   spike is stored evidence but does not yet create its own signal.
7. Candidate merge scoring/workbench, arbitrary evidence reassignment,
   vendor/OUI enrichment, gateway/local-host role classification, and richer
   device typing.
8. Full asset DNS/peer/timeline/scan-history/notes/tags screens; advanced graph
   time/protocol/type/focus/expansion controls; very-large graph degradation.
9. Arbitrary time-range/asset deletion UI, erasure preview, external-IP
   anonymization, notification delivery, optional AI provider interface, and
   AI audit/cost controls.
10. End-user session/login and remote API exposure. Alpha.1 is a loopback local
    operator product; bearer sensor transport must not cross an untrusted link.
11. Generated client/server OpenAPI bindings, schema-drift generation gate,
    SBOM output, a remotely executed CI run, clean-host bootstrap proof, and
    launchd/systemd activation.
12. A few requested CLI/API convenience operations, including scan detail,
    sensor enrollment, and assignment workflows.

## Prioritized alpha.2 proposal

1. **Secure sensor transport:** implement mTLS enrollment/rotation and same-host
   UDS, replay controls, version negotiation, least-privilege post-open drop,
   and two-host integration tests.
2. **Capture and discovery depth:** add Linux AF_PACKET fanout, active ARP/ND and
   route selection, dead-host TTL, historical adaptive batches, and benchmark a
   hybrid Naabu/Nmap or equivalent backend before adopting it.
3. **Measured storage scale:** implement bounded multi-event PostgreSQL batches,
   partition management/retention tests, representative query plans, WAL and
   saturation benchmarks, and 1k/10k/100k UI datasets.
4. **Behavioral intelligence:** ship rolling robust baselines and the highest-
   value absence, fingerprint, outbound-volume, destination-count, beacon, DNS,
   sensor-offline, capture-loss, and retention-failure detectors.
5. **Operator completeness:** candidate identity workbench, richer asset
   evidence/timeline/peers, graph controls, deletion/export previews, scan
   detail, sensor enrollment, assignments, maintenance windows, and audit UI.
6. **Release proof:** generated contract drift checks, SBOM/signing, remote
   Linux/macOS CI, clean-host bootstrap, service-manager acceptance, hardware
   packet-loss trials, and a documented upgrade rehearsal.

Alpha.2 should not expand into offensive features, internet-wide scanning, a
generic SIEM, or mandatory AI. The priority remains trustworthy evidence,
identity, safe authorized discovery, and measured local operation.
