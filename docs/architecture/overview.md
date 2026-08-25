# Overwatch architecture

## Shape and boundaries

Overwatch is a Go-first modular monolith with one separately privileged sensor
boundary. The control plane owns ingestion, identity, detections, discovery
scheduling, retention, REST/SSE, and PostgreSQL access. React is a client of the
same `/api/v1` used by the CLI; it has no parallel business logic or synthetic data
store.

This shape keeps failure semantics understandable. PostgreSQL plus bounded
in-process queues and the durable sensor spool are sufficient for the measured
alpha load, so Redis, Kafka, NATS, ClickHouse, and Kubernetes are absent.

```text
privileged sensor                         unprivileged control plane
┌──────────────────────────┐             ┌─────────────────────────────┐
│ libpcap / fixture / JSON │             │ strict validation + auth    │
│ metadata-only decoder    │ normalized  │ identity + flow persistence │
│ bounded LRU flow table   ├────────────►│ detections + investigations│
│ host metadata inspector  │ authenticated│ passive DNS attribution     │
│ bounded durable spool    │ transport   │ scan scheduler + retention │
└──────────────────────────┘ transport   │ REST v1 + bounded SSE       │
                                         └─────────────┬───────────────┘
                                                       │ explicit SQL
                                              ┌────────▼────────┐
                                              │ PostgreSQL 18.6 │
                                              └───────┬─────────┘
                                                      │
                                            ┌─────────▼──────────┐
                                            │ React UI + Go CLI  │
                                            └────────────────────┘
```

## Observation vertical slice

1. `internal/capture` decodes an Ethernet frame or deterministic PCAP packet.
   It emits addresses, ports, flags, counters, protocol metadata, evidence, and
   confidence. The packet payload is discarded.
2. `internal/flows` canonicalizes endpoints into a bidirectional flow key. A
   bounded table accumulates forward/reverse counters and emits deterministic
   aggregate IDs on idle/active expiry or shutdown.
3. `internal/sensor` submits the normalized event with a bearer token. Bounded
   retry uses jitter; an outage writes the event atomically to a size-limited
   disk spool. Replay is oldest-first.
4. `/api/v1/events` applies body/rate limits, schema validation, hashed-token
   authentication, and invalid-event quarantine.
5. PostgreSQL first inserts the unique event/idempotency key. A duplicate exits
   without changing an asset, flow, service, or detection count.
6. The identity resolver prefers sensor-scoped MAC evidence. A current IP may
   attribute an observation but never permanently merges two assets. Conflicts
   create explainable detections.
7. Flow/service state, passive domain resolution, privacy-preserving advertising
   identifier sightings, and corresponding behavioral/policy detections commit
   in the same transaction as attribution.
8. The bounded event bus publishes a live invalidation. Slow SSE consumers are
   disconnected rather than growing memory.
9. React Query refreshes the typed API view. The CLI queries the same data.

## Active discovery vertical slice

1. The API/CLI submits a CIDR and named profile.
2. `ScopeValidator` rejects malformed, public, out-of-allowlist, or oversized
   ranges before scheduling and expands at most the configured target maximum.
3. The scheduler records the full validated target set, operator, profile,
   scanner version, effective safe options, and expected batch count.
4. `scanner.Selector` chooses `arp-scan` only for an eligible fast scan whose
   IPv4 targets are all on one directly attached network. Nmap is the required
   fallback and handles routed, IPv6, service, routine, and thorough work.
5. Targets are divided into bounded batches. A small worker count runs processes
   with deadlines; target strings are argument-vector elements, never shell
   syntax.
6. Scope is checked again immediately before each process. Cancellation kills
   the Unix process group and has a bounded wait.
7. Stdout XML and stderr have hard caps. DTD/entity declarations are rejected,
   XML parsing is strict, and only validated addresses/open services normalize.
8. Per-batch exit status, runtime, targets, warnings, and errors are persisted.
   Host/service findings enter normal ingestion, identity, detection, and audit
   paths.
9. The scheduler compares a bounded normalized snapshot with the immediately
   previous scan of the same sensor, scope, and profile. Deterministic changes
   are persisted without deleting either scan's source findings.

Profiles are explicit:

- `fast`: presence only (`-sn`), 128-target batches, one process.
- `routine`: version-light service enrichment, 64-target batches, at most two
  processes.
- `thorough`: explicit UI warning, 32-target batches, one process, all ports,
  and a 500 packet/second Nmap cap.

No profile provides arbitrary flags, NSE execution, spoofing, decoys,
fragmentation, credential guessing, or evasion.

## Sensor architecture

The production capture interface is intentionally narrow: open an interface,
decode metadata, emit a versioned event, report a real diagnostic on failure.
The default build is replay-only so it cannot imply capture success without
libpcap. Build the separate live sensor with `-tags libpcap` after installing
headers.

Placement and capability are separate facts. Each sensor persists one of
`host-local`, `gateway`, `bridge`, `mirror-port`, `pcap-replay`,
`adapter-import`, or `unknown`, plus a bounded capability set. Health reports
expected visibility and blind spots; it does not treat a functioning host-local
sensor as full-LAN observation.

Supported decoding in this release:

- Ethernet/VLAN, IPv4/IPv6, TCP/UDP counters and TCP flags.
- ARP and IPv6 Neighbor Solicitation/Advertisement.
- DHCP transaction metadata.
- DNS question/type/response code and answer IP mappings, optionally
  domain-redacted.
- Cleartext TLS SNI when one complete ClientHello is present in a captured TCP
  segment, optionally domain-redacted; fragmented ClientHello and QUIC SNI are
  not guessed.
- mDNS and SSDP discovery classification.
- QUIC-shaped UDP flows; TLS reassembly and QUIC handshake extraction are deferred.

Zeek JSON and Suricata EVE adapters are version-attributed, unknown-field
tolerant, size bounded, fixture/fuzz tested, Community ID aware, and
payload-free. Suricata normalization covers `alert`, `flow`, `dns`, `tls`,
`quic`, `anomaly`, `stats`, `dhcp`, and metadata-only `fileinfo`. JA4 emitted by
Suricata TLS/QUIC is retained as bounded evidence. Malformed records increment
adapter failure state and quarantine bounded context; valid later records
continue. Community ID is a correlation value and never replaces Overwatch's
primary IDs.

Suricata can remain a one-shot bounded import or run as an explicit follower.
Follow mode retains partial lines, drains a renamed inode, detects ordinary
same-inode truncation, and atomically checkpoints only records that crossed the
durable sensor spool boundary. Rotation recovery is bounded to the active
directory and one uncompressed sibling generation.

Flow-table pressure uses deterministic least-recently-active eviction. The
evicted aggregate is emitted with `partial=true`, `capture_complete=false`, and
`flush_reason=capacity`; capture continues. Idle, active-timeout, shutdown, and
manual flush reasons remain explicit. Sensor health persists bounded queue,
flow-table, spool, delivery, decode, drop, and lag counters without arbitrary
IP/domain labels.

The same sensor can run a bounded host inspector beside live capture. It reads
process identity/executable metadata, shallow configured persistence and
temporary-execution paths, file mode/hash metadata, and accessible executable
memory mappings. It never collects process arguments, environments, or file
contents. Linux uses `/proc` maps; macOS samples at most two eligible processes
per interval with a timed, output-capped `vmmap`. Coverage failures are durable
sensor state rather than inferred success.

Remote sensor gRPC/mTLS is not claimed in this alpha. The compatible v1
protobuf and streaming service contract live in `proto/overwatch/v1`; the
operational local-alpha transport is authenticated HTTP/JSON. Same-host Unix
socket transport and enrollment certificates are alpha.2 work.

## Identity model

An asset is not an address. The schema separates assets, interfaces, MACs, IP
observations, hostnames, services, OS fingerprints, observations, networks,
sensors, and evidence.

Rules:

- A stable sensor-scoped MAC is strong evidence (0.95 in the current resolver).
- An address-only observation is weak/temporary (0.55) and cannot force a merge.
- Reuse of an IP by conflicting MAC identities emits `identity.ip_conflict`.
- Randomized locally administered MACs are marked, not silently treated as
  permanent vendor identities.
- Manual merge only links two unmerged root assets. Evidence remains on its
  original rows and is presented through the target; no observation is moved.
- Manual split removes that link. Merge and split require a reason, create an
  `identity_actions` reversible record, and add an audit event.

This link-based merge is deliberately reversible and avoids lossy record
rewrites. OUI manufacturer evidence is local context and stays separate from
the operator label, inferred device type, DHCP/mDNS identity, and asset role.
Candidate scoring and a polished merge workbench remain later work.

## Database model

PostgreSQL 18.6 is the sole durable store. The checksum-protected,
advisory-locked migrations are forward-only. `000001` creates the foundational
model; `000002` preserves observed initiator/responder orientation separately
from the canonical bidirectional key and backfills older rows as explicitly
inferred; `000004` adds passive domain attribution, detection context, and
host-monitor coverage without changing the immutable earlier migrations;
`000005` adds one-way advertising-identifier sightings and retention indexes.
`000006` adds coverage/capacity state, Community ID, Suricata and JA4 evidence,
dataset registry and flow enrichment, TTL-aware domain attribution, asset
roles/baselines, investigations, suppressions, scan diffs, and bounded indexed
search. `000007` adds the single operator credential and opaque session hashes.
`000008` removes legacy rejected-event bodies, constrains quarantine to a
diagnostic-only envelope, and refreshes identifier/enrichment search coverage.
`000009` repairs only verified exact legacy ledger variants and adds missing
timeline indexes. `000010` adds candidate-selection indexes for targeted
suppression recomputation. `000011` records mutable flow-enrichment endpoint
provenance and distinguishes local-OUI vendor values from observed, operator,
and legacy-unknown values. `000012` persists a singleton monotonic local-dataset
activation order and stamps mutable flow, local-OUI, and managed-PSL context so
older processes cannot replace newer derived state after transaction lock
waits; identical configured digests reuse the current order.

High-volume tables have time/order indexes and explicit configured retention.
Overwatch does not yet claim production-scale time partitioning; introducing it
without representative load and a migration/rollback story would add risk.

The retention job runs at control-plane startup and every 24 hours. It deletes
expired observations, passive domain-resolution rows, flows and their search
registry entries, audit events, and quarantine rows transactionally, records
counts/status, and exposes dry-run preview through the CLI. Assets and their
durable operator identity labels are not implicitly deleted by retention.

## Detections

Detections are deterministic and explainable. Every record contains a rule ID,
title, severity, confidence, asset/flow association, evidence, why text,
recommended next steps, occurrence bounds/count, and a deduplication key.

Implemented detectors:

- New asset observed.
- IP address conflict.
- New listening service.
- Sensor packet-drop degradation.
- Outbound destination country matches against the local operator watchlist.
- Suspicious outbound port use.
- Regular callback/beacon-like cadence.
- Rapid remote destination fan-out.
- Encoded-looking DNS names and DNS failure bursts.
- One-way advertising-identifier movement across distinct device identities.
- Host privilege mismatch and unusual executable location.
- Persistence-path changes and suspicious executable memory mappings.
- Suricata signature evidence and JA4 novelty after a mature asset baseline.
- Mature-baseline novelty for registrable domains, destination ASNs, protocols,
  remote ports, and active hours when the corresponding rule is enabled.
- Median/MAD outbound-volume deviation and conservative operator-role mismatch.
- New DHCP/DNS/IPv6-router identity, ARP/gateway identity change, returned asset,
  and service version/disappearance where the visible metadata supports them.

Configured rules can be disabled safely. Alerts support acknowledge, resolve,
suppress, and reopen; every transition is locked, versioned, and audited. The
console never describes statistical novelty as malicious. Maxine supplies the
hardware/host threat lens and competing explanations without actor attribution.

Every detection also enters a bounded investigation correlation window. The
key prefers Community ID or JA4 when present and otherwise uses asset,
destination, rule family, and time. A centralized additive score is clamped to
0–100 and persisted with its explanation; cloud context can reduce priority and
a matching scoped suppression contributes `-100`. This score orders operator
work and is not a statistical probability. Suppressions never delete evidence.

Domain attribution is modeled as evidence rather than a permanent IP property.
Exact TLS/QUIC names outrank client-scoped DNS answers inside TTL; the schema
retains confidence, basis, evidence time, alternatives, and whether a
destination is shared. Public-suffix-aware registrable domains drive novelty
and suppression matching.

ASN MMDB, OUI CSV, managed PSL, and combined AWS/Azure/GCP/Cloudflare range data
are loaded locally and matched without per-event network calls. Dataset imports
are bounded, validated, checksummed, and atomic. The server copies each
configured input into one bounded immutable snapshot, hashes and parses those
same bytes, activates complete enrichment generations atomically, and retains
the previous generation after a malformed, oversized, or disappeared active
dataset. A content-bound cursor with fixed row bounds explicitly re-enriches
retained flow/domain context and proven local-OUI asset vendors;
occurrence-time detections and legacy unknown vendor provenance are not
rewritten. Signer reputation remains future work.

## API and live updates

The REST surface is versioned at `/api/v1`; OpenAPI is checked into
`docs/api/openapi.yaml` and generates the low-level TypeScript schema. New
surfaces include investigations, asset roles/timelines, search, suppressions,
dataset state, scan diffs, privacy summaries, and operator sessions. Collections
use bounded limits and cursor pagination where large results justify it. Errors
have stable code/message/request ID fields. All SQL parameters are bound values.

SSE was chosen over WebSockets because the current live path is one-way server
invalidation. It works with normal HTTP semantics, requires less protocol state,
and has heartbeat/cancellation plus bounded subscriber queues.

## Operator authentication

The safe server default is loopback. Configuration rejects a non-loopback bind
unless single-operator authentication is enabled, and startup additionally
requires the credential to be initialized. The password is stored as an
Argon2id encoded parameter string with a random salt. Login creates independent
cryptographically random session and CSRF values; PostgreSQL keeps only their
hashes. Sessions expire, track bounded last use, bind to a user-agent hash, and
are capped by configuration. Password changes and the revoke-all command
invalidate existing sessions.

When enabled, the authentication middleware protects the console, REST, SSE,
configuration, OpenAPI, metrics, scan controls, and mutations. Only minimal
health/readiness and login/session-bootstrap routes remain public. Sensor event
ingestion retains its separate sensor-ID/bearer-token boundary. Unsafe browser
requests require JSON, a same-origin HTTPS request, and the matching CSRF token.

## Web console

React 19, strict TypeScript, Vite, React Query, React Virtual, and Lucide are
exactly pinned in the lockfile. The visual system is dark-first, accessible,
calm, and evidence-dense. Dashboard metrics are real queries and link into their
underlying asset/flow/alert/scan views. The Network Field renders actual
persisted endpoint conversations, preserves direction, weights paths by bytes,
shows device-class icons and approximate public-IP geography, and provides a
semantic tabular alternative. Ad-tech, messaging, and watched-jurisdiction
traffic is classified from narrow retained evidence and can be measured and
filtered without payload retention. Its local MMDB lookup does not call a cloud API.

The browser never calls fetch from scattered components: `web/src/lib/api.ts`
is the typed boundary and React Query centralizes caching/invalidation. Error,
loading, empty, desktop, and mobile states are covered by unit or E2E checks;
the reconnecting state is implemented and exposed visibly but is not yet
fault-injection tested. Authentication is an outer application gate; successful
login keeps the opaque session out of local storage, authenticated SSE starts
only after session establishment, and logout clears query state.

## Shutdown and failure semantics

- Control-plane shutdown cancels the scheduler, kills active scan process
  groups, closes SSE, and gives HTTP ten seconds to drain.
- Sensor flow pressure emits the least-recently-active aggregate as explicitly
  partial and continues. A full disk spool still rejects newest evidence rather
  than deleting older accepted events.
- Corrupt spool files move to quarantine; valid older records continue in order.
- Database unavailability leaves sensor events durable for later idempotent
  replay.
- Malformed external input is size bounded and cannot become shell, SQL, HTML,
  or log-control syntax through interpolation.
