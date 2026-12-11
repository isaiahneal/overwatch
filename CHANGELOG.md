# Changelog

All notable changes to Overwatch are documented here.

## Unreleased

- Calmed the operator console: one neutral palette with color reserved for
  health and severity, a 24px heading scale, an investigation header whose risk
  ring no longer collides with long correlation keys, Network Field hostnames
  that wrap instead of truncating, and heading focus that announces each page
  without drawing a box.

- Put actionable investigations first on the overview. Cases open directly from
  their priority row, retain their risk score on mobile, and stay visible with
  a refresh warning when a background request fails.

- Added an offline, reproducible Foundry Lab workflow for the synthetic fixture,
  with source provenance, bundle validation, and evaluation scoring.
- Bound the Vite development server to loopback and restricted the Docker build
  context to production build inputs.

- Refreshed the GitHub landing and contributor surface with a synthetic-data
  console image, concise capability and safety guidance, security/support/
  contribution policies, structured issue and pull-request templates,
  CODEOWNERS, and grouped Dependabot updates.
- Hardened CI with immutable action pins, concurrency cancellation, job
  timeouts, manual dispatch, and one aggregate `required` job; removed stale
  product naming, absolute paths, and a machine-specific capture-interface
  default while correcting operational database guidance.
- Added an isolated, local-only experimental Foundry Lab exporter with bounded
  REST collection, deterministic HMAC pseudonyms, explicit completeness
  semantics, owner-only bundle output, generated schemas, checksums, and
  fail-closed validation; it contains no Foundry client, credential, upload,
  synchronization, or writeback path.
- Temporarily allow operator credentials from 6 through 1,024 bytes for local
  and trusted-LAN development while preserving Argon2id hashing, login
  throttling, TLS, CSRF protection, and session revocation on rotation.

## 1.3.1 — Resilient Local Runtime — 2026-08-25

- Decoupled the installed macOS control plane from Docker Desktop by documenting
  and deploying PostgreSQL 18 as an independently supervised, loopback-only
  native service; quitting Docker no longer takes the console or sensor store
  offline.
- Made the operator-session gate retry transient failures, retain a useful
  failure state during manual reconnects, disable duplicate retries, and render
  the sanitized request ID returned by the control plane.
- Preserved structured API error codes and request IDs, including the response
  header fallback used when an upstream error body is unavailable.
- Stopped presenting database/network failures during login as rejected
  passwords while keeping authentication and rate-limit errors distinct.
- Split the development, integration, E2E, and benchmark database onto a
  dedicated loopback port and named volume so release tooling cannot reuse the
  native production database by default.

## 1.3.0 — Operational Intelligence Hardening — 2026-08-25

- Added a durable, rotation-aware Suricata EVE follower with atomic checkpoints,
  partial-line handling, bounded malformed-record quarantine, rename draining,
  truncation detection, and a loss-resistant logrotate profile.
- Hot-loaded content-checked ASN, OUI, cloud, and managed Public Suffix List
  files from bounded immutable snapshots as one atomic last-known-good
  generation, plus fixed-row-bound, digest-bound historical re-enrichment that
  replaces or clears proven local context and rebuilds search without rewriting
  old detections.
- Made shared-address DNS ambiguity explicit in the flow API and console instead
  of selecting one same-client candidate as fact when several remain valid.
- Added first-class CLI login/logout using non-echo password input, a stable
  client identity, CSRF-aware expiring sessions, and atomic owner-only
  per-instance credential files; wildcard and public server binds are rejected.
- Added Nmap IPv6 execution with explicit `-6` handling and pre-execution
  mixed-family rejection, while preserving bounded `arp-scan` selection for
  directly attached IPv4 discovery.
- Repaired exact legacy v1.2 migration-ledger variants through forward-only
  integrity migrations and strengthened verification of every applied name,
  checksum, version sequence, and required schema invariant.
- Replaced broad suppression history rescoring with indexed candidate-only
  recomputation while preserving exact expiration behavior and source evidence.
- Removed the upstream duplicate-libpcap warning on Darwin and made every live
  build assert linkage to Apple's system libpcap before succeeding.

## 1.2.0 — Home-Lab Intelligence Pass — 2026-08-25

- Made sensor visibility explicit with persisted placement modes, independent
  capabilities, expected visibility/blind spots, and bounded flow-table,
  queue, spool, delivery, drop, decode, and ingestion-lag health metrics.
- Replaced flow-table exhaustion failure with deterministic least-recently-used
  partial flushing and explicit idle, active, capacity, shutdown, and manual
  completion reasons.
- Expanded Suricata EVE normalization to alert, flow, DNS, TLS, QUIC, anomaly,
  stats, DHCP, and metadata-only fileinfo, including bounded quarantine,
  Community ID evidence, JA4 ingestion, a metadata-only deployment profile, and
  an explicit restrained ET Open update workflow.
- Added an atomic local dataset lifecycle for ASN MMDB, IEEE OUI, Public Suffix
  List, and normalized AWS/Azure/GCP/Cloudflare ranges; runtime ASN/OUI/cloud
  matching is local and provenance-aware, with no per-flow hosted lookups.
- Made domain-to-flow attribution client scoped, TTL aware, public-suffix aware,
  confidence ranked, and capable of retaining selected and alternative
  evidence without turning shared-IP DNS history into a permanent fact.
- Added audited operator-editable asset roles, bounded deterministic asset
  baselines, robust median/MAD callback timing, Suricata/JA4 evidence, and
  informational-by-default watched-country context.
- Introduced correlated investigations with a visible deterministic 0–100
  prioritization breakdown, evidence timeline, lifecycle controls, contextual
  pivots, and durable expiring scoped suppressions that preserve source evidence.
- Added persisted differential discovery and an optional bounded `arp-scan`
  backend for eligible directly attached IPv4 fast scans, with Nmap fallback and
  effective backend/version recording.
- Changed the default bind to loopback and added one Argon2id operator password,
  bounded opaque sessions, secure strict cookies, login throttling, logout,
  revoke-all, CSRF protection, and authenticated API/SSE/metrics/OpenAPI routes
  while keeping sensor bearer ingestion separate.
- Added Investigations, persisted asset timeline and role editing, bounded
  indexed global search, scan diff, suppression management, explicit coverage
  banners, authentication gate, and a dedicated Privacy surface across desktop
  and mobile console layouts.
- Added migrations 6 through 8, including legacy quarantine redaction and
  complete identifier/enrichment search backfill, incremental sqlc adoption,
  generated TypeScript types from canonical OpenAPI, curated
  correctness/security linting, and new parser, capacity, authentication,
  dataset, and discovery tests.

- Completed the Overwatch identity migration across the Go module, binaries, environment variables, protobuf namespace, database/runtime defaults, deployment units, fixtures, documentation, and operator console.
- Added a configurable watched-country egress rule backed only by the local GeoIP database, with approximate-location caveats and explicit CDN/VPN/proxy verification guidance.
- Added filterable Network Field classifications and byte/flow totals for advertising, analytics/attribution, messaging, and watched-jurisdiction traffic using passive DNS, cleartext TLS SNI, ports, and provider infrastructure evidence.
- Added privacy-preserving advertising-identifier movement correlation: ingestion rejects raw IDFA/GAID/AAID values and accepts only bounded SHA-256 fingerprints from an upstream privacy-aware adapter.
- Replaced phone-width desktop tables and topology crowding with readable asset and conversation cards, a condensed overview, larger touch targets, safe-area handling, and full-width mobile drawers.
- Added passive DNS-to-IP attribution on external flow endpoints and threat-minded behavioral detections for callback cadence, destination fan-out, uncommon egress ports, encoded-looking DNS, and DNS failure bursts.
- Added Maxine's bounded host intelligence for process privilege, suspicious executable locations, persistence changes, and Linux/macOS executable memory-map inspection without process arguments or file-content retention.
- Removed the fixture loader from production binaries and isolated browser-test records in a dedicated PostgreSQL schema that operational services never read.

## 1.1.0 — Operational Clarity Pass — 2026-08-23

- Rebuilt Asset Inventory as a dense, virtualized investigation surface with factual summaries, deterministic search/filter/sort controls, active-filter chips, semantic columns, copyable addresses, exact recency, and keyboard-selectable rows.
- Added a real asset inspector with identity-confidence evidence, precise service and presence states, complete addresses, and a working route into related Network Field conversations.
- Reworked Network Field into separate scope and protocol dimensions with time, direction, ranking, top-N, search, live-view, and graph/list controls backed by one shared filter model.
- Added stable semantic graph lanes, aggregated local asset nodes, explicit multicast/broadcast treatment, directional volume-ranked edges, a legend, and accessible node/conversation inspectors without implying unobserved routes.
- Exposed the complete matching conversation set through a sortable list and connected asset and network investigation through restorable hash-route query state.
- Consolidated semantic graphite UI tokens, removed decorative motion from traffic edges, added reduced-motion behavior and keyboard focus states, and raised shared metadata contrast to WCAG AA.
- Expanded unit, PostgreSQL integration, desktop/mobile Playwright, accessibility, responsive-width, and visual evidence coverage.

## 1.0.0-alpha.1 — Overwatch — 2026-08-23

- Breaking Go-first foundation replacing the unrecoverable 0.3.1 editable Python prototype.
- Added normalized event contracts, PostgreSQL 18 migrations, idempotent ingestion, deterministic and reversible asset identity, bounded flow aggregation, explainable detections, retention jobs, REST/SSE APIs, authorized discovery, Go CLI, durable sensor spool, and Zeek/Suricata adapters.
- Added a strict React console with functional inventory filters and address views, deterministic browser-test coverage, secure defaults, CI, operations packaging, and rebuild/security/architecture documentation.
- Added directional endpoint traces, local-only public-IP geography, real device-class icons, a traffic-backed Network Field, attached-network discovery suggestions, readable typography, and visible scanner failure detail.
- Fixed Nmap compound-duration arguments and safely accepted Nmap's inert XML declaration; validated both a real `/32` scan and one-click attached-network discovery.
- Validated the real macOS `en0` libpcap sensor against the operational control plane, including ARP/TCP/UDP flows, IPv4/IPv6 locality, initiator repair, durable spool replay, and remote endpoint identity isolation.
- Added a sensor-scoped `This device` identity across traffic traces, the live Network Field, asset inventory, and asset detail, while retaining exact IP and port evidence beside the marker.
- Fixed responsive Network Field icon overflow and replaced the 100-line overview pileup with six volume-ranked, unique endpoint links; the full conversation set remains available in the relationship table and Flows view.

This remains an alpha. Additional hardware/OS combinations, remote multi-host mTLS operations, and large-network performance require environment-specific validation.
