# Architecture and data contract

## Boundary

The Foundry Lab is an offline consumer of an operator-created artifact. It is not an Overwatch subsystem.

```text
privileged sensor -> unprivileged Go control plane -> PostgreSQL
                                                 |
                                                 | existing /api/v1 REST contract
                                                 v
                                      authenticated Go CLI client
                                                 |
                                                 | explicit local command
                                                 v
                                  0700 directory, 0600 bundle files
                                                 |
                                                 | manual human transfer
                                                 v
                                  restricted experimental Foundry project
```

The exporter does not read PostgreSQL, SSE, the sensor spool, logs, configuration files, packet data, or process state. It does not make a Foundry network request. Cancellation stops further REST requests and incomplete temporary output is removed. A fresh destination is finalized only after validation and one atomic sibling-directory rename. With explicit `--force`, portable directory replacement requires moving the prior non-empty directory to a private sibling backup before renaming the completed stage into place; there is a brief no-destination window, guarded parent identity checks, rollback before the durability commit point, and no point at which a partially written bundle is presented as the destination.

The following invariants are not negotiable:

- PostgreSQL is the canonical durable control-plane state.
- The sensor remains the only deliberately privileged acquisition process.
- The CLI and browser consume the same versioned REST API.
- SSE remains best-effort invalidation and is never an export source.
- No server, sensor, database migration, detector, investigation, scan, retention, authentication, or frontend path depends on Foundry.
- There is no upload, sync, scheduler, daemon, vendor SDK, token, OAuth client, Action, webhook, or writeback in Overwatch.

## Public-source inventory

This is the Phase 1 source inventory at the audited API contract. “Complete” below means enumerable at one request sequence, not transactionally consistent across endpoints.

| Entity | REST source | Stable source ID | Pagination | Exact detail | Server time filter | Export decision |
|---|---|---:|---|---:|---:|---|
| ExportSnapshot | exporter plus `GET /api/v1/version` and digest of `GET /api/v1/openapi.yaml` | generated export ID | n/a | n/a | n/a | Supported provenance object |
| Sensor | `GET /api/v1/sensors` | `Sensor.id` | No; response is capped at 200 | No | No | Supported; exactly 200 rows is unprovably truncated |
| Asset | `GET /api/v1/assets` | `Asset.id` | Cursor | `GET /api/v1/assets/{id}` | No | Supported; all cursors are followed |
| Service | nested `Asset.services` only | No service ID; no observation times or active-state identity in the public shape | Only with parent | No | No | Unsupported first-class object and link |
| NetworkFlow | `GET /api/v1/flows` | `Flow.id` | Cursor | `GET /api/v1/flows/{id}` | No | Supported; all cursors are followed |
| Alert | `GET /api/v1/alerts` | `Alert.id` | No usable continuation contract; bounded to 200 | `GET /api/v1/alerts/{id}` | No | Supported projection; exactly 200 rows is partial |
| Detection | no public collection or detail resource | No externally exposed detection ID | No | No | No | Unsupported; Alert is the lifecycle object |
| Investigation | `GET /api/v1/investigations` | `Investigation.id` | Cursor | `GET /api/v1/investigations/{id}` | No | Supported; all cursors are followed |
| InvestigationEvidence | `GET /api/v1/investigations/{id}/evidence` | `InvestigationEvidence.id` | Cursor per included investigation | Parent detail endpoint | No | Supported; parent endpoint supplies the only trusted containment |
| Scan | `GET /api/v1/scans` | `ScanRun.id` | No usable continuation contract; bounded to 200 | `GET /api/v1/scans/{id}` | No | Supported projection; exactly 200 rows is partial |
| Domain | selected `Flow.domain_attributions[]` only | selected `DomainAttribution.id` plus normalized domain identity | Inherited from Flow | No standalone endpoint | No | Supported only for a selected attribution on an included flow |

`GET /api/v1/scans/{id}/diff` exposes bounded change summaries, not a canonical enumeration of scan findings or discovered asset membership. It cannot back a Scan-to-Asset link. Alert arbitrary metadata or evidence prose may mention a flow, but `Alert` has no typed `flow_id`; those fields cannot back a Flow-to-Alert link. Investigation evidence may mention alerts in resource IDs, but there is no reviewed, typed, complete Investigation-to-Alert collection. None of those relationships may be recovered by parsing prose or arbitrary maps.

## Time selection and snapshot semantics

The lower bound is mandatory. The upper bound is either supplied or frozen once at command start. The requested interval is non-empty and half-open: `[from, to)`, with `requested_from < requested_to`. Phase 1 does not silently rewrite that interval: `effective_from` equals `requested_from`, and `effective_to` equals `requested_to`. The exporter retrieves public collection pages and then applies client-side selection:

- Assets, flows, alerts, and investigations are ranged records. They are included when `start < to` and `end >= from`; a record beginning exactly at `to` is excluded, while a record ending at `to` overlaps time before the upper bound.
- Investigation evidence is a point record. It is included when `observed_at >= from` and `observed_at < to`.
- A scan is ranged from `started_at` through `finished_at`. An unfinished scan is evaluated with the frozen `to` as its provisional end; it is included only if it began before `to` and overlaps the lower bound.
- Sensor rows are a bounded current-state projection and do not have a complete historical interval.
- Selected Domain rows exist only because an included Flow contains the selected attribution.

Relationship closure is scoped to object IDs referenced by included Flows, Alerts, or Investigations. A referenced Asset may be emitted even when its own first/last-seen range is outside `[from,to)` because otherwise the included relationship would dangle. The Asset dataset projection notice records closure counts, and any out-of-window closure adds an explicit warning. Those endpoint-object timestamps do not widen the event-selection interval; unrelated assets are not fetched for closure.

This client selection keeps out rows that are clearly outside the requested interval. It does **not** make the source cutoff authoritative. The collection endpoints accept no common server-side upper cutoff, rows can mutate between pages, and no shared REST snapshot token exists. Therefore every Phase 1 bundle states:

```text
transactionally_consistent = false
cutoff_enforced = false
```

Those values are not synonymous with `complete=false`. `complete` answers whether every requested endpoint was exhaustively traversed under its available contract and all integrity checks succeeded. Transactional consistency and cutoff enforcement describe weaker cross-request semantics and remain false even when collection completeness is otherwise established.

For both source kinds, the Export Snapshot's `created_at` equals the manifest's `export_started_at`; it identifies the instant at which that export began. The manifest's own `created_at` equals `export_completed_at`. Live exports use wall-clock instants. Synthetic exports use the deterministic logical fixture clock, so all four values equal the fixture's `requested_to` even though the command ran at a different wall-clock time.

For cursor collections, every cursor is followed until no continuation remains. Repeated, malformed, oversized, or conflicting pages fail. For Sensors, Alerts, and Scans, a response shorter than the 200-row cap establishes that the bounded collection was not truncated at that request; exactly 200 rows without a continuation is partial. `--max-records` is a hard emitted-row bound: collection conservatively reserves the maximum object/link expansion of each accepted source row plus the ExportSnapshot row. JSONL is written incrementally under `--max-bytes`, so a small byte limit does not require materializing a whole output file. A request failure, record/byte cap, missing page, dangling relationship, duplicate conflict, or other loss is never silently converted into completeness. Without `--allow-partial`, it fails the export. With `--allow-partial`, the manifest, console report, dataset/link entries, warnings, and ExportSnapshot all retain the limitation.

## Strict privacy projection

`strict` is the only privacy mode. Records are constructed from explicit allowlists; the exporter never serializes a source object and then tries to scrub it recursively.

Stable tokens use:

```text
kind + ":" + hex(HMAC-SHA-256(key, kind + NUL + normalized_source_value))
```

Directional link IDs HMAC the link type, source object ID, and target object ID with NUL separation. Reversing the endpoints changes the link ID. IPs are canonicalized, MACs are canonicalized to lowercase six-byte form, DNS identities are lowercased with a trailing dot removed, and opaque values are trimmed and bounded. Semantic domain separation means equal raw strings under different kinds do not collide.

The same key, kind, and normalized value produces the same token across exports. This enables controlled longitudinal comparison but also makes activity linkable. Different keys destroy that continuity. HMAC does not hide timestamps, counts, ports, graph shape, rare behavior, or the fact that the same pseudonym recurs.

Categorically excluded fields include credentials, password/session hashes, CSRF state, sensor tokens, authorization headers, cookies, database URLs, TLS private material, packet payloads, request/response bodies, rejected bodies, spool contents, logs, process arguments/environments, file or memory contents, raw advertising IDs, raw MAC/IP/hostname/DNS/TLS/QUIC names, raw Community IDs and JA4 values, internal CIDRs, interfaces, usernames, operator notes, certificate contents/SANs, paths, arbitrary metadata maps, unreviewed evidence, and free-form recommendations. Evidence-source strings are reduced to a reviewed family such as `pcap`, `suricata`, or `zeek`; suffixes are never copied through. Key bytes and the key path never enter output, logs, errors, reports, or manifests.

Allowed fields remain sensitive: opaque IDs, rule and detector-family codes, severity/confidence, alert state, bounded heuristic priority, protocol/ports, orientation, counters, capture and scan completeness, flush reason, selected attribution source/confidence, contextual ASN/country/provider/application labels, roles, identity confidence, and exact UTC timestamps.

Country, ASN, cloud provider, application classification, port, domain attribution, Community ID, and similar fields are context—not proof of malicious control, actor identity, compromise, or user intent. Investigation priority is a bounded operator-ordering heuristic, never a compromise probability.

## Bundle rows

Every JSONL row is flat and contains exactly one JSON object. Every object and link row starts with:

```text
schema_version, export_id, source_record_id
```

`source_record_id` is pseudonymized. Object rows then contain the following exact fields. Optional fields are marked `?`.

| File | Specific fields after the base fields |
|---|---|
| `objects/export_snapshots.jsonl` | `id`, `created_at`, `source_kind`, `export_time_basis`, `requested_from`, `requested_to`, `effective_from`, `effective_to`, `complete`, `transactionally_consistent`, `cutoff_enforced`, `privacy_mode`, `source_server_version`, `source_api_version`, `asset_count`, `flow_count`, `alert_count`, `investigation_count`, `evidence_count`, `scan_count`, `sensor_count`, `domain_count`, `warning_count` |
| `objects/sensors.jsonl` | `id`, `label_token`, `sensor_version?`, `last_heartbeat?`, `capture_state`, `coverage_state`, `packet_drop_count`, `decode_failure_count`, `flow_table_entries`, `flow_table_capacity`, `capacity_flow_flush_count`, `queue_depth`, `queue_capacity`, `spool_bytes`, `spool_capacity_bytes`, `spool_rejected_event_count`, `upload_lag_seconds`, `host_inspection_enabled`, `last_successful_delivery?` |
| `objects/assets.jsonl` | `id`, `display_token`, `role`, `identity_confidence`, `first_seen`, `last_seen`, `merged`, `service_count`, `alert_count`, `investigation_count` |
| `objects/flows.jsonl` | `id`, `sensor_id?`, `initiator_asset_id?`, `responder_asset_id?`, `started_at`, `ended_at`, `address_family`, `protocol`, `direction`, `initiator_scope`, `responder_scope`, `initiator_port`, `responder_port`, `initiator_packets`, `responder_packets`, `initiator_bytes`, `responder_bytes`, `partial`, `capture_complete`, `flush_reason?`, `orientation_confidence`, `community_id_token?`, `remote_ip_token?`, `domain_id?`, `domain_attribution_source?`, `domain_attribution_confidence?`, `domain_attribution_status`, `domain_attribution_candidates`, `asn?`, `country_code?`, `cloud_provider?`, `application_classification?`, `classification_confidence?` |
| `objects/alerts.jsonl` | `id`, `rule_id`, `detector_family`, `severity`, `confidence`, `status`, `first_occurrence`, `last_occurrence`, `occurrence_count`, `asset_id?`, `structured_reason_code` |
| `objects/investigations.jsonl` | `id`, `status`, `priority_score`, `confidence`, `opened_at`, `updated_at`, `first_occurrence`, `last_occurrence`, `occurrence_count`, `evidence_count`, `primary_asset_id?`, `correlation_token?`, `suppression_adjusted`, `priority_semantics` |
| `objects/investigation_evidence.jsonl` | `id`, `investigation_id`, `occurred_at`, `kind`, `source_type`, `confidence`, `resource_token?`, `structured_reason_code` |
| `objects/scans.jsonl` | `id`, `sensor_id?`, `profile`, `status`, `started_at`, `completed_at?`, `target_count`, `discovered_asset_count`, `complete`, `cancelled`, `partial`, `negative_diff_permitted` |
| `objects/domains.jsonl` | `id`, `domain_token`, `registrable_domain_token?`, `attribution_source`, `confidence`, `asn?`, `country_code?`, `cloud_provider?`, `first_seen`, `last_seen` |

Link rows add `id`, `source_object_id`, and `target_object_id` after the base fields, followed by:

| File | Direction | Relationship fields |
|---|---|---|
| `links/sensor_observed_flow.jsonl` | Sensor -> NetworkFlow | `observed_at` |
| `links/asset_participated_in_flow.jsonl` | Asset -> NetworkFlow | `participation_role`, `orientation_confidence` |
| `links/flow_attributed_to_domain.jsonl` | NetworkFlow -> Domain | `attribution_source`, `attribution_confidence`, `ttl_valid`, `ambiguous` |
| `links/asset_has_alert.jsonl` | Asset -> Alert | `observed_at` |
| `links/investigation_contains_evidence.jsonl` | Investigation -> InvestigationEvidence | `occurred_at` |

Only a selected domain attribution produces a Domain object/link. A flow with `domain_attribution_status=ambiguous` retains that status and candidate count but emits no definitive Domain link. Canonical endpoint ordering is not treated as initiator/responder causality; `orientation_confidence` carries whether orientation was persisted or inferred. Asset participation roles are `initiator`, `responder`, or `both`; `both` collapses a single Asset attached to both persisted endpoints into one unique Asset-to-Flow link while the Flow retains both endpoint properties. Cancelled/partial scans always set `negative_diff_permitted=false`.

## Bundle integrity and provenance

The completed bundle contains `manifest.json`, `checksums.sha256`, a bundle README, generated JSON Schemas, nine object JSONL files, and five link JSONL files. Bundle schema `2.0.0` requires `source_kind` and `export_time_basis` in both the manifest and Export Snapshot. `source_kind` distinguishes `synthetic_fixture` from `authenticated_rest_api`; `export_time_basis` distinguishes the synthetic fixture's deterministic logical replay clock from a live export's wall clock. Version 1 bundles must be regenerated rather than assigned inferred provenance. The generated README describes the matching provenance. Unsupported objects and links are listed in `manifest.json`; misleading empty Service/Detection or unsupported relationship files are not created.

The manifest records endpoint paths, pages fetched, emitted/omitted counts, first/last row times, projection notices, partial reasons, warnings, source version, OpenAPI SHA-256 digest, total uncompressed bytes, and per-file checksums. Validation requires `pseudonym_algorithm=HMAC-SHA-256`, the built-in output catalog and generated schemas, exact primitive types, UTC timestamp formats, strict pseudonym shapes, unique object/link IDs, identical duplicates only where explicitly deduplicated, flat allowlisted JSONL fields, manifest count/completeness agreement, complete checksum inventory, and no dangling link endpoint.

## Deletion and key rotation

Treat local and Foundry copies as separate sensitive holdings.

For local deletion, remove the bundle, any copied archive, shell-command output containing its path, Trash copies, backup snapshots, and synced-cloud copies according to the host's retention policy. On APFS/SSD storage, deleting a file is not a reliable claim of physical overwrite. Prefer encrypted-at-rest storage and cryptographic disposal of the storage key. Do not delete the pseudonym key merely because one bundle is deleted if intentional cross-export continuity is still required.

For Foundry deletion, first disable sharing and any OSDK deployment, then remove the five link types, nine object types, typed outputs, raw uploads, pipeline, and project resources. Verify deletion/trash/retention status with the enrollment administrator; local documentation cannot promise deletion from Foundry backups or retention systems. Search for manual copies of `manifest.json` and downloaded datasets as well.

To rotate pseudonyms, generate a new key with `keygen`, store it separately with mode `0600`, and use it for every dataset in the next bundle. Rotation changes every object token and directional link ID. Foundry cannot match the new export to prior pseudonyms, so remove or isolate the old snapshot rather than unioning them. Destroying the old key prevents future regeneration of its namespace but does not depseudonymize or erase already uploaded behavioral data. Never upload either key.

## Why no writeback exists

Foundry has no authority over canonical Overwatch state. No Action, webhook, function, OSDK mutation, rescan control, alert acknowledgement, suppression, or investigation mutation is configured. A compromised or mistaken lab therefore cannot alter capture, detection, scanning, identity, or operator state. Any proposed Phase 2 must first prove recurring value, pass a new privacy/security review, define generic API contracts independently of Foundry, and justify synchronization and vendor-dependency costs against a native PostgreSQL/Go/React implementation.
