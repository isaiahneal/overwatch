# Foundry Ontology runbook

Create these resources only after every typed Pipeline Builder output in [PIPELINE.md](./PIPELINE.md) has passed its expectations. This document describes desired metadata; it does not assert that any Foundry project, object type, link type, application, RID, package, or credential already exists.

Palantir's current guided process maps an existing backing datasource, its properties, and a deterministic primary key into an object type. See the official [object type creation guide](https://www.palantir.com/docs/foundry/object-link-types/create-object-type/index.html) and [link type creation guide](https://www.palantir.com/docs/foundry/object-link-types/create-link-type).

## Global rules

- Project: **Overwatch Foundry Lab**.
- Group every resource under an experimental Overwatch Foundry Lab Ontology group if the enrollment supports groups.
- Use only the `ow_typed_*` datasets from the reconciled single active bundle.
- Map `id` as the String primary key for every object type. It is deterministic for a pseudonym key and must remain opaque.
- Map every typed column; do not add inferred properties.
- Property API names are deterministic lower camel case conversions of source columns: `source_record_id` -> `sourceRecordId`, `capture_complete` -> `captureComplete`, and so on. `id` remains `id`; `asn` remains `asn`.
- Keep `schemaVersion`, `exportId`, and `sourceRecordId` visible on every type for provenance/filtering.
- Never enable or generate Actions, edits, writeback, functions, webhooks, automations, or notifications.
- Never put raw identifiers, the pseudonym key, its path, credentials, or a Foundry resource RID into repository documentation.
- Define one relationship with two traversable sides. Do not create a second reverse link type.

## Object types

In Ontology Manager, choose **New -> Create object type** for each row. Select the exact typed backing datasource, keep the mapped properties below, set the exact primary/title keys, skip Action generation, save in the restricted project, and stage the change. Do not save the proposal until all object and link mappings have been reviewed together.

| Display name | Object API name | Backing datasource | Primary key | Title key | Required interpretation |
|---|---|---|---|---|---|
| Export Snapshot | `owExportSnapshot` | `ow_typed_export_snapshots` | `id` | `id` | Provenance and epistemic boundary; exactly one active row |
| Sensor | `owSensor` | `ow_typed_sensors` | `id` | `labelToken` | Pseudonymous current sensor health/coverage projection |
| Asset | `owAsset` | `ow_typed_assets` | `id` | `displayToken` | Pseudonymous identity cluster, not a proven human/device owner |
| Network Flow | `owNetworkFlow` | `ow_typed_flows` | `id` | `id` | Persisted bidirectional flow with separately represented orientation/confidence |
| Alert | `owAlert` | `ow_typed_alerts` | `id` | `id` | Explainable operator-lifecycle alert projection; not a first-class Detection |
| Investigation | `owInvestigation` | `ow_typed_investigations` | `id` | `id` | Correlated operator work item; priority is heuristic |
| Investigation Evidence | `owInvestigationEvidence` | `ow_typed_investigation_evidence` | `id` | `id` | Allowlists a bounded evidence descriptor, not source prose/metadata |
| Scan | `owScan` | `ow_typed_scans` | `id` | `id` | Bounded scan-run status without targets, commands, stdout, or stderr |
| Domain | `owDomain` | `ow_typed_domains` | `id` | `domainToken` | Only an explicitly selected attribution; raw domain is absent |

All properties are listed exactly in [ARCHITECTURE.md](./ARCHITECTURE.md). Map JSON timestamp columns as Timestamp, integer counters/scores as Long, numeric confidences as Double, booleans as Boolean, and all other columns as String. Preserve optionality from the typed dataset.

Add these descriptions to the corresponding properties:

| Property | Required description |
|---|---|
| `complete` | Endpoint traversal/integrity completeness only; does not imply transactional consistency or server cutoff enforcement. |
| `transactionallyConsistent` | Always false in Phase 1 because REST calls share no snapshot token. |
| `cutoffEnforced` | Always false in Phase 1 because source collections share no server-side upper cutoff. |
| `sourceKind` | `synthetic_fixture` for the initial offline evaluation; `authenticated_rest_api` is out of scope until separately approved. |
| `exportTimeBasis` | `fixture_window_upper_bound` means export timestamps are deterministic logical replay times, not wall-clock execution times. |
| `priorityScore` | Bounded heuristic operator priority from 0 through 100; not probability of compromise. |
| `identityConfidence` | Confidence in asset identity clustering, not identity of a person or owner. |
| `orientationConfidence` | Confidence that initiator/responder orientation reflects persisted evidence; canonical endpoint order is not causality. |
| `partial` / `captureComplete` | Capture epistemic state that must remain visible in every conclusion. |
| `negativeDiffPermitted` | True only when scan completeness supports a negative disappearance inference. |
| `domainAttributionStatus` | `ambiguous` or `unavailable` means no definitive domain relation is established. |
| `countryCode`, `asn`, `cloudProvider`, `applicationClassification` | Contextual routing/registration/classification evidence; not actor, intent, maliciousness, or compromise. |
| `sourceRecordId`, every `*Token`, every `*Id` | Opaque HMAC-derived identifier; sensitive and linkable within the same key namespace. |

Do not map `primaryAssetId`, `sensorId`, or other identifier-valued properties into unreviewed extra links. The only Phase 1 links are the five explicit join datasets below.

## Link types

Use **New -> Create link type -> Join table dataset**. Use the existing typed join dataset; do not ask Foundry to generate one. Map `source_object_id` and `target_object_id` to the two object primary keys exactly as shown. The Pipeline Builder expectations enforce stronger actual cardinality where Foundry's join-table relationship is represented as many-to-many.

| Relationship API name | Typed join dataset | Source object / column / side API name | Target object / column / side API name | Observed cardinality |
|---|---|---|---|---|
| `owSensorObservedFlow` | `ow_typed_sensor_observed_flow` | `owSensor.id` <- `source_object_id`; `observedFlows` | `owNetworkFlow.id` <- `target_object_id`; `observedBySensor` | Sensor 0..* Flow; Flow exactly 1 Sensor |
| `owAssetParticipatedInFlow` | `ow_typed_asset_participated_in_flow` | `owAsset.id` <- `source_object_id`; `networkFlows` | `owNetworkFlow.id` <- `target_object_id`; `localAssets` | Asset 0..* Flow; Flow 0..2 Assets |
| `owFlowAttributedToDomain` | `ow_typed_flow_attributed_to_domain` | `owNetworkFlow.id` <- `source_object_id`; `attributedDomain` | `owDomain.id` <- `target_object_id`; `networkFlows` | Flow 0..1 selected Domain; Domain 1..* Flow |
| `owAssetHasAlert` | `ow_typed_asset_has_alert` | `owAsset.id` <- `source_object_id`; `alerts` | `owAlert.id` <- `target_object_id`; `affectedAssets` | Asset 0..* Alert; Alert 0..1 Asset |
| `owInvestigationContainsEvidence` | `ow_typed_investigation_contains_evidence` | `owInvestigation.id` <- `source_object_id`; `evidenceItems` | `owInvestigationEvidence.id` <- `target_object_id`; `investigation` | Investigation 0..* Evidence; Evidence exactly 1 Investigation |

Use these descriptions verbatim or equivalently:

- `owSensorObservedFlow`: the named sensor persisted this flow observation; this says nothing about whole-network visibility.
- `owAssetParticipatedInFlow`: the asset is explicitly attached to at least one persisted flow endpoint. Read `participation_role` (`initiator`, `responder`, or `both`) and `orientation_confidence` in the typed join dataset or duplicated Flow properties before describing initiation. `both` means one Asset occupied both persisted endpoints and is represented by one unique relationship row.
- `owFlowAttributedToDomain`: the flow contains one selected persisted attribution. Read attribution source/confidence and Flow completeness. Ambiguous candidate sets produce no link.
- `owAssetHasAlert`: the public Alert's typed `asset_id` identified this Asset. The link does not imply compromise.
- `owInvestigationContainsEvidence`: the evidence row came from that Investigation's evidence endpoint. Its resource token is not automatically a typed link to another object.

The link JSONL rows contain `id` and relationship metadata for integrity/audit. Standard join-table traversal is defined by the two endpoint columns. If the enrollment does not expose the additional join-row columns as link properties, do not create new relationship object types in Phase 1. Object-level duplicates such as Flow domain confidence and orientation remain available; otherwise disclose the missing annotation.

## Deliberately unsupported Ontology resources

Do not create any of the following:

| Tempting resource | Why it is unsupported |
|---|---|
| `owService` or Asset `services` link | `Asset.services` has no stable public Service ID, observation timestamps, or complete lifecycle identity. Product/version prose is not allowed in strict mode. |
| `owDetection` | The REST API exposes Alert lifecycle objects but no stable, enumerable Detection resource. |
| NetworkFlow `alerts` / Alert `relatedFlows` | `Alert` has no typed `flow_id`; arbitrary metadata/evidence prose is not an allowed relationship source. |
| Investigation `alerts` / Alert `investigations` | There is no complete typed Investigation-to-Alert relationship in the public API. Evidence resource tokens do not establish this link. |
| Scan `discoveredAssets` / Asset `discoveryScans` | ScanRun exposes counts, not canonical finding membership; ScanDiff is a change summary, not a complete discovery relation. |
| Physical topology, NAT path, router hop, actor, user, organization, or compromise links | None are established by the exported evidence. |

Absence is a result. It must remain visible in the application and evaluation rather than being patched with string matching.

## Save and validate the proposal

Before saving the Ontology proposal:

1. Confirm nine object types and exactly five link types are staged.
2. Confirm every object primary key maps to `id`, no timestamp/random row number is a key, and no backing datasource is reused for another object type.
3. Confirm every side API name appears once and there is no reverse duplicate relationship.
4. Confirm Action generation is disabled and the proposal contains no Action type or writeback datasource.
5. Confirm all resource permissions remain inside the restricted experimental project.
6. Save the proposal, wait for object/link indexing to complete, and record the proposal/build identifiers in restricted provenance notes—not in this repository.

Validate these traversals in Object Explorer or an equivalent read-only view:

- One Sensor reaches its included Flows, and every Flow reaches one Sensor.
- A local-to-local Flow can reach two Assets without declaring which acted maliciously.
- An exact TLS-selected Flow and a TTL-valid DNS-selected Flow each reach one Domain token with different attribution sources.
- An ambiguous Flow reaches no Domain object while retaining `domainAttributionStatus='ambiguous'` and a nonzero candidate count.
- An Asset reaches its explicitly typed Alerts.
- An Investigation reaches every exported Evidence row and no fabricated Alert link.
- A cancelled Scan displays `negativeDiffPermitted=false` and has no Asset link.

Finally, make the active Export Snapshot readily discoverable. Every downstream view must show or link back to its export ID, source kind, export-time basis, requested/effective interval, completeness, non-transactional state, cutoff state, privacy mode, source version/API digest, counts, and warning count. Detailed partial reasons and unsupported-dataset reasons currently live only in `manifest.json`; [APP_SPEC.md](./APP_SPEC.md) treats that as a gating model gap rather than pretending OSDK can query fields that the Ontology does not contain.
