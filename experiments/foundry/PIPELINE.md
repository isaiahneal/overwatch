# Manual Pipeline Builder runbook

This runbook creates typed Foundry datasets from one completed Overwatch Foundry Lab bundle. It does not connect Foundry to Overwatch. Palantir documents both [manual upload from a computer](https://www.palantir.com/docs/foundry/pipeline-builder/datasets-add) and the batch [Extract rows from a JSON file](https://www.palantir.com/docs/foundry/pb-functions-transform/parseJsonV1) transform used below.

Foundry enrollment labels can move over time. The required resource model is invariant: one restricted project, one schema-less raw input per JSONL file, one explicit JSON parser per input, and one typed output per input. Do not substitute Data Connection, a schedule, an external transform, or an Overwatch credential.

## 1. Preflight outside Foundry

Use only a successfully finalized bundle. From its parent directory, verify its checksum ledger before opening or uploading any row:

```bash
cd ./output/foundry-lab-synthetic
shasum -a 256 -c checksums.sha256
```

For the initial evaluation, this must be the output of the documented
`export-fixture` command. Do not substitute, inspect, overwrite, or upload a
bundle under `./overwatch-foundry-export`; that path is reserved for real-source
exports and is outside the synthetic evaluation.

Then inspect `manifest.json` and confirm all of the following:

- `bundle_schema_version` is exactly `2.0.0`; regenerate any version 1 bundle.
- `source_kind` is exactly `synthetic_fixture` for the initial evaluation.
- `export_time_basis` is exactly `fixture_window_upper_bound`; its export
  timestamps are logical fixture-clock values, not the actual upload/run time.
- `requested_from` is earlier than `requested_to`, and the effective interval
  exactly matches that requested interval for Phase 1.
- The Export Snapshot's `created_at` exactly matches the manifest's
  `export_started_at`.
- `privacy_mode` is `strict`.
- `pseudonym_algorithm` is `HMAC-SHA-256`.
- `transactionally_consistent` is `false`.
- `cutoff_enforced` is `false`.
- Every file to be uploaded appears in `file_checksums`.
- Every dataset and link has a record count, source endpoint, and completeness state.
- `complete`, `partial_reasons`, `unsupported_datasets`, and `warnings` are acceptable for this evaluation.
- No file other than the documented object/link JSONL is being treated as telemetry input.

Do not upload the pseudonym key, its path, command output, logs, source fixture, local configuration, or any original REST response. Keep a restricted copy of `manifest.json`, `checksums.sha256`, and the generated schemas with the project for provenance if enrollment policy permits; they are audit artifacts, not additional Ontology object types.

## 2. Create the isolated project

1. Create a dedicated Foundry project named **Overwatch Foundry Lab**.
2. Restrict access to the named evaluators. Do not inherit broad organization sharing.
3. Mark the project and every contained resource **experimental**, **strict-mode sensitive security telemetry**, and **read-only evaluation**.
4. Create folders `raw`, `typed`, `pipeline`, and `provenance` inside the project.
5. Do not configure a Data Connection, schedule, webhook, Action, external transform, long-lived token, or OAuth secret.

Use one active bundle per project. If another export is evaluated, remove the previous snapshot as described in [ARCHITECTURE.md](./ARCHITECTURE.md) or create a separate restricted project. Do not append bundles: stable object IDs would collide while removed objects could remain stale.

## 3. Fixed resource map

Create the following raw and typed datasets with these exact human-readable names. The Ontology API names are configured later in [ONTOLOGY.md](./ONTOLOGY.md).

| Bundle file | Raw dataset | Typed output dataset | Ontology target | Key or endpoints | Expected cardinality in one bundle |
|---|---|---|---|---|---|
| `objects/export_snapshots.jsonl` | `ow_raw_export_snapshots` | `ow_typed_export_snapshots` | `owExportSnapshot` | primary key `id` | exactly 1 |
| `objects/sensors.jsonl` | `ow_raw_sensors` | `ow_typed_sensors` | `owSensor` | primary key `id` | 0..200; 200 requires partial status |
| `objects/assets.jsonl` | `ow_raw_assets` | `ow_typed_assets` | `owAsset` | primary key `id` | 0..bounded export limit |
| `objects/flows.jsonl` | `ow_raw_flows` | `ow_typed_flows` | `owNetworkFlow` | primary key `id`; diagnostic FKs `sensor_id`, `initiator_asset_id`, `responder_asset_id`, `domain_id` | 0..bounded export limit |
| `objects/alerts.jsonl` | `ow_raw_alerts` | `ow_typed_alerts` | `owAlert` | primary key `id`; diagnostic FK `asset_id` | 0..200; 200 requires partial status |
| `objects/investigations.jsonl` | `ow_raw_investigations` | `ow_typed_investigations` | `owInvestigation` | primary key `id`; diagnostic reference `primary_asset_id` | 0..bounded export limit |
| `objects/investigation_evidence.jsonl` | `ow_raw_investigation_evidence` | `ow_typed_investigation_evidence` | `owInvestigationEvidence` | primary key `id`; FK `investigation_id` | 0..bounded export limit |
| `objects/scans.jsonl` | `ow_raw_scans` | `ow_typed_scans` | `owScan` | primary key `id`; diagnostic reference `sensor_id` | 0..200; 200 requires partial status |
| `objects/domains.jsonl` | `ow_raw_domains` | `ow_typed_domains` | `owDomain` | primary key `id` | 0..one selected attribution per flow before deduplication |
| `links/sensor_observed_flow.jsonl` | `ow_raw_sensor_observed_flow` | `ow_typed_sensor_observed_flow` | `owSensorObservedFlow` | unique row `id`; Sensor `source_object_id`, Flow `target_object_id` | exactly 1 per emitted flow |
| `links/asset_participated_in_flow.jsonl` | `ow_raw_asset_participated_in_flow` | `ow_typed_asset_participated_in_flow` | `owAssetParticipatedInFlow` | unique row `id`; Asset `source_object_id`, Flow `target_object_id`; role is `initiator`, `responder`, or `both` | 0..2 unique Assets per emitted flow; a single Asset on both endpoints emits one `both` row |
| `links/flow_attributed_to_domain.jsonl` | `ow_raw_flow_attributed_to_domain` | `ow_typed_flow_attributed_to_domain` | `owFlowAttributedToDomain` | unique row `id`; Flow `source_object_id`, Domain `target_object_id` | 0..1 per emitted flow; never one for an ambiguous-only candidate set |
| `links/asset_has_alert.jsonl` | `ow_raw_asset_has_alert` | `ow_typed_asset_has_alert` | `owAssetHasAlert` | unique row `id`; Asset `source_object_id`, Alert `target_object_id` | 0..1 per emitted alert |
| `links/investigation_contains_evidence.jsonl` | `ow_raw_investigation_contains_evidence` | `ow_typed_investigation_contains_evidence` | `owInvestigationContainsEvidence` | unique row `id`; Investigation `source_object_id`, Evidence `target_object_id` | exactly 1 per emitted evidence row |

There are intentionally no `services`, `detections`, `flow_has_alert`, `investigation_contains_alert`, or `scan_discovered_asset` inputs.

## 4. Build one explicit parser per file

Create a batch Pipeline Builder pipeline named `Overwatch Foundry Lab - Parse Snapshot` in the `pipeline` folder.

Repeat these steps for each of the 14 JSONL files in the table:

1. In the empty graph, choose **Upload from your computer** and select exactly one JSONL file. Save it as the corresponding `ow_raw_*` dataset in `raw`. Do not combine files and do not drag the whole bundle directory onto the graph.
2. Keep the uploaded input schema-less so file transforms remain available.
3. Select the raw node, choose **Transform**, then **Extract rows from a JSON file**.
4. Set **Allow JSON values to span multiple lines** to **Off**. Each physical line must be one record; a multiline record is invalid.
5. Define the parser schema from the matching bundle file `schemas/<basename>.schema.json`. Enter every property and no additional property. Do not rely permanently on inferred types.
6. Map JSON Schema `string` plus `format: date-time` to Foundry Timestamp; other `string` to String; `integer` to Long; `number` to Double; and `boolean` to Boolean. Optional JSON Schema properties remain nullable. A numeric overflow or timestamp parse failure must fail the build rather than coerce to text/null.
7. Preserve the exact snake_case column names. Drop no allowlisted column and add no derived identity, label, risk, causality, or maliciousness column.
8. Add a dataset output with the corresponding `ow_typed_*` name in `typed`. Use the parser's explicit schema as the output schema.
9. Configure the output as a replacement/snapshot of the one uploaded bundle, not append or changelog behavior. Phase 1 has no incremental semantics.

The generated JSON Schemas have `additionalProperties=false`. If Pipeline Builder offers a permissive “ignore unknown fields” choice, do not use it as acceptance: compare parsed columns to the generated schema and fail review if an unknown column exists.

## 5. Output expectations

Add expectations before the first successful build. Where the enrollment does not expose a named expectation directly, add an equivalent validation transform whose failure prevents the typed output from being promoted.

Apply to all 14 typed outputs:

- Row count equals the corresponding `manifest.json` record count.
- `schema_version` is non-null and has one value equal to the bundle schema version.
- `export_id` is non-null and has one value equal to the manifest export ID.
- `source_record_id` is non-null and matches the opaque token shape.
- `id` is non-null and unique.
- Timestamp fields parse as UTC timestamps.
- No extra columns exist.

Apply these semantic expectations:

- `ow_typed_export_snapshots` contains exactly one row; `source_kind='synthetic_fixture'`; `export_time_basis='fixture_window_upper_bound'`; `privacy_mode='strict'`; `transactionally_consistent=false`; `cutoff_enforced=false`; its counts match the object outputs.
- Object `id` values are unique within each object dataset.
- Link `id` values are unique within each link dataset.
- `priority_score` is between 0 and 100 and `priority_semantics` retains the heuristic disclaimer.
- A row with `partial=true` cannot have `capture_complete=true` for a capacity-truncated flow.
- A scan with `cancelled=true`, `partial=true`, or `complete=false` has `negative_diff_permitted=false`.
- A flow with `domain_attribution_status='ambiguous'` has no definitive row in `ow_typed_flow_attributed_to_domain`.

Add left anti-join checks so each link endpoint exists:

| Link output | Source lookup | Target lookup | Stronger constraint to check |
|---|---|---|---|
| `ow_typed_sensor_observed_flow` | `source_object_id = ow_typed_sensors.id` | `target_object_id = ow_typed_flows.id` | each Flow target occurs once |
| `ow_typed_asset_participated_in_flow` | `source_object_id = ow_typed_assets.id` | `target_object_id = ow_typed_flows.id` | each `(source,target)` is unique; at most two Assets per Flow; `both` is the collapsed same-Asset endpoint case |
| `ow_typed_flow_attributed_to_domain` | `source_object_id = ow_typed_flows.id` | `target_object_id = ow_typed_domains.id` | each Flow source occurs at most once; `ambiguous=false` |
| `ow_typed_asset_has_alert` | `source_object_id = ow_typed_assets.id` | `target_object_id = ow_typed_alerts.id` | each Alert target occurs at most once |
| `ow_typed_investigation_contains_evidence` | `source_object_id = ow_typed_investigations.id` | `target_object_id = ow_typed_investigation_evidence.id` | each Evidence target occurs once |

Any anti-join result must fail the build. Do not “repair” a dangling row in Foundry by fabricating an object.

## 6. Build and reconcile

1. Save the pipeline changes without adding a schedule.
2. Run one manual batch build.
3. Confirm all 14 typed outputs succeeded and all expectations passed.
4. Compare typed row counts with `manifest.json` and `objects/export_snapshots.jsonl` again.
5. Sample raw and typed rows to ensure one input line became one output row and all identifier-like values are opaque tokens.
6. Record the export ID, bundle checksum, build transaction, evaluator, and deletion deadline in the project's restricted provenance notes. Do not record the pseudonym key or its path.

Only after reconciliation should the typed outputs back Ontology resources.

## 7. Pipeline limitations that must remain visible

The pipeline cannot upgrade a best-effort REST read into a transactional snapshot. It cannot prove a server-side upper cutoff that the API did not enforce. It cannot recover Service/Detection identity or the three unsupported relationships. It cannot turn ambiguous domain candidates into selected domains.

The link JSONL files retain relationship metadata for audit and validation. A standard join-table-backed Foundry link exposes traversal endpoints; enrollment behavior may not expose extra join-row columns as link properties. Do not create extra “relationship objects” to work around that in Phase 1. The app can read duplicated object-level facts such as flow orientation and selected-domain confidence, or disclose that a link annotation is unavailable.
