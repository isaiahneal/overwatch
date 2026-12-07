# Per-bundle generated schemas

This repository intentionally does **not** contain static copies of the Foundry Lab row schemas.

Every successful `overwatch experimental foundry export` generates a matching JSON Schema beside each object and link dataset in the completed bundle:

```text
schemas/export_snapshots.schema.json
schemas/sensors.schema.json
schemas/assets.schema.json
schemas/flows.schema.json
schemas/alerts.schema.json
schemas/investigations.schema.json
schemas/investigation_evidence.schema.json
schemas/scans.schema.json
schemas/domains.schema.json
schemas/sensor_observed_flow.schema.json
schemas/asset_participated_in_flow.schema.json
schemas/flow_attributed_to_domain.schema.json
schemas/asset_has_alert.schema.json
schemas/investigation_contains_evidence.schema.json
```

Those files are generated from the exact allowlisted record structs used for that bundle. They use JSON Schema 2020-12, reject additional properties, identify required versus optional fields, mark timestamp strings, and document sensitive semantics such as priority, cutoff, country context, and ambiguity. The bundle's `manifest.json` maps every JSONL path to its schema path, while `checksums.sha256` protects the generated copy.

The current bundle contract is `2.0.0`. Version 2 makes source provenance and
time semantics explicit: `source_kind` and `export_time_basis` are required in
the manifest and Export Snapshot; the snapshot `created_at` must equal manifest
`export_started_at`, the Phase 1 effective interval must equal the non-empty
requested interval, and `pseudonym_algorithm` must be `HMAC-SHA-256`. Version 1
bundles predate that required contract and must be regenerated; the validator
does not infer their source.

Use the schema from the **same verified bundle** when configuring Pipeline Builder. Do not copy a schema from an older export, infer a permanent schema from sample rows, or hand-edit the generated file. An older static copy can make a new field disappear, turn an optional field into an apparent failure, or allow Foundry to accept a shape that the current exporter no longer emits.

If an exported row shape changes legitimately:

1. update and test the exporter allowlist in the implementation task;
2. update `bundle_schema_version` according to compatibility impact;
3. generate a fresh bundle;
4. review the new schema and manifest together;
5. update the typed Pipeline Builder mapping through a reviewed proposal; and
6. rebuild/revalidate before changing the Ontology mapping.

This directory is documentation only. The generated bundle is the schema source of truth.
