# Overwatch Foundry Lab

This directory defines an **experimental, read-only Phase 1 evaluation** of Palantir Foundry. It does not make Foundry part of Overwatch.

The Phase 1 paths are:

```text
checked-in synthetic REST fixture            Overwatch PostgreSQL
        |                                           |
        v                                           v
explicit `... foundry export-fixture`         authenticated REST API
        |                                           |
        +-------------------+-----------------------+
                            |
                            v
              local strict-mode snapshot bundle
        |
        v
manual operator upload
        |
        v
Foundry Pipeline Builder -> Ontology -> separate read-only OSDK lab
```

PostgreSQL remains Overwatch's only durable source of truth. The server and sensor contain no Foundry client, credential, upload job, sync worker, webhook, Action, or writeback path. The existing React console contains no OSDK dependency. Creating the local bundle does not create or verify any Foundry resource.

> Even strict-mode Overwatch exports contain timestamps, behavioral relationships, ports, traffic volumes, security findings, and pseudonymous network structure. They remain sensitive security telemetry and must not be treated as harmless demo data.

## Synthetic evaluation workflow

Start with the committed synthetic fixture. This command is offline: it does
not load Overwatch configuration, resolve a session, open a network connection,
or contact Foundry. It takes its immutable time window from the fixture, refuses
partial output, derives a stable export identity for the fixture/key pair, and
validates checksums, schemas, relationships, declared privacy canaries, and key
representations before installing the destination.

Generate a dedicated synthetic-lab key once:

```bash
overwatch experimental foundry keygen \
  --output ~/.config/overwatch/foundry-lab-synthetic.key
```

Create the persistent manual-upload bundle at the synthetic-only path:

```bash
overwatch experimental foundry export-fixture \
  --fixture ./experiments/foundry/fixtures/synthetic-source-api.json \
  --output ./output/foundry-lab-synthetic \
  --pseudonym-key-file ~/.config/overwatch/foundry-lab-synthetic.key
```

The generated bundle uses schema `2.0.0`. Its manifest and Export Snapshot both
record `source_kind=synthetic_fixture` and
`export_time_basis=fixture_window_upper_bound`; the generated README states that
no Overwatch runtime or Foundry service was contacted. Synthetic `created_at`,
`export_started_at`, and `export_completed_at` values are logical replay-clock
timestamps equal to the fixture's `requested_to`, not the wall-clock execution
time. Record actual execution time in the evaluation ledger/report. A real-source
export instead records `source_kind=authenticated_rest_api` and
`export_time_basis=wall_clock`. For both source kinds, the Export Snapshot's
`created_at` equals the manifest's `export_started_at`, while the manifest's own
`created_at` equals `export_completed_at`. Phase 1 requires a non-empty requested
interval and records the effective interval as that exact requested interval.

The same fixture bytes, key, bundle schema, and exporter implementation produce
the same bundle bytes. Use `--force` only when deliberately replacing that
synthetic destination. Never use
`./overwatch-foundry-export` for this command: that path is reserved for bundles
derived from an authenticated Overwatch runtime and must not be reused, read, or
uploaded during the synthetic evaluation.

## Real-source workflow (not the starting point)

Generate a dedicated 256-bit pseudonym key once:

```bash
overwatch experimental foundry keygen \
  --output ~/.config/overwatch/foundry-lab.key
```

Then create a bounded export. `--from` is mandatory. If `--to` is omitted, the command freezes one UTC `now` at startup.

```bash
overwatch experimental foundry export \
  --output ./overwatch-foundry-export \
  --from 2026-08-23T00:00:00Z \
  --to 2026-08-30T00:00:00Z \
  --pseudonym-key-file ~/.config/overwatch/foundry-lab.key
```

Do not use this real-source workflow for the initial Foundry evaluation. The command fails rather than quietly publishing an incomplete bundle. `--allow-partial` is an explicit exception for evaluation; inspect `manifest.json`, the ExportSnapshot row, and every dataset/link completeness field before upload. `--force` is required to replace a non-empty destination; portable forced directory replacement uses a checked sibling backup and rollback but has a brief interval in which the final pathname is absent. `--max-records` hard-bounds emitted object/link rows through conservative source-row reservation, while `--max-bytes` bounds the complete uncompressed artifact; neither can exceed the command's hard ceiling.

Before upload:

1. Keep the bundle on encrypted, access-controlled storage.
2. Verify `checksums.sha256` against the files in the completed bundle.
3. Read `manifest.json`; stop if any partial reason is unacceptable.
4. Confirm `privacy_mode` is exactly `strict`, `transactionally_consistent` is `false`, and `cutoff_enforced` is `false`.
5. Upload only to a dedicated, restricted experimental Foundry project by following [PIPELINE.md](./PIPELINE.md) and [ONTOLOGY.md](./ONTOLOGY.md).

Do not append multiple bundles into one Phase 1 set of backing datasets. The documented Ontology represents one active snapshot. Mixing exports can silently retain stale objects or collide stable pseudonyms. Replace the lab snapshot deliberately or use a separate restricted project and delete the prior one.

## What is represented

The bundle can contain the following object datasets:

- ExportSnapshot
- Sensor
- Asset
- NetworkFlow
- Alert
- Investigation
- InvestigationEvidence
- Scan
- selected Domain attribution only

It can contain these evidence-backed link datasets:

- Sensor observed NetworkFlow
- Asset participated in NetworkFlow
- NetworkFlow attributed to selected Domain
- Asset has Alert
- Investigation contains InvestigationEvidence

Service and Detection are not first-class exported objects. Flow-to-Alert, Investigation-to-Alert, and Scan-to-Asset are not exported links because the public REST API does not expose reviewed, typed, completely enumerable relationships for them. The lab must show those absences rather than infer them from free text or arbitrary metadata.

## Documents

- [ARCHITECTURE.md](./ARCHITECTURE.md) defines the source boundary, privacy projection, schemas, and completeness semantics.
- [PIPELINE.md](./PIPELINE.md) gives the manual JSONL-to-typed-dataset procedure.
- [ONTOLOGY.md](./ONTOLOGY.md) defines stable object/link API names and exact backing mappings.
- [APP_SPEC.md](./APP_SPEC.md) specifies a separate read-only Foundry-hosted OSDK application; it is not scaffolded in this repository.
- [EVALUATION.md](./EVALUATION.md) contains the demanding comparison protocol and decision rule.
- [evaluation/](./evaluation/) contains the fixed timing schedule, safety/setup ledger, and final-report templates; `go run ./experiments/foundry/cmd/score` validates a completed run without weakening the decision gates.
- [fixtures/synthetic-source-api.json](./fixtures/synthetic-source-api.json) is clearly synthetic mock REST input. It intentionally contains privacy canaries that must never appear in a generated bundle.

Official Foundry references used by the manual runbook are Palantir's [Pipeline Builder upload guide](https://www.palantir.com/docs/foundry/pipeline-builder/datasets-add), [JSON file parser](https://www.palantir.com/docs/foundry/pb-functions-transform/parseJsonV1), [object type creation guide](https://www.palantir.com/docs/foundry/object-link-types/create-object-type/index.html), and [link type creation guide](https://www.palantir.com/docs/foundry/object-link-types/create-link-type).

## Phase 1 stop condition

Stop after a manual, read-only evaluation. Automated upload, scheduled export, incremental sync, Foundry credentials in Overwatch, direct PostgreSQL access, Data Connection to the local API, webhooks, Actions, and any writeback are out of scope. A Phase 2 requires the evidence and gates in [EVALUATION.md](./EVALUATION.md); an impressive graph is not sufficient.
