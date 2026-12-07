# Separate read-only OSDK lab specification

## Status

No application code is scaffolded in this repository. There is no verified Developer Console application, generated OSDK package, package coordinate, authentication configuration, Ontology RID, or Foundry enrollment available here. Guessing any of them would create an unverifiable dependency.

If the manual lab is created, build the UI as a **separate Foundry-hosted React application** in the restricted Overwatch Foundry Lab project. Do not modify Overwatch's `web/` application. Palantir documents Developer Console as the configuration point for generated SDK resources and web hosting; its [OSDK React overview](https://www.palantir.com/docs/foundry/ontology-sdk-react-applications/overview) and [Developer Console restriction model](https://www.palantir.com/docs/foundry/developer-console/application-restrictions) are the starting references.

## Preconditions before scaffolding

All of the following must be true:

1. The 14 typed outputs have passed [PIPELINE.md](./PIPELINE.md).
2. The nine object and five link types in [ONTOLOGY.md](./ONTOLOGY.md) exist, are indexed, and were manually traversed.
3. A real Developer Console client-facing application exists in the restricted project.
4. Only the nine object types and five link types are added to its Ontology SDK resources.
5. No Action, function, mutation resource, Platform SDK dataset access, external web access, or Overwatch credential is granted.
6. Developer Console has generated a real TypeScript OSDK package and exact install instructions.
7. The Foundry-provided authentication/hosting template can be built and exercised in the actual enrollment.

Only then may the application use the generated package and enrollment-compatible `@osdk/react` libraries. Do not place guessed package names, versions, OAuth settings, tokens, RIDs, or placeholder secrets in Overwatch.

## Product contract

The application answers whether the Ontology improves read-only investigation across a **single active export**. It is not an alternate Overwatch console.

Global invariants:

- Every object query is scoped to the active `exportId`.
- A persistent provenance banner appears on every route.
- `transactionallyConsistent=false` and `cutoffEnforced=false` are always rendered as limitations, never hidden in a tooltip.
- `partial`, `captureComplete`, ambiguity, attribution confidence, identity confidence, and scan completeness remain first-class visible values.
- Pseudonymous IDs are copyable for evidence citation but are never relabeled as people, owners, applications, or actors.
- Priority is labeled **heuristic operator priority (0-100), not probability of compromise**.
- Country/ASN/provider/application/domain/port/correlation evidence is contextual. It cannot drive a “malicious,” “compromised,” or actor label.
- Empty and unavailable are visually distinct. Unsupported relationships say **not available from the Phase 1 API contract**.
- There are no mutation buttons, editable fields, bulk operations, acknowledgements, suppressions, rescans, Actions, or writeback.
- Queries are paged and bounded. Do not load the entire Ontology into the browser.
- The app makes no direct Overwatch, PostgreSQL, or third-party network request.

## Provenance model gap

`owExportSnapshot` exposes completeness, non-transactional/cutoff state, counts, source version/API digest, privacy mode, and warning count. Detailed `partial_reasons`, dataset-level completeness, and `unsupported_datasets` currently exist only in `manifest.json`; they are not queryable OSDK properties.

The required Export Coverage experience is therefore **not fully implementable from the current Ontology alone**. A first prototype may show “Detailed reasons are not modeled; consult the restricted reviewed manifest” but must fail release acceptance for the missing details. Do not hard-code one manifest's reasons into application source. A later generic export-model change may add flat, bounded provenance objects after a privacy/schema review; this is not permission to add a guessed object now.

This gap is part of the evaluation: Foundry does not improve epistemic honesty if the model drops the reasons a snapshot is incomplete.

## Routes and screens

### 1. Export Coverage (`/coverage`)

Query the single `owExportSnapshot` for the active project snapshot. If zero or more than one active export is present, block all investigation routes and show a dataset-mixing error.

Display:

- `id`, `createdAt`, `sourceKind`, `exportTimeBasis`, `requestedFrom`, `requestedTo`, `effectiveFrom`, `effectiveTo`
- `sourceServerVersion`, `sourceApiVersion`
- `privacyMode`
- `complete`, `transactionallyConsistent`, `cutoffEnforced`
- all nine object counts and `warningCount`
- the non-transactional and client-cutoff explanations from [ARCHITECTURE.md](./ARCHITECTURE.md)
- a conspicuous link/back-reference target used by every other screen
- detailed partial reasons, dataset completeness, and unsupported datasets once they are genuinely modeled; until then, the explicit model-gap state above

Do not use a green “complete” badge by itself. Even endpoint-complete exports remain non-transactional and lack a common server cutoff.
Label `createdAt` as the export-start instant; it equals the active manifest's
`export_started_at`. For a synthetic run, explain that this is a logical
fixture-clock value and show the separately recorded actual local execution time
from the evaluation report. For a live run, it is the wall-clock export start.

### 2. Asset Explorer (`/assets`, `/assets/:id`)

List `owAsset` objects for the active export with server-side/Ontology paging. Search only opaque ID/display token and allowlisted categorical fields.

Detail fields:

- `displayToken`, `role`, `identityConfidence`
- `firstSeen`, `lastSeen`, `merged`
- `serviceCount`, `alertCount`, `investigationCount` as source projections, not traversable proof
- linked `networkFlows` with time, protocol, direction, ports, orientation confidence, partial/capture state, and counters
- linked `alerts` with rule, severity, confidence, state, occurrence bounds/count

Relationship panels:

- **Flows:** available through `networkFlows`.
- **Alerts:** available through `alerts`.
- **Domains:** reachable through supported Flow -> selected Domain links.
- **Services:** count only; first-class Service is unsupported.
- **Investigations:** count/opaque source projection only; no Asset-to-Investigation link exists.
- **Scans:** unavailable; no Scan-to-Asset link exists.

Never infer device ownership or human identity from a stable Asset token. A low-confidence/IP-conflict Asset must retain its low confidence and competing-identity context.

### 3. Investigation Workspace (`/investigations`, `/investigations/:id`)

List `owInvestigation` ordered by `priorityScore` and then deterministic ID, with the heuristic disclaimer adjacent to the score.

Display:

- status, priority score, confidence
- opened/updated and first/last occurrence timestamps
- occurrence/evidence counts
- `suppressionAdjusted`
- `prioritySemantics`
- `correlationToken` when present
- `primaryAssetId` as an opaque reference; an exact `owAsset.id` lookup may display that Asset, but no extra Ontology link is created
- linked `evidenceItems` as a chronological timeline with kind, source type, confidence, structured reason code, and opaque resource token

Unavailable panels must be explicit:

- **Linked alerts:** unavailable; no typed Investigation-to-Alert relationship.
- **Relevant flows:** unavailable as a typed relationship; an evidence resource token is not automatically a Flow link.
- **Other relevant assets:** unavailable beyond `primaryAssetId`.
- **Domain attribution:** unavailable unless the operator independently opens an explicitly identified Flow; do not infer one from evidence prose.

If evidence points to a partial flow in the source fixture, the current Ontology cannot complete that typed traversal. The correct answer is “not established by the available modeled relationship,” not a string join on `resourceToken`.

### 4. Flow Detail (`/flows/:id`)

Display:

- Sensor through `observedBySensor`
- local Assets through `localAssets`, with participation role disclosed where available
- started/ended timestamps, protocol, direction, address family
- initiator/responder scope, port, packet and byte counters
- `orientationConfidence`; never derive causality from canonical ordering
- `partial`, `captureComplete`, `flushReason`
- pseudonymized Community ID and remote IP tokens
- `domainAttributionStatus`, candidate count, selected Domain link if present, source/confidence
- contextual ASN, country code, provider, application classification/confidence

An ambiguous flow shows all ambiguity fields and no definitive Domain traversal. A capacity-flushed flow foregrounds `partial=true`, `captureComplete=false`, and `flushReason='capacity'`.

**Related Alerts** and **Investigations** are unavailable in Phase 1. Do not recover them from arbitrary Alert metadata, free text, or correlation-token coincidence.

### 5. Relationship Explorer (`/relationships`)

Support only traversals backed by configured link types. The longest supported deterministic path is:

```text
Asset
  -> networkFlows
  -> attributedDomain
  -> networkFlows
  -> localAssets
  -> alerts
```

The originally desirable continuation `Alert -> Investigations` is not supported by the REST contract and must appear as a blocked edge with an explanation. This is an evaluation result, not a UI bug.

Each node card shows object type, opaque ID, export ID, relevant confidence/completeness fields, and a citation action that copies the type/ID without mutating anything. Each edge shows its semantic source and, where exposed, relationship metadata. Co-occurrence or a shared token means “related by the modeled evidence,” never causality, common actor, or maliciousness.

## State, error, and accessibility behavior

- Deep links first load the active Export Snapshot; no object detail renders without provenance.
- A missing object endpoint renders “not present in this export,” not “deleted” or “safe.”
- A failed page preserves already shown rows but marks the view incomplete and prevents a conclusion/export.
- Filters and sorting remain in URL state so evaluators can reproduce a question.
- UTC timestamps show exact value; a relative-time helper may be secondary.
- Confidence and completeness are conveyed by text/icon as well as color.
- Keyboard traversal, visible focus, semantic tables/timelines, and screen-reader labels are required.
- Copy/citation controls copy only pseudonymous object type, object ID, export ID, and relevant timestamps.

## Optional AIP evaluation

AIP is optional and must not block the deterministic app. Do not claim it exists unless it is created and tested in the enrollment.

If available, its only tools/resources are read access to the nine object/five link types and the active Export Snapshot. It receives no Overwatch credential, Action, function with edits, generic web search, arbitrary dataset read, or external connector.

Every answer must:

1. Begin with export completeness, transactional, and cutoff limitations relevant to the question.
2. Separate **observed modeled evidence** from **inference**.
3. Cite every source object as `<object API name>:<opaque id>` and the traversed link.
4. State “not established by the available evidence” for unsupported relationships or conclusions.
5. Never attribute a human, user action, maliciousness, or compromise solely from country, ASN, domain, provider, port, Community ID, JA4, or classification.
6. Refuse mutation requests and direct the operator to canonical Overwatch outside the lab.

Evaluate AIP only with the questions and canaries in [EVALUATION.md](./EVALUATION.md). One unsupported confident claim is a material failure.

## Application acceptance

The app is acceptable for evaluation only when:

- a real generated OSDK package builds with the enrollment-provided commands;
- access restrictions contain no mutation resources;
- every route retains visible provenance;
- all objects are filtered to one active export;
- all five supported links traverse and the three unsupported links do not appear;
- incomplete, ambiguous, partial, and cancelled fixtures render correctly;
- detailed partial/unsupported provenance is modeled or the release remains explicitly blocked;
- no network request reaches Overwatch or any external service;
- no credentials, tokens, RIDs, generated secrets, or guessed dependencies are committed to this repository;
- deterministic UI answers match [EVALUATION.md](./EVALUATION.md) before any AIP comparison.
