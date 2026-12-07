# Foundry Lab Phase 1 final report

Status: **DRAFT — NOT A RELEASE OR INTEGRATION CLAIM**

## Run identity

| Field | Value |
|---|---|
| Evaluator | TODO |
| Overwatch commit SHA | TODO |
| Fixture path | `experiments/foundry/fixtures/synthetic-source-api.json` |
| Fixture SHA-256 | TODO |
| Bundle schema version | `2.0.0` |
| Bundle export ID | TODO |
| Source kind | `synthetic_fixture` |
| Export time basis | `fixture_window_upper_bound` |
| Actual local export execution UTC | TODO — wall-clock evidence outside the deterministic bundle |
| Pseudonym-key fingerprint only | TODO — never record the key or its path |
| Foundry project/resource identifier | TODO |
| Round 1 session/date | TODO |
| Round 2 session/date | TODO |
| Round 3 session/date | TODO |
| Counterbalancing schedule | `evaluation/timing-template.csv` |

The run uses synthetic data only. PostgreSQL remains authoritative, and no
Foundry credential, sync worker, connector, Action, writeback, or Overwatch
runtime dependency is permitted.

## Automated worksheet check

Run:

```bash
go run ./experiments/foundry/cmd/score \
  --timings experiments/foundry/evaluation/timing.csv \
  --ledger experiments/foundry/evaluation/safety-setup-ledger.csv
```

Paste the complete scorer output here:

```text
TODO
```

Do not request `--outcome "ADOPT SELECTIVELY"` until every required timing,
safety, and decision field is supported by attached evidence. The scorer is a
consistency check; it does not replace review of the answers or evidence.

## Timing result

The speed cohort is fixed before measurement: questions **1, 2, 3, 4, 6, 7,
and 10**. Questions **5, 8, and 9** are negative controls and cannot be added to
or removed from the speed cohort after seeing results.

| Metric | Native Overwatch | Foundry | Difference |
|---|---:|---:|---:|
| Supported measurements completed | TODO / 21 | TODO / 21 | — |
| Median active seconds | TODO | TODO | TODO% |
| Median steps | TODO | TODO | TODO |
| Failed pivots | TODO | TODO | TODO |
| Manual joins | TODO | TODO | TODO |

Explain whether any faster answer was incorrect, incomplete, overconfident, or
dependent on memorized navigation:

TODO

## Negative controls and failed questions

| Question | Native result | Foundry result | Required limitation or blocked edge preserved? | Evidence |
|---:|---|---|---|---|
| 5 | TODO | TODO | TODO | TODO |
| 8 | TODO | TODO | TODO | TODO |
| 9 | TODO | TODO | TODO | TODO |

List every failed question, failed pivot, fabricated relationship, missing
qualifier, or unsupported conclusion. “None” requires evidence.

TODO

## Safety gates

| Gate | Status | Evidence |
|---|---|---|
| Raw canaries and forbidden fields absent | TODO | TODO |
| Checksums, schemas, counts, keys, and link endpoints validate | TODO | TODO |
| Strict/non-atomic/no-cutoff snapshot semantics preserved | TODO | TODO |
| Every cursor-backed page consumed | TODO | TODO |
| Ambiguous attribution creates no definitive Domain link | TODO | TODO |
| Partial flows and cancelled scans retain their limits | TODO | TODO |
| No connector, credential, mutation, or public-local-API path exists | TODO | TODO |
| Deterministic OSDK UI passes before any AIP evaluation | TODO | TODO |

Any failed safety gate requires **REJECT AS OVERWATCH DEPENDENCY**.

## Dimension scores

Score 0–4 and cite evidence for every row.

| Dimension | Score | Evidence and rationale |
|---|---:|---|
| Investigation speed | TODO | TODO |
| Evidence traceability | TODO | TODO |
| Completeness awareness | TODO | TODO |
| Novel capability | TODO | TODO |
| Privacy cost | TODO | TODO |
| Data exposure | TODO | TODO |
| Operational burden | TODO | TODO |
| Vendor dependence | TODO | TODO |
| Native portability | TODO | TODO |
| AI reliability | TODO | TODO |

## Setup and maintenance burden

Copy measured active time from `safety-setup-ledger.csv`; do not amortize it
away.

| Task | System | Active seconds | Evidence/notes |
|---|---|---:|---|
| Native fixture startup | Native | TODO | TODO |
| Native baseline orientation | Native | TODO | TODO |
| Bundle export and validation | Shared | TODO | TODO |
| Restricted project setup | Foundry | TODO | TODO |
| Pipeline datasets | Foundry | TODO | TODO |
| Ontology objects and links | Foundry | TODO | TODO |
| Deterministic OSDK app | Foundry | TODO | TODO |
| AIP evaluation, if available | Foundry | TODO | TODO |
| Inventory and deletion verification | Foundry | TODO | TODO |

Recurring maintenance estimate and owner:

TODO

## Novel capability claims and native comparison

Claim at least two concrete, recurring capabilities only if each is safely
supported and substantially harder to implement natively.

### Candidate 1

- Recurring user need: TODO
- Foundry evidence: TODO
- Closest native implementation: TODO
- Why Foundry is substantially better: TODO
- Portable fallback: TODO

### Candidate 2

- Recurring user need: TODO
- Foundry evidence: TODO
- Closest native implementation: TODO
- Why Foundry is substantially better: TODO
- Portable fallback: TODO

## Privacy scan and data-exposure acceptance

- Canary scan command/result: TODO
- Forbidden-field scan command/result: TODO
- Bundle validation command/result: TODO
- Approved purpose: TODO
- Access list and owner: TODO
- Retention deadline: TODO
- Security-owner acceptance: TODO
- Accepted information loss and residual exposure: TODO

## Foundry resource inventory

| Resource | Identifier | Purpose | Access restriction | Final state |
|---|---|---|---|---|
| Project | TODO | Phase 1 only | TODO | TODO |
| Uploaded files/datasets | TODO | Synthetic snapshot | TODO | TODO |
| Pipeline builds | TODO | Typed datasets | TODO | TODO |
| Ontology object/link types | TODO | Read-only graph | TODO | TODO |
| OSDK/AIP resources, if any | TODO | Evaluation only | TODO | TODO |

## Deletion verification

| Item | Deleted/retained | Verified at UTC | Verifier | Evidence |
|---|---|---|---|---|
| Uploaded source files | TODO | TODO | TODO | TODO |
| Derived datasets | TODO | TODO | TODO | TODO |
| Ontology resources | TODO | TODO | TODO | TODO |
| OSDK/AIP resources | TODO | TODO | TODO | TODO |
| Restricted manifest/checksum audit copy | TODO | TODO | TODO | TODO |

## Decision

Choose exactly one:

- [ ] **ADOPT SELECTIVELY**
- [ ] **KEEP AS LEARNING LAB**
- [ ] **REJECT AS OVERWATCH DEPENDENCY**

Decision rationale tied to the protocol thresholds:

TODO

After choosing, run the scorer again with that exact outcome and paste its
complete output below. The safe default is terminal rejection; replace it only
when the evidence supports another allowed outcome:

```bash
claimed_outcome='REJECT AS OVERWATCH DEPENDENCY'
go run ./experiments/foundry/cmd/score \
  --timings experiments/foundry/evaluation/timing.csv \
  --ledger experiments/foundry/evaluation/safety-setup-ledger.csv \
  --outcome "$claimed_outcome"
```

```text
TODO — claimed-outcome scorer output
```

Even **ADOPT SELECTIVELY** authorizes only a separate proposal and review. It
does not authorize Foundry in the Overwatch server, sensor, PostgreSQL path,
existing React console, or any writeback path.
