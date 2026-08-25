# Legacy migration ledger

The original editable checkout referenced by the 0.3.1 prototype is missing. These decisions are therefore based on package metadata, not source review.

| Legacy area | Decision | Reason |
| --- | --- | --- |
| Go packet capture | Replace conceptually | No source is recoverable; Overwatch keeps capture in a separate Go sensor with explicit capability diagnostics. |
| Redis stream | Remove | No demonstrated broker boundary; bounded in-process queues plus a durable sensor spool are sufficient for alpha.1. |
| Python event consumer | Remove | Production ingestion, identity, flows, and detections now share typed Go contracts and transactions. |
| SQLAlchemy models | Replace | Explicit PostgreSQL migrations and parameterized pgx queries are the source of truth. |
| Postgres schema | Replace, never auto-destroy | The old schema is unavailable. Overwatch has a distinct migration ledger and refuses unknown migration states. |
| Typer CLI | Replace | One Go CLI owns operator workflows and stable JSON output. |
| ARP scanner | Replace | Discovery is scope-validated, cancellable, batched, and separates liveness from enrichment. |
| Nmap wrapper | Replace | Overwatch uses argument-vector execution, bounded target batches, deadlines, cancellation, and hardened XML parsing. |
| Pandas analytics | Archive as an idea | Python is optional research-only; deterministic detectors run in Go. |
| Device snapshot hashing | Replace | Identity uses evidence, confidence, stable observations, and reversible actions instead of opaque snapshot hashes. |
| Existing tests and deploy files | Unavailable | Nothing survived in the workspace or editable install. |

Overwatch includes an `overwatch migrate status` command. A future legacy importer must require a backup, default to dry-run, detect the old schema explicitly, produce conflict/import reports, and make destructive steps opt-in. No such importer can be honestly implemented without a recoverable old schema or fixture.
