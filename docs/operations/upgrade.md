# Upgrade guide

## Before any alpha upgrade

1. Stop the sensor so no new spool writes occur.
2. Stop the control plane cleanly.
3. Back up the PostgreSQL volume/database and `data/spool`.
4. Run the old binary's `version`, `--json doctor`, and `migrate status`; retain
   the output with the backup.
5. Prepare and validate a config accepted by the new release before invoking
   its CLI. Use loopback during the upgrade unless operator authentication is
   already initialized and the config names one explicit RFC1918 or ULA bind.
6. Build/install the new binaries, but do not start the new control plane. A
   server start automatically applies pending forward migrations.
7. Run `overwatch migrate status`, review every printed pending migration name,
   then run `overwatch migrate up` explicitly and inspect status again.
8. Start the control plane, verify `/readyz`, then start one sensor and watch
   spool depth/duplicate counters before the rest.

Only `overwatch migrate up` and `overwatch server run` are permitted to apply
pending migrations. Database-backed `auth` and `dataset` commands inspect the
ledger without changing it and refuse to run until the schema is current, with
instructions to review `migrate status` and run `migrate up`.

## Upgrade from 1.3.0 to 1.3.1

Version 1.3.1 does not change the database schema; migration 12 remains current.
Back up PostgreSQL and the sensor spool, build and install all v1.3.1 binaries,
restart the control plane and sensor, and verify the exact binary revision plus
`/readyz` before resuming normal operation.

An always-on macOS installation whose database still runs in Compose should
move PostgreSQL 18 to an independently supervised native service. Quiesce the
sensor and server, take and validate a custom-format logical dump, stop the
Compose container without deleting its named volume, restore into a clean
PostgreSQL 18 cluster, and validate migration status, core row counts, operator
authentication, and sensor replay before considering the move complete. Keep
the dump and stopped named volume through rollback acceptance. The detailed
macOS service boundary is documented in the installation guide.

## Upgrade from 1.2.0 to 1.3.0

Version 1.3 adds four forward-only migrations and moves the schema from level
8 to 12:

- `000009_migration_integrity_repair.sql` adds the missing timeline indexes and
  repairs only the two exact pre-release v1.2 ledger checksums after the
  migrator verifies their complete schema invariants.
- `000010_targeted_suppression_recomputation.sql` adds the evidence and
  scope-expression indexes used by candidate-only suppression maintenance.
- `000011_reenrichment_provenance.sql` records the remote endpoint used for
  mutable flow enrichment and distinguishes local-OUI vendor values from
  observed, operator, and legacy-unknown provenance.
- `000012_local_enrichment_activation_order.sql` adds a database-visible,
  monotonic activation order and stamps mutable flow, local-OUI, and managed-PSL
  context so an older control-plane or CLI process cannot replace newer local
  enrichment after a lock wait.

Before migration, stop the sensor and server and take a logical PostgreSQL
backup plus copies of the spool, configuration, TLS material, binaries, and
service definitions. Verify the backup is non-empty.

Before invoking any v1.3 command, prepare a v1.3-safe configuration. The new
binary validates configuration before command dispatch, including `version`
and `migrate`. A legacy wildcard, public, or link-local listener is therefore
rejected before migration status can run. The safest upgrade copy uses
`127.0.0.1:7842` with a matching `https://127.0.0.1:7842` public URL. A private
LAN bind is valid only when it is one explicit RFC1918 or ULA address and
operator authentication is both enabled and already initialized.

Install the new binaries without starting the control plane. `server run`
invokes the forward migrator during startup, so starting it before the backup
and pending-list review applies the migrations automatically. With the server
still stopped, use the new binary to inspect and apply the exact pending list:

```bash
overwatch migrate status
overwatch migrate up
overwatch migrate status
```

No other command silently crosses this boundary: database-backed `auth` and
`dataset` commands check status without mutation and fail with the two commands
above when any migration remains pending.

The text status prints every pending migration name. The final status must
report migration 12 with no pending entries. The migrator
now rejects unknown versions, historical gaps, renamed entries, and checksum
drift before applying anything; do not edit the ledger to bypass that failure.
An exact recognized legacy v1.2 state is repaired by migration 9, not by an
operator-authored update.

Keep the reviewed configuration in place for restart. A server may listen only on
loopback or one explicit RFC1918/ULA address; wildcard, public, and link-local
addresses are rejected. A private-LAN bind still requires initialized operator
authentication. Build the live sensor separately and retain the post-build
system-libpcap linkage check.

After `/readyz` succeeds, start one sensor and verify its declared placement,
physical interface, capture state, drops, durable spool, and delivery time.
Existing one-shot `--suricata` imports remain valid. A managed EVE service must
opt into `--suricata-follow` and use rename-plus-reopen rotation; physically
exercise one rotation before relying on it.

ASN, OUI, managed PSL, and cloud files are now content-checked every 30 seconds
and activated as one atomic generation. A restart is not required. Historical
updates are deliberate and bounded:

```bash
overwatch dataset re-enrich --limit 500
# Repeat with the exact printed cursor until the command reports completion.
```

The cursor binds all pages to fixed row bounds and the active dataset digest; a
dataset replacement between invocations is rejected and requires a fresh run.
Only OUI vendors with explicit local-OUI provenance are mutable. Legacy unknown
vendor values and occurrence-time detections are preserved.

Dataset activation is also serialized through PostgreSQL across control-plane
and CLI processes. The same configured content digest reuses the current
activation order, including after a process restart; different content advances
the order. A process still holding an older snapshot continues to persist the
ordinary observation, but it cannot overwrite newer flow ASN/cloud context,
local-OUI vendor context, managed-PSL attribution fields, or their canonical
search terms. Deliberately activating earlier bytes later is a new rollback
activation and therefore advances the order and wins. This ordering does not
rewrite historical detections or claim that a dataset was active at occurrence
time; use the explicit bounded command above when retained mutable context
should be recomputed.

Rollback requires stopping 1.3 and restoring the complete pre-upgrade database
and matching files into a clean installation. There are no down migrations.

## Upgrade from 1.1.0 to 1.2.0

Version 1.2 adds migrations `000006_home_lab_intelligence.sql`,
`000007_operator_security.sql`, and
`000008_search_and_quarantine_hardening.sql`; migration level moves from 5 to
8. They are forward-only. Existing observations, flows, alerts, scan history,
and sensor event contracts remain readable/ingestible. New flow completeness,
sensor coverage, asset-role, and scanner-backend columns receive conservative
defaults for historical rows rather than rewriting their evidence.

Migration 8 deliberately replaces any legacy rejected-event body with a
diagnostic byte count. Rejected bodies could contain the exact payload or
credential fields the metadata-only boundary prohibits, so they are not
preserved. The diagnostic rows themselves, including their reason and time,
remain intact; configured time retention handles later deletion. The migration
also refreshes search entries for existing assets, flows, and alerts.

If the 1.1 configuration binds `0.0.0.0` or another non-loopback address, first
make an upgrade copy that binds `127.0.0.1:7842` and uses the matching loopback
`public_base_url`. The 1.2 binary validates configuration before every command,
including migration and auth commands, so an unauthenticated wildcard config
will fail before it can initialize the password.

Take a logical backup as well as a volume snapshot before applying the
migration. For the Compose development database:

```bash
docker compose -f deploy/compose/compose.yaml exec -T postgres \
  pg_dump -U overwatch -d overwatch -Fc > overwatch-before-1.2.dump
overwatch migrate status
overwatch migrate up
overwatch migrate status
```

Store `overwatch-before-1.2.dump` away from the database volume and verify it is
non-empty. Use the correct database/user for a non-Compose installation. To
roll back the release, stop the 1.2 server and sensors and restore the complete
pre-upgrade backup into a clean PostgreSQL database. There are deliberately no
down migrations and no supported workflow that drops only the new tables.

Before enabling LAN access, initialize the operator credential locally:

```bash
overwatch auth set-password
overwatch auth status
```

Then enable `authentication.operator_enabled`, choose an explicit LAN listen
address, and update the HTTPS public URL together. Existing 1.1 wildcard
configurations with operator auth disabled are rejected; this is the intended
safe failure. Keep loopback during the upgrade if remote browser acceptance is
not yet ready.

Add `sensor.coverage_mode` to explicit configuration. `host-local` is the
honest choice for an ordinary endpoint sensor; use `gateway`, `bridge`, or
`mirror-port` only when the sensor is actually placed there. Import desired
local datasets, then restart the control plane to load changed ASN, OUI, and
cloud files. The optional managed PSL file is validated but is not hot-loaded
in 1.2.

Migrations are checksum-protected and forward-only in Overwatch. The foundational
`000001` migration is documented as irreversible because dropping the new model
would destroy data. Restore the backup to roll back; do not edit an applied SQL
file or remove a migration ledger row.

## Legacy data

The repository presented to Overwatch contained no recoverable application source
or database, so no speculative importer was created. See the
[legacy ledger](../rebuild/legacy-migration.md). If a historic database appears,
keep it read-only, obtain a logical backup, identify its exact schema/version,
and build a dry-run/idempotent importer against a copy. Never point Overwatch
migrations at an unknown legacy database.

## Configuration

`config_version: 1` is strict: unknown keys are errors. Additive defaults are
loaded before YAML so omitted safe fields acquire the current default. A future
incompatible config requires an explicit version and migration utility rather
than guessing at renamed secrets or scopes.

## PostgreSQL 18 volume layout

Compose mounts `/var/lib/postgresql`, as required by the PostgreSQL 18 image
layout. Do not reuse an old PostgreSQL 16 data directory directly. Perform a
supported `pg_dump`/restore or `pg_upgrade` procedure into a new PostgreSQL 18
volume and verify extensions/types before changing the application URL.
