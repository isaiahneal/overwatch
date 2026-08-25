# Upgrade guide

## Before any alpha upgrade

1. Stop the sensor so no new spool writes occur.
2. Stop the control plane cleanly.
3. Back up the PostgreSQL volume/database and `data/spool`.
4. Run the old binary's `version`, `--json doctor`, and `migrate status`; retain
   the output with the backup.
5. Build/install the new binaries and validate the new config separately.
6. Run `overwatch migrate status`, review pending migration names, then run
   `overwatch migrate up` explicitly.
7. Start the control plane, verify `/readyz`, then start one sensor and watch
   spool depth/duplicate counters before the rest.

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
