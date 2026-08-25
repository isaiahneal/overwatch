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
