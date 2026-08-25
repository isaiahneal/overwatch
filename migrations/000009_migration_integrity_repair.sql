-- Repair the two pre-release v1.2 migration-ledger variants without rewriting
-- immutable migration files. The Go migrator accepts these hashes only after
-- verifying that the corresponding legacy schema was actually installed.
CREATE INDEX IF NOT EXISTS detections_asset_time_idx
    ON detections (asset_id, last_occurrence DESC, id DESC)
    WHERE asset_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS scan_differences_asset_time_idx
    ON scan_differences (asset_id, observed_at DESC, id DESC)
    WHERE asset_id IS NOT NULL;

UPDATE schema_migrations
SET checksum = 'f64d487efffc2c44791d578650f8c93c90b36b7dd250c5e12212ed0344358f27'
WHERE version = 6
  AND name = '000006_home_lab_intelligence.sql'
  AND checksum = '8551e43e1cfb2507570fe2cbeb2a54c5bb1efce8bd4f42932d401f584d537aca';

UPDATE schema_migrations
SET checksum = '554e07a1482d1292421c67b06ec9aaefc953a7f3c4f1da3cfed1d7bf8a6eda57'
WHERE version = 7
  AND name = '000007_operator_security.sql'
  AND checksum = '75b7261b5bec77c9eb78244f20b0d57fe806b68da9f8c6eecb2a0eddc6c40f52';
