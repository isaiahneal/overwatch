-- Advertising identifiers are accepted only as one-way SHA-256 values from a
-- privacy-aware upstream adapter. Raw IDFA/GAID/AAID values and payloads remain
-- outside Overwatch's event contract.
CREATE TABLE advertising_identifier_sightings (
    id text PRIMARY KEY,
    identifier_hash text NOT NULL CHECK (identifier_hash ~ '^sha256:[0-9a-f]{64}$'),
    kind text NOT NULL CHECK (kind IN ('idfa', 'gaid', 'aaid', 'advertising-id')),
    sensor_id text NOT NULL REFERENCES sensors(id) ON DELETE CASCADE,
    asset_id text REFERENCES assets(id) ON DELETE SET NULL,
    source_address inet NOT NULL,
    remote_domain text NOT NULL DEFAULT '' CHECK (length(remote_domain) <= 253),
    source text NOT NULL CHECK (length(source) BETWEEN 1 AND 128),
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    occurrence_count bigint NOT NULL DEFAULT 1 CHECK (occurrence_count > 0),
    UNIQUE (identifier_hash, sensor_id, source_address, remote_domain),
    CHECK (last_seen >= first_seen)
);
CREATE INDEX advertising_identifier_sightings_hash_time_idx
    ON advertising_identifier_sightings (identifier_hash, last_seen DESC);
CREATE INDEX advertising_identifier_sightings_asset_time_idx
    ON advertising_identifier_sightings (asset_id, last_seen DESC);
