-- Passive domain attribution and host-monitor coverage are additive evidence.
-- Neither table stores packet payloads, file contents, or process arguments.
CREATE TABLE domain_resolutions (
    id text PRIMARY KEY,
    sensor_id text NOT NULL REFERENCES sensors(id) ON DELETE CASCADE,
    address inet NOT NULL,
    domain text NOT NULL CHECK (length(domain) BETWEEN 1 AND 253),
    source text NOT NULL,
    confidence double precision NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    UNIQUE (sensor_id, address, domain, source),
    CHECK (last_seen >= first_seen)
);
CREATE INDEX domain_resolutions_address_time_idx
    ON domain_resolutions (sensor_id, address, last_seen DESC);

ALTER TABLE detections ADD COLUMN metadata jsonb NOT NULL DEFAULT '{}';
ALTER TABLE detections ADD CONSTRAINT detections_metadata_object_check
    CHECK (jsonb_typeof(metadata) = 'object');

ALTER TABLE sensors ADD COLUMN host_monitor_state text NOT NULL DEFAULT 'unknown'
    CHECK (host_monitor_state IN ('unknown', 'running', 'partial', 'unavailable', 'stopped'));
ALTER TABLE sensors ADD COLUMN last_host_scan timestamptz;
ALTER TABLE sensors ADD COLUMN host_processes_inspected integer NOT NULL DEFAULT 0
    CHECK (host_processes_inspected >= 0);
ALTER TABLE sensors ADD COLUMN host_files_inspected integer NOT NULL DEFAULT 0
    CHECK (host_files_inspected >= 0);
ALTER TABLE sensors ADD COLUMN host_memory_regions_inspected integer NOT NULL DEFAULT 0
    CHECK (host_memory_regions_inspected >= 0);
ALTER TABLE sensors ADD COLUMN host_coverage jsonb NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(host_coverage) = 'array');
