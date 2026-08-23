CREATE TABLE IF NOT EXISTS schema_migrations (
    version bigint PRIMARY KEY,
    name text NOT NULL,
    checksum text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sensors (
    id text PRIMARY KEY,
    name text NOT NULL,
    version text NOT NULL DEFAULT '',
    host text NOT NULL DEFAULT '',
    capture_state text NOT NULL DEFAULT 'unknown' CHECK (capture_state IN ('unknown', 'ready', 'running', 'degraded', 'stopped', 'unavailable')),
    last_heartbeat timestamptz,
    packet_rate double precision NOT NULL DEFAULT 0 CHECK (packet_rate >= 0),
    packet_drops bigint NOT NULL DEFAULT 0 CHECK (packet_drops >= 0),
    spool_bytes bigint NOT NULL DEFAULT 0 CHECK (spool_bytes >= 0),
    clock_drift_ms bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sensor_enrollments (
    id text PRIMARY KEY,
    sensor_id text REFERENCES sensors(id) ON DELETE CASCADE,
    token_hash text NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (expires_at > created_at)
);

CREATE TABLE networks (
    id text PRIMARY KEY,
    name text NOT NULL,
    cidr cidr NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (cidr)
);

CREATE TABLE authorized_scopes (
    id text PRIMARY KEY,
    network_id text REFERENCES networks(id) ON DELETE CASCADE,
    cidr cidr NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    public_scope boolean NOT NULL DEFAULT false,
    acknowledgement text,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (cidr)
);

CREATE TABLE assets (
    id text PRIMARY KEY,
    display_name text NOT NULL,
    user_label text,
    device_type text NOT NULL DEFAULT 'unknown',
    vendor text,
    identity_confidence double precision NOT NULL CHECK (identity_confidence >= 0 AND identity_confidence <= 1),
    confidence_reason text NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    tags text[] NOT NULL DEFAULT '{}',
    version bigint NOT NULL DEFAULT 1,
    merged_into_asset_id text REFERENCES assets(id),
    CHECK (last_seen >= first_seen)
);
CREATE INDEX assets_last_seen_idx ON assets (last_seen DESC, id);
CREATE INDEX assets_tags_idx ON assets USING gin (tags);

CREATE TABLE asset_interfaces (
    id text PRIMARY KEY,
    asset_id text NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    sensor_id text NOT NULL REFERENCES sensors(id) ON DELETE RESTRICT,
    interface_name text NOT NULL DEFAULT '',
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    UNIQUE (asset_id, sensor_id, interface_name)
);

CREATE TABLE mac_addresses (
    id text PRIMARY KEY,
    asset_id text NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    sensor_id text NOT NULL REFERENCES sensors(id) ON DELETE RESTRICT,
    address macaddr NOT NULL,
    randomized boolean NOT NULL DEFAULT false,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    confidence double precision NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    UNIQUE (sensor_id, address)
);
CREATE INDEX mac_addresses_asset_idx ON mac_addresses (asset_id);

CREATE TABLE ip_address_observations (
    id text PRIMARY KEY,
    asset_id text NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    sensor_id text NOT NULL REFERENCES sensors(id) ON DELETE RESTRICT,
    address inet NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    confidence double precision NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    current boolean NOT NULL DEFAULT true,
    UNIQUE (asset_id, sensor_id, address)
);
CREATE INDEX ip_observations_address_idx ON ip_address_observations (sensor_id, address) WHERE current;

CREATE TABLE hostnames (
    id text PRIMARY KEY,
    asset_id text NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    name text NOT NULL CHECK (length(name) <= 253),
    source text NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    confidence double precision NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    UNIQUE (asset_id, name, source)
);

CREATE TABLE observations (
    event_id text PRIMARY KEY,
    idempotency_key text NOT NULL UNIQUE,
    schema_version integer NOT NULL CHECK (schema_version > 0),
    sensor_id text NOT NULL REFERENCES sensors(id) ON DELETE RESTRICT,
    asset_id text REFERENCES assets(id) ON DELETE SET NULL,
    kind text NOT NULL,
    observed_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    interface_name text NOT NULL DEFAULT '',
    vlan integer NOT NULL DEFAULT 0 CHECK (vlan >= 0 AND vlan <= 4095),
    ip_version integer NOT NULL DEFAULT 0 CHECK (ip_version IN (0, 4, 6)),
    transport text NOT NULL DEFAULT '',
    source_mac macaddr,
    destination_mac macaddr,
    source_ip inet,
    destination_ip inet,
    source_port integer CHECK (source_port BETWEEN 0 AND 65535),
    destination_port integer CHECK (destination_port BETWEEN 0 AND 65535),
    packets bigint NOT NULL DEFAULT 0 CHECK (packets >= 0),
    bytes bigint NOT NULL DEFAULT 0 CHECK (bytes >= 0),
    direction text NOT NULL DEFAULT 'unknown',
    observation_source text NOT NULL,
    evidence jsonb NOT NULL,
    metadata jsonb NOT NULL DEFAULT '{}',
    CHECK (jsonb_typeof(evidence) = 'array'),
    CHECK (jsonb_typeof(metadata) = 'object')
);
CREATE INDEX observations_asset_time_idx ON observations (asset_id, observed_at DESC);
CREATE INDEX observations_sensor_time_idx ON observations (sensor_id, observed_at DESC);

CREATE TABLE flows (
    id text PRIMARY KEY,
    flow_key text NOT NULL UNIQUE,
    sensor_id text NOT NULL REFERENCES sensors(id) ON DELETE RESTRICT,
    address_family integer NOT NULL CHECK (address_family IN (4, 6)),
    protocol text NOT NULL,
    source_ip inet NOT NULL,
    source_port integer NOT NULL CHECK (source_port BETWEEN 0 AND 65535),
    destination_ip inet NOT NULL,
    destination_port integer NOT NULL CHECK (destination_port BETWEEN 0 AND 65535),
    vlan integer NOT NULL DEFAULT 0 CHECK (vlan BETWEEN 0 AND 4095),
    direction text NOT NULL,
    packets_forward bigint NOT NULL DEFAULT 0 CHECK (packets_forward >= 0),
    packets_reverse bigint NOT NULL DEFAULT 0 CHECK (packets_reverse >= 0),
    bytes_forward bigint NOT NULL DEFAULT 0 CHECK (bytes_forward >= 0),
    bytes_reverse bigint NOT NULL DEFAULT 0 CHECK (bytes_reverse >= 0),
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    tcp_flags integer NOT NULL DEFAULT 0,
    close_reason text,
    CHECK (last_seen >= first_seen)
);
CREATE INDEX flows_last_seen_idx ON flows (last_seen DESC, id);
CREATE INDEX flows_source_idx ON flows (source_ip, last_seen DESC);
CREATE INDEX flows_destination_idx ON flows (destination_ip, last_seen DESC);

CREATE TABLE services (
    id text PRIMARY KEY,
    asset_id text NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    protocol text NOT NULL,
    port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    name text NOT NULL,
    product text NOT NULL DEFAULT '',
    version text NOT NULL DEFAULT '',
    extra_info text NOT NULL DEFAULT '',
    confidence integer NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 100),
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    active boolean NOT NULL DEFAULT true,
    UNIQUE (asset_id, protocol, port)
);
CREATE INDEX services_asset_active_idx ON services (asset_id, active);

CREATE TABLE service_observations (
    id text PRIMARY KEY,
    service_id text NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    event_id text NOT NULL REFERENCES observations(event_id) ON DELETE CASCADE,
    observed_at timestamptz NOT NULL,
    fingerprint jsonb NOT NULL DEFAULT '{}',
    UNIQUE (service_id, event_id)
);

CREATE TABLE os_fingerprints (
    id text PRIMARY KEY,
    asset_id text NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    source text NOT NULL,
    fingerprint text NOT NULL,
    confidence integer NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL
);

CREATE TABLE protocol_observations (
    id text PRIMARY KEY,
    asset_id text REFERENCES assets(id) ON DELETE SET NULL,
    event_id text REFERENCES observations(event_id) ON DELETE CASCADE,
    protocol text NOT NULL,
    metadata jsonb NOT NULL,
    observed_at timestamptz NOT NULL
);

CREATE TABLE dns_observations (
    id text PRIMARY KEY,
    asset_id text REFERENCES assets(id) ON DELETE SET NULL,
    event_id text REFERENCES observations(event_id) ON DELETE CASCADE,
    query_name text NOT NULL,
    query_type text NOT NULL,
    response_code text,
    observed_at timestamptz NOT NULL
);

CREATE TABLE rules (
    id text PRIMARY KEY,
    title text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    severity text NOT NULL,
    config jsonb NOT NULL DEFAULT '{}',
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE baselines (
    id text PRIMARY KEY,
    asset_id text REFERENCES assets(id) ON DELETE CASCADE,
    metric text NOT NULL,
    window_start timestamptz NOT NULL,
    window_end timestamptz NOT NULL,
    state jsonb NOT NULL,
    UNIQUE (asset_id, metric, window_start)
);

CREATE TABLE detections (
    id text PRIMARY KEY,
    rule_id text NOT NULL,
    asset_id text REFERENCES assets(id) ON DELETE SET NULL,
    flow_id text REFERENCES flows(id) ON DELETE SET NULL,
    title text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    confidence double precision NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    why text NOT NULL,
    recommendation text NOT NULL,
    evidence jsonb NOT NULL,
    dedup_key text NOT NULL UNIQUE,
    first_occurrence timestamptz NOT NULL,
    last_occurrence timestamptz NOT NULL,
    occurrence_count integer NOT NULL DEFAULT 1 CHECK (occurrence_count > 0)
);

CREATE TABLE alerts (
    id text PRIMARY KEY,
    detection_id text NOT NULL UNIQUE REFERENCES detections(id) ON DELETE CASCADE,
    status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved', 'suppressed')),
    assignee text,
    suppression_reason text,
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX alerts_status_updated_idx ON alerts (status, updated_at DESC, id);

CREATE TABLE alert_state_transitions (
    id text PRIMARY KEY,
    alert_id text NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    from_status text,
    to_status text NOT NULL,
    actor text NOT NULL,
    reason text,
    occurred_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE scan_runs (
    id text PRIMARY KEY,
    sensor_id text NOT NULL REFERENCES sensors(id) ON DELETE RESTRICT,
    initiator text NOT NULL,
    profile text NOT NULL,
    authorized_scope cidr NOT NULL,
    actual_targets jsonb NOT NULL DEFAULT '[]',
    exclusions jsonb NOT NULL DEFAULT '[]',
    status text NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
    cancellation_reason text,
    nmap_version text,
    effective_options jsonb NOT NULL DEFAULT '{}',
    batch_count integer NOT NULL DEFAULT 0 CHECK (batch_count >= 0),
    target_count integer NOT NULL DEFAULT 0 CHECK (target_count >= 0),
    discovered_assets integer NOT NULL DEFAULT 0 CHECK (discovered_assets >= 0),
    warnings jsonb NOT NULL DEFAULT '[]',
    errors jsonb NOT NULL DEFAULT '[]',
    resource_stats jsonb NOT NULL DEFAULT '{}',
    started_at timestamptz NOT NULL,
    finished_at timestamptz
);
CREATE INDEX scan_runs_started_idx ON scan_runs (started_at DESC, id);

CREATE TABLE scan_batches (
    id text PRIMARY KEY,
    scan_id text NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    batch_number integer NOT NULL CHECK (batch_number >= 0),
    targets jsonb NOT NULL,
    status text NOT NULL,
    exit_status integer,
    stderr text NOT NULL DEFAULT '',
    runtime_ms bigint,
    warnings jsonb NOT NULL DEFAULT '[]',
    started_at timestamptz,
    finished_at timestamptz,
    UNIQUE (scan_id, batch_number)
);

CREATE TABLE scan_findings (
    id text PRIMARY KEY,
    scan_id text NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    batch_id text REFERENCES scan_batches(id) ON DELETE CASCADE,
    asset_id text REFERENCES assets(id) ON DELETE SET NULL,
    finding_type text NOT NULL,
    address inet,
    details jsonb NOT NULL,
    observed_at timestamptz NOT NULL
);

CREATE TABLE identity_candidates (
    id text PRIMARY KEY,
    source_asset_id text NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    candidate_asset_id text NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    confidence double precision NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    explanation text NOT NULL,
    status text NOT NULL DEFAULT 'suggested',
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (source_asset_id <> candidate_asset_id)
);

CREATE TABLE identity_actions (
    id text PRIMARY KEY,
    action text NOT NULL CHECK (action IN ('merge', 'split', 'undo_merge')),
    source_asset_id text NOT NULL,
    target_asset_id text,
    actor text NOT NULL,
    reason text NOT NULL,
    reversible_data jsonb NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_events (
    id text PRIMARY KEY,
    actor text NOT NULL,
    action text NOT NULL,
    resource_type text NOT NULL,
    resource_id text,
    request_id text,
    details jsonb NOT NULL DEFAULT '{}',
    occurred_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_events_occurred_idx ON audit_events (occurred_at DESC, id);

CREATE TABLE ingestion_failures (
    id text PRIMARY KEY,
    sensor_id text,
    event_id text,
    reason text NOT NULL,
    raw_event jsonb,
    quarantined_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE retention_jobs (
    id text PRIMARY KEY,
    status text NOT NULL,
    started_at timestamptz NOT NULL,
    finished_at timestamptz,
    deleted_counts jsonb NOT NULL DEFAULT '{}',
    error text
);

INSERT INTO rules (id, title, severity) VALUES
    ('asset.new', 'New asset observed', 'informational'),
    ('service.new', 'New listening service', 'low'),
    ('identity.ip_conflict', 'IP address conflict', 'high'),
    ('sensor.packet_drops', 'Sensor packet-drop degradation', 'medium')
ON CONFLICT (id) DO NOTHING;
