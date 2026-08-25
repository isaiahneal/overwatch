-- Overwatch v1.2.0 adds local, evidence-backed intelligence while preserving
-- the existing modular monolith and all v1.1 history. No packet payloads or
-- unbounded source records are represented by this schema.

ALTER TABLE sensors ADD COLUMN coverage_mode text NOT NULL DEFAULT 'unknown'
    CHECK (coverage_mode IN ('host-local','gateway','bridge','mirror-port','pcap-replay','adapter-import','unknown'));
ALTER TABLE sensors ADD COLUMN capabilities text[] NOT NULL DEFAULT '{}';
ALTER TABLE sensors ADD COLUMN flow_table_entries integer NOT NULL DEFAULT 0 CHECK (flow_table_entries >= 0);
ALTER TABLE sensors ADD COLUMN flow_table_capacity integer NOT NULL DEFAULT 0 CHECK (flow_table_capacity >= 0);
ALTER TABLE sensors ADD COLUMN capacity_flow_flushes bigint NOT NULL DEFAULT 0 CHECK (capacity_flow_flushes >= 0);
ALTER TABLE sensors ADD COLUMN decode_failures bigint NOT NULL DEFAULT 0 CHECK (decode_failures >= 0);
ALTER TABLE sensors ADD COLUMN event_queue_entries integer NOT NULL DEFAULT 0 CHECK (event_queue_entries >= 0);
ALTER TABLE sensors ADD COLUMN event_queue_capacity integer NOT NULL DEFAULT 0 CHECK (event_queue_capacity >= 0);
ALTER TABLE sensors ADD COLUMN spool_capacity_bytes bigint NOT NULL DEFAULT 0 CHECK (spool_capacity_bytes >= 0);
ALTER TABLE sensors ADD COLUMN spool_rejected_events bigint NOT NULL DEFAULT 0 CHECK (spool_rejected_events >= 0);
ALTER TABLE sensors ADD COLUMN last_successful_delivery timestamptz;
ALTER TABLE sensors ADD COLUMN capture_ingestion_lag_ms bigint NOT NULL DEFAULT 0 CHECK (capture_ingestion_lag_ms >= 0);

ALTER TABLE observations ADD COLUMN community_id text CHECK (community_id IS NULL OR length(community_id) <= 192);
CREATE INDEX observations_community_time_idx ON observations (community_id, observed_at DESC) WHERE community_id IS NOT NULL;

ALTER TABLE flows ADD COLUMN community_id text CHECK (community_id IS NULL OR length(community_id) <= 192);
ALTER TABLE flows ADD COLUMN partial boolean NOT NULL DEFAULT false;
ALTER TABLE flows ADD COLUMN capture_complete boolean NOT NULL DEFAULT true;
ALTER TABLE flows ADD COLUMN flush_reason text NOT NULL DEFAULT ''
    CHECK (flush_reason IN ('','idle-timeout','active-timeout','capacity','shutdown','manual'));
CREATE INDEX flows_community_time_idx ON flows (community_id, last_seen DESC) WHERE community_id IS NOT NULL;

CREATE TABLE suricata_evidence (
    id text PRIMARY KEY,
    event_id text NOT NULL UNIQUE REFERENCES observations(event_id) ON DELETE CASCADE,
    sensor_id text NOT NULL REFERENCES sensors(id) ON DELETE RESTRICT,
    event_type text NOT NULL CHECK (event_type IN ('alert','flow','dns','tls','quic','anomaly','stats','dhcp','fileinfo')),
    native_flow_id text NOT NULL DEFAULT '' CHECK (length(native_flow_id) <= 64),
    community_id text NOT NULL DEFAULT '' CHECK (length(community_id) <= 192),
    signature_id bigint,
    signature_revision integer,
    signature_text text NOT NULL DEFAULT '' CHECK (length(signature_text) <= 1024),
    category text NOT NULL DEFAULT '' CHECK (length(category) <= 256),
    severity integer CHECK (severity BETWEEN 0 AND 255),
    action text NOT NULL DEFAULT '' CHECK (length(action) <= 64),
    source_ip inet,
    source_port integer CHECK (source_port BETWEEN 0 AND 65535),
    destination_ip inet,
    destination_port integer CHECK (destination_port BETWEEN 0 AND 65535),
    protocol text NOT NULL DEFAULT '' CHECK (length(protocol) <= 32),
    metadata jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(metadata) = 'object'),
    observed_at timestamptz NOT NULL
);
CREATE INDEX suricata_evidence_signature_time_idx ON suricata_evidence (signature_id, observed_at DESC) WHERE signature_id IS NOT NULL;
CREATE INDEX suricata_evidence_community_time_idx ON suricata_evidence (community_id, observed_at DESC) WHERE community_id <> '';

CREATE TABLE ja4_observations (
    id text PRIMARY KEY,
    ja4 text NOT NULL CHECK (length(ja4) BETWEEN 8 AND 192),
    asset_id text REFERENCES assets(id) ON DELETE SET NULL,
    sensor_id text NOT NULL REFERENCES sensors(id) ON DELETE RESTRICT,
    source_ip inet,
    destination_ip inet,
    destination_domain text NOT NULL DEFAULT '' CHECK (length(destination_domain) <= 253),
    destination_asn bigint CHECK (destination_asn IS NULL OR destination_asn >= 0),
    evidence_source text NOT NULL CHECK (length(evidence_source) BETWEEN 1 AND 128),
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    occurrence_count bigint NOT NULL DEFAULT 1 CHECK (occurrence_count > 0),
    UNIQUE NULLS NOT DISTINCT (ja4, sensor_id, asset_id, source_ip, destination_ip, destination_domain),
    CHECK (last_seen >= first_seen)
);
CREATE INDEX ja4_asset_time_idx ON ja4_observations (asset_id, last_seen DESC);
CREATE INDEX ja4_value_time_idx ON ja4_observations (ja4, last_seen DESC);

CREATE TABLE enrichment_datasets (
    name text PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 128),
    dataset_type text NOT NULL CHECK (length(dataset_type) BETWEEN 1 AND 64),
    source text NOT NULL CHECK (length(source) BETWEEN 1 AND 1024),
    local_path text NOT NULL CHECK (length(local_path) BETWEEN 1 AND 4096),
    format text NOT NULL CHECK (length(format) BETWEEN 1 AND 64),
    version text NOT NULL DEFAULT '' CHECK (length(version) <= 256),
    checksum text NOT NULL DEFAULT '' CHECK (length(checksum) <= 128),
    downloaded_at timestamptz,
    imported_at timestamptz,
    last_validated_at timestamptz,
    last_update_attempt timestamptz,
    last_error text NOT NULL DEFAULT '' CHECK (length(last_error) <= 2048),
    expires_at timestamptz,
    record_count bigint CHECK (record_count IS NULL OR record_count >= 0),
    valid boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE flow_enrichments (
    flow_id text PRIMARY KEY REFERENCES flows(id) ON DELETE CASCADE,
    asn bigint CHECK (asn IS NULL OR asn >= 0),
    asn_organization text NOT NULL DEFAULT '' CHECK (length(asn_organization) <= 512),
    network_prefix cidr,
    cloud_provider text NOT NULL DEFAULT '' CHECK (length(cloud_provider) <= 64),
    cloud_service text NOT NULL DEFAULT '' CHECK (length(cloud_service) <= 128),
    cloud_region text NOT NULL DEFAULT '' CHECK (length(cloud_region) <= 128),
    source_dataset text NOT NULL DEFAULT '' CHECK (length(source_dataset) <= 128),
    dataset_version text NOT NULL DEFAULT '' CHECK (length(dataset_version) <= 256),
    confidence double precision NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 1),
    match_basis text NOT NULL DEFAULT '' CHECK (length(match_basis) <= 512),
    enriched_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX flow_enrichments_asn_idx ON flow_enrichments (asn) WHERE asn IS NOT NULL;
CREATE INDEX flow_enrichments_cloud_idx ON flow_enrichments (cloud_provider) WHERE cloud_provider <> '';

CREATE TABLE domain_attribution_evidence (
    id text PRIMARY KEY,
    event_id text REFERENCES observations(event_id) ON DELETE CASCADE,
    flow_id text REFERENCES flows(id) ON DELETE CASCADE,
    asset_id text REFERENCES assets(id) ON DELETE SET NULL,
    sensor_id text NOT NULL REFERENCES sensors(id) ON DELETE RESTRICT,
    client_ip inet,
    observed_domain text NOT NULL CHECK (length(observed_domain) BETWEEN 1 AND 253),
    normalized_domain text NOT NULL CHECK (length(normalized_domain) BETWEEN 1 AND 253),
    public_suffix text NOT NULL DEFAULT '' CHECK (length(public_suffix) <= 253),
    registrable_domain text NOT NULL DEFAULT '' CHECK (length(registrable_domain) <= 253),
    subdomain text NOT NULL DEFAULT '' CHECK (length(subdomain) <= 253),
    resolved_ip inet NOT NULL,
    resolution_time timestamptz,
    ttl_seconds integer CHECK (ttl_seconds IS NULL OR ttl_seconds BETWEEN 0 AND 604800),
    expires_at timestamptz,
    flow_time timestamptz NOT NULL,
    attribution_source text NOT NULL CHECK (length(attribution_source) BETWEEN 1 AND 128),
    confidence double precision NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    basis text NOT NULL CHECK (length(basis) BETWEEN 1 AND 1024),
    selected boolean NOT NULL DEFAULT false,
    shared_destination boolean NOT NULL DEFAULT false,
    UNIQUE (event_id, resolved_ip, normalized_domain, attribution_source)
);
CREATE INDEX domain_attribution_flow_selected_idx ON domain_attribution_evidence (flow_id, selected, confidence DESC) WHERE flow_id IS NOT NULL;
CREATE INDEX domain_attribution_client_ip_time_idx ON domain_attribution_evidence (sensor_id, client_ip, resolved_ip, flow_time DESC);
CREATE INDEX domain_attribution_shared_domain_time_idx ON domain_attribution_evidence (sensor_id, resolved_ip, normalized_domain, flow_time DESC) WHERE normalized_domain <> '';
CREATE INDEX domain_attribution_registrable_time_idx ON domain_attribution_evidence (registrable_domain, flow_time DESC) WHERE registrable_domain <> '';

ALTER TABLE assets ADD COLUMN role text NOT NULL DEFAULT 'unknown'
    CHECK (role IN ('workstation','phone','tablet','server','network-device','printer','television','iot','gaming-console','unknown'));
CREATE INDEX assets_role_last_seen_idx ON assets (role, last_seen DESC);
CREATE INDEX detections_asset_time_idx ON detections (asset_id, last_occurrence DESC, id DESC) WHERE asset_id IS NOT NULL;

CREATE TABLE asset_role_changes (
    id text PRIMARY KEY,
    asset_id text NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    previous_role text NOT NULL,
    new_role text NOT NULL,
    actor text NOT NULL CHECK (length(actor) BETWEEN 1 AND 128),
    reason text NOT NULL DEFAULT '' CHECK (length(reason) <= 1024),
    occurred_at timestamptz NOT NULL DEFAULT now(),
    CHECK (previous_role IN ('workstation','phone','tablet','server','network-device','printer','television','iot','gaming-console','unknown')),
    CHECK (new_role IN ('workstation','phone','tablet','server','network-device','printer','television','iot','gaming-console','unknown'))
);
CREATE INDEX asset_role_changes_asset_time_idx ON asset_role_changes (asset_id, occurred_at DESC);

CREATE TABLE behavioral_baselines (
    id text PRIMARY KEY,
    asset_id text NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    dimension text NOT NULL CHECK (length(dimension) BETWEEN 1 AND 128),
    window_start timestamptz NOT NULL,
    window_end timestamptz NOT NULL,
    sample_count integer NOT NULL CHECK (sample_count >= 0),
    mature boolean NOT NULL DEFAULT false,
    state jsonb NOT NULL CHECK (jsonb_typeof(state) = 'object'),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (asset_id, dimension),
    CHECK (window_end >= window_start)
);

CREATE TABLE investigations (
    id text PRIMARY KEY,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 512),
    status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','resolved')),
    risk_score integer NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
    confidence double precision NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 1),
    primary_asset_id text REFERENCES assets(id) ON DELETE SET NULL,
    primary_destination text NOT NULL DEFAULT '' CHECK (length(primary_destination) <= 512),
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    occurrence_count integer NOT NULL DEFAULT 1 CHECK (occurrence_count > 0),
    correlation_key text NOT NULL UNIQUE CHECK (length(correlation_key) BETWEEN 1 AND 512),
    summary text NOT NULL CHECK (length(summary) BETWEEN 1 AND 4096),
    score_breakdown jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(score_breakdown) = 'array'),
    recommended_actions jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(recommended_actions) = 'array'),
    suppressed boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (last_seen >= first_seen)
);
CREATE INDEX investigations_status_risk_time_idx ON investigations (status, risk_score DESC, last_seen DESC, id);
CREATE INDEX investigations_asset_time_idx ON investigations (primary_asset_id, last_seen DESC) WHERE primary_asset_id IS NOT NULL;

CREATE TABLE investigation_evidence (
    id text PRIMARY KEY,
    investigation_id text NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    evidence_type text NOT NULL CHECK (length(evidence_type) BETWEEN 1 AND 64),
    resource_id text NOT NULL DEFAULT '' CHECK (length(resource_id) <= 192),
    detection_id text REFERENCES detections(id) ON DELETE SET NULL,
    flow_id text REFERENCES flows(id) ON DELETE SET NULL,
    event_id text REFERENCES observations(event_id) ON DELETE SET NULL,
    summary text NOT NULL CHECK (length(summary) BETWEEN 1 AND 2048),
    confidence double precision NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    source text NOT NULL CHECK (length(source) BETWEEN 1 AND 128),
    metadata jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(metadata) = 'object'),
    observed_at timestamptz NOT NULL,
    UNIQUE (investigation_id, evidence_type, resource_id, summary)
);
CREATE INDEX investigation_evidence_case_time_idx ON investigation_evidence (investigation_id, observed_at DESC, id);
CREATE INDEX investigation_evidence_community_idx ON investigation_evidence ((metadata->>'community_id')) WHERE metadata ? 'community_id';
CREATE INDEX investigation_evidence_ja4_idx ON investigation_evidence ((metadata->>'ja4')) WHERE metadata ? 'ja4';

CREATE TABLE suppressions (
    id text PRIMARY KEY,
    scope text NOT NULL CHECK (scope IN ('investigation','rule','asset','destination-ip','registrable-domain','asn','ja4','asset-rule','asset-destination')),
    match_value text NOT NULL CHECK (length(match_value) BETWEEN 1 AND 1024),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2048),
    actor text NOT NULL CHECK (length(actor) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    enabled boolean NOT NULL DEFAULT true,
    last_matched_at timestamptz,
    match_count bigint NOT NULL DEFAULT 0 CHECK (match_count >= 0),
    CHECK (expires_at IS NULL OR expires_at > created_at)
);
CREATE INDEX suppressions_active_scope_idx ON suppressions (scope, match_value) WHERE enabled;
CREATE INDEX suppressions_expiration_idx ON suppressions (expires_at) WHERE enabled AND expires_at IS NOT NULL;

CREATE TABLE scan_differences (
    id text PRIMARY KEY,
    scan_id text NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    previous_scan_id text REFERENCES scan_runs(id) ON DELETE SET NULL,
    asset_id text REFERENCES assets(id) ON DELETE SET NULL,
    difference_type text NOT NULL CHECK (difference_type IN ('new-host','missing-host','returned-host','new-port','closed-port','service-changed','version-changed','hostname-changed','os-evidence-changed','mac-vendor-changed')),
    address inet,
    summary text NOT NULL CHECK (length(summary) BETWEEN 1 AND 2048),
    before_state jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(before_state) = 'object'),
    after_state jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(after_state) = 'object'),
    observed_at timestamptz NOT NULL,
    UNIQUE (scan_id, difference_type, address, summary)
);
CREATE INDEX scan_differences_scan_type_idx ON scan_differences (scan_id, difference_type, observed_at DESC);
CREATE INDEX scan_differences_asset_time_idx ON scan_differences (asset_id, observed_at DESC, id DESC) WHERE asset_id IS NOT NULL;

ALTER TABLE scan_runs ADD COLUMN scanner_backend text NOT NULL DEFAULT 'nmap' CHECK (length(scanner_backend) BETWEEN 1 AND 64);
ALTER TABLE scan_runs ADD COLUMN scanner_backend_version text NOT NULL DEFAULT '' CHECK (length(scanner_backend_version) <= 512);
UPDATE scan_runs SET scanner_backend_version=COALESCE(nmap_version,'') WHERE scanner_backend_version='';

CREATE TABLE search_entries (
    resource_type text NOT NULL CHECK (length(resource_type) BETWEEN 1 AND 64),
    resource_id text NOT NULL CHECK (length(resource_id) BETWEEN 1 AND 192),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 512),
    subtitle text NOT NULL DEFAULT '' CHECK (length(subtitle) <= 1024),
    route text NOT NULL CHECK (length(route) BETWEEN 1 AND 1024),
    terms text NOT NULL CHECK (length(terms) BETWEEN 1 AND 8192),
    occurred_at timestamptz,
    search_vector tsvector GENERATED ALWAYS AS (to_tsvector('simple', terms)) STORED,
    PRIMARY KEY (resource_type, resource_id)
);
CREATE INDEX search_entries_vector_idx ON search_entries USING gin (search_vector);
CREATE INDEX search_entries_time_idx ON search_entries (occurred_at DESC NULLS LAST, resource_type, resource_id);

INSERT INTO search_entries(resource_type,resource_id,title,subtitle,route,terms,occurred_at)
SELECT 'asset',a.id,left(a.display_name,512),left(COALESCE(a.vendor,'')||CASE WHEN a.device_type<>'' THEN ' · '||a.device_type ELSE '' END,1024),
       '#assets?inspect='||a.id,
       left(concat_ws(' ',a.id,a.display_name,a.user_label,a.vendor,a.device_type,a.role,
           (SELECT string_agg(b.address,' ') FROM (SELECT host(i.address) AS address FROM ip_address_observations i WHERE i.asset_id=a.id ORDER BY i.last_seen DESC LIMIT 256) b),
           (SELECT string_agg(b.address,' ') FROM (SELECT m.address::text AS address FROM mac_addresses m WHERE m.asset_id=a.id ORDER BY m.last_seen DESC LIMIT 256) b),
           (SELECT string_agg(b.name,' ') FROM (SELECT h.name FROM hostnames h WHERE h.asset_id=a.id ORDER BY h.last_seen DESC LIMIT 256) b)),8192),
       a.last_seen
FROM assets a WHERE a.merged_into_asset_id IS NULL
ON CONFLICT DO NOTHING;

INSERT INTO search_entries(resource_type,resource_id,title,subtitle,route,terms,occurred_at)
SELECT 'alert',a.id,left(d.title,512),left(d.rule_id,1024),'#alerts?inspect='||a.id,
       left(concat_ws(' ',a.id,d.id,d.rule_id,d.title,d.asset_id,d.metadata->>'community_id',d.metadata->>'ja4',d.metadata->>'destination_ip'),8192),
       d.last_occurrence
FROM alerts a JOIN detections d ON d.id=a.detection_id
ON CONFLICT DO NOTHING;

INSERT INTO search_entries(resource_type,resource_id,title,subtitle,route,terms,occurred_at)
SELECT 'scan',id,'Discovery scan '||authorized_scope::text,status,'#scans?inspect='||id,
       concat_ws(' ',id,sensor_id,profile,authorized_scope::text,scanner_backend,scanner_backend_version),started_at
FROM scan_runs
ON CONFLICT DO NOTHING;

INSERT INTO rules (id,title,severity) VALUES
    ('network.gateway_mac_changed','Gateway MAC changed','high'),
    ('network.new_dhcp_server','New DHCP server','high'),
    ('network.dns_server_changed','DNS server changed','medium'),
    ('network.arp_conflict','ARP conflict','high'),
    ('network.new_ipv6_router_advertisement','New IPv6 router advertisement','medium'),
    ('asset.returned_after_absence','Asset returned after absence','low'),
    ('asset.identity_changed','Asset identity changed','medium'),
    ('service.version_changed','Service version changed','medium'),
    ('service.disappeared','Service disappeared','low'),
    ('asset.role_mismatch','Asset behavior conflicts with role','medium'),
    ('network.new_domain_for_asset','New domain for asset','low'),
    ('network.new_asn_for_asset','New ASN for asset','low'),
	('network.new_remote_port_for_asset','New remote port for asset','low'),
    ('network.rare_destination','Rare destination','medium'),
    ('network.large_egress_deviation','Large egress deviation','medium'),
    ('network.new_protocol_for_asset','New protocol for asset','low'),
    ('network.unusual_time_of_day','Unusual activity time','low'),
    ('network.encrypted_dns_observed','Encrypted DNS observed','informational'),
    ('tls.new_fingerprint_for_asset','New TLS fingerprint for asset','low'),
    ('tls.rare_fingerprint','Rare TLS fingerprint','medium'),
    ('tls.fingerprint_changed','TLS fingerprint changed','medium'),
    ('suricata.alert','Suricata signature evidence','high')
ON CONFLICT (id) DO NOTHING;
