-- Rejected events may contain precisely the payload classes Overwatch refuses
-- to retain. Replace any legacy quarantine bodies with a diagnostic count and
-- constrain future rows to that metadata-only envelope.
UPDATE ingestion_failures
SET raw_event = jsonb_build_object('diagnostic_bytes', 0)
WHERE raw_event IS NOT NULL;

-- Preserve every diagnostic row during upgrade. Runtime insertion caps and the
-- configured time-retention job bound future storage without deleting history
-- as a side effect of applying this forward migration.

ALTER TABLE ingestion_failures
    ADD CONSTRAINT ingestion_failures_diagnostic_only CHECK (
        raw_event IS NULL OR (
            jsonb_typeof(raw_event) = 'object'
            AND jsonb_typeof(raw_event->'diagnostic_bytes') = 'number'
            AND raw_event = jsonb_build_object('diagnostic_bytes', raw_event->'diagnostic_bytes')
        )
    );

-- Refresh upgrade-time search coverage for identifiers and locally derived
-- context that earlier releases did not index.
INSERT INTO search_entries(resource_type,resource_id,title,subtitle,route,terms,occurred_at)
SELECT 'asset',a.id,left(a.display_name,512),
       left(COALESCE(a.vendor,'')||CASE WHEN a.device_type<>'' THEN ' · '||a.device_type ELSE '' END,1024),
       '#assets?inspect='||a.id,
       left(concat_ws(' ',a.id,a.display_name,a.user_label,a.vendor,a.device_type,a.role,
           (SELECT string_agg(b.address,' ') FROM (SELECT host(i.address) AS address FROM ip_address_observations i WHERE i.asset_id=a.id ORDER BY i.last_seen DESC LIMIT 256) b),
           (SELECT string_agg(b.address,' ') FROM (SELECT m.address::text AS address FROM mac_addresses m WHERE m.asset_id=a.id ORDER BY m.last_seen DESC LIMIT 256) b),
           (SELECT string_agg(b.name,' ') FROM (SELECT h.name FROM hostnames h WHERE h.asset_id=a.id ORDER BY h.last_seen DESC LIMIT 256) b)),8192),
       a.last_seen
FROM assets a WHERE a.merged_into_asset_id IS NULL
ON CONFLICT(resource_type,resource_id) DO UPDATE
SET title=EXCLUDED.title,subtitle=EXCLUDED.subtitle,terms=EXCLUDED.terms,occurred_at=EXCLUDED.occurred_at;

INSERT INTO search_entries(resource_type,resource_id,title,subtitle,route,terms,occurred_at)
SELECT 'flow',f.id,'Flow '||upper(f.protocol),host(f.source_ip)||' → '||host(f.destination_ip),
       '#flows?flow='||f.id,
       left(concat_ws(' ',f.id,f.community_id,host(f.source_ip),host(f.destination_ip),
           selected.domains,e.asn::text,e.asn_organization,e.network_prefix::text,
           e.cloud_provider,e.cloud_service,e.cloud_region),8192),
       f.last_seen
FROM flows f
LEFT JOIN flow_enrichments e ON e.flow_id=f.id
LEFT JOIN LATERAL (
    SELECT string_agg(d.normalized_domain,' ' ORDER BY d.confidence DESC,d.flow_time DESC) AS domains
    FROM domain_attribution_evidence d WHERE d.flow_id=f.id AND d.selected
) selected ON true
ON CONFLICT(resource_type,resource_id) DO UPDATE
SET title=EXCLUDED.title,subtitle=EXCLUDED.subtitle,terms=EXCLUDED.terms,occurred_at=EXCLUDED.occurred_at;

INSERT INTO search_entries(resource_type,resource_id,title,subtitle,route,terms,occurred_at)
SELECT 'alert',a.id,left(d.title,512),left(d.rule_id||' · '||d.severity,1024),'#alerts?inspect='||a.id,
       left(concat_ws(' ',a.id,d.id,d.rule_id,d.title,d.asset_id,d.flow_id,
           d.metadata->>'community_id',d.metadata->>'community_flow_id',d.metadata->>'ja4',
           d.metadata->>'destination_ip',d.metadata->>'destination_domain',d.metadata->>'registrable_domain',
           d.metadata->>'remote_domain',d.metadata->>'dns_question',d.metadata->>'tls_server_name',
           d.metadata->>'destination_asn',d.metadata->>'destination_asn_organization',
           d.metadata->>'cloud_provider',d.metadata->>'cloud_service',d.metadata->>'cloud_region',
           d.metadata->>'process_path',d.metadata->>'executable',d.metadata->>'signature_id',
           d.metadata->>'signature',d.metadata->>'category'),8192),
       d.last_occurrence
FROM alerts a JOIN detections d ON d.id=a.detection_id
ON CONFLICT(resource_type,resource_id) DO UPDATE
SET title=EXCLUDED.title,subtitle=EXCLUDED.subtitle,terms=EXCLUDED.terms,occurred_at=EXCLUDED.occurred_at;
