package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

const rebuildFlowSearchEntrySQL = `INSERT INTO search_entries(resource_type,resource_id,title,subtitle,route,terms,occurred_at)
	SELECT 'flow',f.id,'Flow '||upper(f.protocol),host(f.initiator_ip)||' → '||host(f.responder_ip),
		'#flows?id='||f.id,
		left(concat_ws(' ',f.id,f.community_id,host(f.source_ip),host(f.destination_ip),
			host(f.initiator_ip),host(f.responder_ip),selected.domains,observed.terms,
			fingerprints.terms,e.asn::text,
			e.asn_organization,e.network_prefix::text,e.cloud_provider,e.cloud_service,
			e.cloud_region,host(e.enrichment_endpoint_ip)),8192),
		f.last_seen
	FROM flows f
		LEFT JOIN flow_enrichments e ON e.flow_id=f.id
		LEFT JOIN LATERAL (
			SELECT string_agg(item.normalized_domain,' ' ORDER BY item.confidence DESC,item.flow_time DESC,item.evidence_id DESC) AS domains
			FROM (
				SELECT d.normalized_domain,head.confidence,head.flow_time,head.evidence_id
				FROM flow_domain_attribution_heads head
				JOIN domain_attribution_evidence d ON d.id=head.evidence_id
				WHERE head.flow_id=f.id AND head.selected
				ORDER BY head.confidence DESC,head.flow_time DESC,head.evidence_id DESC LIMIT 8
			) item
		) selected ON true
		LEFT JOIN LATERAL (
			SELECT string_agg(item.terms,' ' ORDER BY item.observed_at DESC,item.event_id DESC) AS terms FROM (
				SELECT candidates.observed_at,candidates.event_id,candidates.terms FROM (
					(SELECT o.observed_at,o.event_id,concat_ws(' ',o.source_mac::text,o.destination_mac::text,
						o.metadata->>'ja4',o.metadata->>'ja4_fingerprint',o.metadata->>'process_path',
						o.metadata->>'executable',o.metadata->>'tls_server_name',
						o.metadata->>'quic_server_name',o.metadata->>'dns_question') AS terms
					FROM observations o
					WHERE o.sensor_id=f.sensor_id AND lower(o.transport)=lower(f.protocol)
						AND o.source_ip=f.source_ip AND o.destination_ip=f.destination_ip
						AND o.observed_at BETWEEN f.first_seen AND f.last_seen
					ORDER BY o.observed_at DESC,o.event_id DESC LIMIT 256)
					UNION ALL
					(SELECT o.observed_at,o.event_id,concat_ws(' ',o.source_mac::text,o.destination_mac::text,
						o.metadata->>'ja4',o.metadata->>'ja4_fingerprint',o.metadata->>'process_path',
						o.metadata->>'executable',o.metadata->>'tls_server_name',
						o.metadata->>'quic_server_name',o.metadata->>'dns_question') AS terms
					FROM observations o
					WHERE f.source_ip<>f.destination_ip AND o.sensor_id=f.sensor_id
						AND lower(o.transport)=lower(f.protocol)
						AND o.source_ip=f.destination_ip AND o.destination_ip=f.source_ip
						AND o.observed_at BETWEEN f.first_seen AND f.last_seen
					ORDER BY o.observed_at DESC,o.event_id DESC LIMIT 256)
				) candidates
				ORDER BY candidates.observed_at DESC,candidates.event_id DESC LIMIT 256
			) item
		) observed ON true
		LEFT JOIN LATERAL (
			SELECT string_agg(item.ja4,' ' ORDER BY item.last_seen DESC) AS terms FROM (
					SELECT candidates.ja4,candidates.last_seen,candidates.id FROM (
						(SELECT j.ja4,j.last_seen,j.id FROM ja4_observations j
						WHERE j.sensor_id=f.sensor_id AND j.source_ip=f.initiator_ip AND j.destination_ip=f.responder_ip
							AND tstzrange(j.first_seen,j.last_seen,'[]') && tstzrange(f.first_seen,f.last_seen,'[]')
						ORDER BY j.last_seen DESC,j.id DESC LIMIT 256)
						UNION ALL
						(SELECT j.ja4,j.last_seen,j.id FROM ja4_observations j
						WHERE f.initiator_ip<>f.responder_ip AND j.sensor_id=f.sensor_id
							AND j.source_ip=f.responder_ip AND j.destination_ip=f.initiator_ip
							AND tstzrange(j.first_seen,j.last_seen,'[]') && tstzrange(f.first_seen,f.last_seen,'[]')
						ORDER BY j.last_seen DESC,j.id DESC LIMIT 256)
				) candidates
			ORDER BY candidates.last_seen DESC,candidates.id DESC LIMIT 256
		) item
	) fingerprints ON true
	WHERE f.id=$1
	ON CONFLICT(resource_type,resource_id) DO UPDATE SET
		title=EXCLUDED.title,subtitle=EXCLUDED.subtitle,route=EXCLUDED.route,
		terms=EXCLUDED.terms,occurred_at=EXCLUDED.occurred_at`

// rebuildFlowSearchEntry replaces the complete indexed representation. It is
// intentionally not append-only: historical re-enrichment must remove ASN,
// cloud, or domain terms that the active datasets no longer support.
func rebuildFlowSearchEntry(ctx context.Context, tx pgx.Tx, flowID string) error {
	command, err := tx.Exec(ctx, rebuildFlowSearchEntrySQL, flowID)
	if err != nil {
		return fmt.Errorf("rebuild flow search entry: %w", err)
	}
	if command.RowsAffected() != 1 {
		return fmt.Errorf("rebuild flow search entry: flow %s was not found", flowID)
	}
	return nil
}

// rebuildAssetSearchEntry derives the full current entry from canonical asset
// identity tables, replacing any stale locally derived vendor terms.
func rebuildAssetSearchEntry(ctx context.Context, tx pgx.Tx, assetID string) error {
	command, err := tx.Exec(ctx, `INSERT INTO search_entries(resource_type,resource_id,title,subtitle,route,terms,occurred_at)
		SELECT 'asset',a.id,left(a.display_name,512),
			left(COALESCE(a.vendor,'')||CASE WHEN a.device_type<>'' THEN ' · '||a.device_type ELSE '' END,1024),
			'#assets?id='||a.id,
			left(concat_ws(' ',a.id,a.display_name,a.user_label,a.vendor,a.device_type,a.role,
				(SELECT string_agg(item.address,' ') FROM (
					SELECT host(i.address) AS address FROM ip_address_observations i
					WHERE i.asset_id=a.id ORDER BY i.last_seen DESC,i.id DESC LIMIT 256
				) item),
				(SELECT string_agg(item.address,' ') FROM (
					SELECT m.address::text AS address FROM mac_addresses m
					WHERE m.asset_id=a.id ORDER BY m.last_seen DESC,m.id DESC LIMIT 256
				) item),
				(SELECT string_agg(item.name,' ') FROM (
					SELECT h.name FROM hostnames h WHERE h.asset_id=a.id
					ORDER BY h.last_seen DESC,h.id DESC LIMIT 256
				) item)),8192),
			a.last_seen
		FROM assets a WHERE a.id=$1
		ON CONFLICT(resource_type,resource_id) DO UPDATE SET
			title=EXCLUDED.title,subtitle=EXCLUDED.subtitle,route=EXCLUDED.route,
			terms=EXCLUDED.terms,occurred_at=EXCLUDED.occurred_at`, assetID)
	if err != nil {
		return fmt.Errorf("rebuild asset search entry: %w", err)
	}
	if command.RowsAffected() != 1 {
		return fmt.Errorf("rebuild asset search entry: asset %s was not found", assetID)
	}
	return nil
}
