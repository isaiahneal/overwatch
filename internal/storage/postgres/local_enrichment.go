package postgres

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

type localFlowEnrichment struct {
	asn             int64
	asnOrganization string
	networkPrefix   string
	cloudProvider   string
	cloudService    string
	cloudRegion     string
	sourceDataset   string
	datasetVersion  string
	confidence      float64
	matchBasis      string
}

func (value localFlowEnrichment) available() bool {
	return value.asn > 0 || value.cloudProvider != ""
}

// applyLocalEnrichment adds bounded, locally resolved context before the event
// enters correlation. It never performs a network request.
func (s *Store) applyLocalEnrichment(event contracts.Event) (contracts.Event, localFlowEnrichment, error) {
	metadata := make(map[string]any, len(event.Metadata)+12)
	for key, value := range event.Metadata {
		metadata[key] = value
	}
	event.Metadata = metadata
	deriveInfrastructureMetadata(event, metadata)
	result := localFlowEnrichment{}

	identityEvent, _ := assetIdentityEvent(event)
	if identityEvent.Source.MAC != "" && s.oui != nil {
		match, err := s.oui.Lookup(identityEvent.Source.MAC)
		if err != nil {
			return event, result, fmt.Errorf("lookup local OUI enrichment: %w", err)
		}
		metadata["mac_locally_administered"] = match.LocallyAdministered
		metadata["mac_potentially_randomized"] = match.PotentiallyRandomized
		if match.Found {
			metadata["oui_vendor"] = match.Organization
			metadata["oui_prefix"] = match.Prefix
			metadata["oui_prefix_bits"] = match.PrefixBits
			if strings.TrimSpace(metadataString(metadata, "vendor")) == "" {
				metadata["vendor"] = match.Organization
			}
		}
	}

	enrichmentEndpoint := remoteEnrichmentEndpoint(event)
	if enrichmentEndpoint.IP == "" {
		return event, result, nil
	}
	if s.asn != nil {
		asn, err := s.asn.Resolve(enrichmentEndpoint.IP)
		if err != nil {
			return event, result, err
		}
		if asn.Found {
			result.asn = int64(asn.Number)
			result.asnOrganization = asn.Organization
			result.networkPrefix = asn.NetworkPrefix
			result.sourceDataset = "local-asn"
			result.datasetVersion = asn.DatasetVersion
			result.confidence = asn.Confidence
			result.matchBasis = asn.MatchBasis
			metadata["destination_asn"] = result.asn
			metadata["destination_asn_organization"] = result.asnOrganization
			metadata["destination_network_prefix"] = result.networkPrefix
			metadata["asn_source"] = asn.Source
			metadata["asn_dataset_version"] = result.datasetVersion
			metadata["asn_match_basis"] = result.matchBasis
		}
	}
	if s.cloud != nil {
		cloud, err := s.cloud.Match(enrichmentEndpoint.IP)
		if err != nil {
			return event, result, fmt.Errorf("lookup local cloud enrichment: %w", err)
		}
		if cloud.Found {
			result.cloudProvider = cloud.Provider
			result.cloudService = cloud.Service
			result.cloudRegion = cloud.Region
			if result.networkPrefix == "" {
				result.networkPrefix = cloud.Prefix.String()
			}
			result.sourceDataset = joinBounded(result.sourceDataset, "cloud-ranges", "+", 128)
			result.datasetVersion = joinBounded(result.datasetVersion, s.cloudVersion, "; ", 256)
			if result.confidence < 0.95 {
				result.confidence = 0.95
			}
			result.matchBasis = joinBounded(result.matchBasis, "local cloud longest-prefix match", "; ", 512)
			metadata["cloud_provider"] = result.cloudProvider
			metadata["cloud_service"] = result.cloudService
			metadata["cloud_region"] = result.cloudRegion
			metadata["cloud_network_prefix"] = cloud.Prefix.String()
			metadata["cloud_dataset_version"] = s.cloudVersion
		}
	}
	metadata["enrichment_endpoint_ip"] = enrichmentEndpoint.IP
	return event, result, nil
}

func remoteEnrichmentEndpoint(event contracts.Event) contracts.Endpoint {
	sourceIP, destinationIP := net.ParseIP(event.Source.IP), net.ParseIP(event.Destination.IP)
	sourceLocal := sourceIP != nil && isHostLocal(sourceIP)
	destinationLocal := destinationIP != nil && isHostLocal(destinationIP)
	switch {
	case sourceLocal && !destinationLocal:
		return event.Destination
	case destinationLocal && !sourceLocal:
		return event.Source
	default:
		return event.Destination
	}
}

func deriveInfrastructureMetadata(event contracts.Event, metadata map[string]any) {
	dhcpType := strings.ToLower(strings.TrimSpace(metadataString(metadata, "dhcp_type")))
	if (dhcpType == "offer" || dhcpType == "ack" || dhcpType == "nak") && metadataString(metadata, "dhcp_server_ip") == "" && event.Source.IP != "" {
		metadata["dhcp_server_ip"] = event.Source.IP
	}
	if event.Destination.Port == 53 && !metadataBool(metadata, "dns_response") && event.Destination.IP != "" {
		metadata["dns_server_ip"] = event.Destination.IP
	}
	if metadataString(metadata, "discovery_protocol") == "ipv6_router_advertisement" && event.Source.IP != "" {
		metadata["ipv6_router_identity"] = event.Source.IP + "|" + strings.ToLower(event.Source.MAC)
	}
	if strings.EqualFold(event.Transport, "arp") && event.Source.IP != "" && event.Source.MAC != "" {
		metadata["arp_identity"] = event.Source.IP + "|" + strings.ToLower(event.Source.MAC)
	}
}

func persistLocalFlowEnrichment(ctx context.Context, tx pgx.Tx, flowID string, value localFlowEnrichment) error {
	if flowID == "" || !value.available() {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO flow_enrichments(flow_id,asn,asn_organization,network_prefix,cloud_provider,cloud_service,cloud_region,source_dataset,dataset_version,confidence,match_basis,enriched_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now())
		ON CONFLICT(flow_id) DO UPDATE SET
			asn=COALESCE(EXCLUDED.asn,flow_enrichments.asn),
			asn_organization=CASE WHEN EXCLUDED.asn_organization<>'' THEN EXCLUDED.asn_organization ELSE flow_enrichments.asn_organization END,
			network_prefix=COALESCE(EXCLUDED.network_prefix,flow_enrichments.network_prefix),
			cloud_provider=CASE WHEN EXCLUDED.cloud_provider<>'' THEN EXCLUDED.cloud_provider ELSE flow_enrichments.cloud_provider END,
			cloud_service=CASE WHEN EXCLUDED.cloud_service<>'' THEN EXCLUDED.cloud_service ELSE flow_enrichments.cloud_service END,
			cloud_region=CASE WHEN EXCLUDED.cloud_region<>'' THEN EXCLUDED.cloud_region ELSE flow_enrichments.cloud_region END,
			source_dataset=EXCLUDED.source_dataset,dataset_version=EXCLUDED.dataset_version,
			confidence=GREATEST(flow_enrichments.confidence,EXCLUDED.confidence),match_basis=EXCLUDED.match_basis,enriched_at=now()`,
		flowID, nullablePositiveInt64(value.asn), value.asnOrganization, nullString(value.networkPrefix), value.cloudProvider, value.cloudService, value.cloudRegion, value.sourceDataset, value.datasetVersion, value.confidence, value.matchBasis)
	if err != nil {
		return fmt.Errorf("persist local flow enrichment: %w", err)
	}
	return nil
}

func joinBounded(left, right, separator string, maximum int) string {
	left, right = strings.TrimSpace(left), strings.TrimSpace(right)
	if right == "" {
		return boundedString(left, maximum)
	}
	if left == "" {
		return boundedString(right, maximum)
	}
	return boundedString(left+separator+right, maximum)
}
