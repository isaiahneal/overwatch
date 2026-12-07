package foundrylab

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type outputFile struct {
	Name           string
	Path           string
	SchemaPath     string
	SourceEndpoint string
	Records        []any
	SchemaRecord   any
	Meta           collectionMeta
	Link           bool
}

type builtBundle struct {
	Files        []outputFile
	RecordCounts map[string]int
	Omitted      map[string]int
}

type assetClosureStats struct {
	FromCollection int
	ExactRequests  int
	ExactEmitted   int
	OutsideWindow  int
}

func buildRecords(ctx context.Context, source Source, options Options, exportID string, createdAt time.Time, pseudonymizer *Pseudonymizer, collected *collectedSource) (builtBundle, error) {
	assets, closure, err := closeAssets(ctx, source, options, collected)
	if err != nil {
		return builtBundle{}, err
	}
	if closure.FromCollection+closure.ExactEmitted > 0 {
		collected.meta["assets"].ProjectionNotice = fmt.Sprintf(
			"%d referenced asset object(s) were added for relationship closure (%d from the enumerated collection and %d from %d exact detail request(s)); %d did not overlap the requested interval",
			closure.FromCollection+closure.ExactEmitted,
			closure.FromCollection,
			closure.ExactEmitted,
			closure.ExactRequests,
			closure.OutsideWindow,
		)
	}
	if closure.OutsideWindow > 0 {
		warning := "Referenced asset endpoint objects outside the requested interval were included only to close relationships from included records; their first/last timestamps do not widen event selection."
		if !contains(collected.warnings, warning) {
			collected.warnings = append(collected.warnings, warning)
		}
	}
	base := func(sourceID string) recordBase {
		return recordBase{SchemaVersion: BundleSchemaVersion, ExportID: exportID, SourceRecordID: sourceID}
	}

	sensorRecords := make([]SensorRecord, 0, len(collected.sensors))
	sensorTokens := map[string]string{}
	for _, sensor := range collected.sensors {
		if err := ctx.Err(); err != nil {
			return builtBundle{}, err
		}
		id, err := pseudonymizer.Token("sensor", sensor.ID)
		if err != nil {
			return builtBundle{}, err
		}
		labelSource := sensor.Name
		if strings.TrimSpace(labelSource) == "" {
			labelSource = sensor.ID
		}
		label, err := pseudonymizer.Token("sensor-label", labelSource)
		if err != nil {
			return builtBundle{}, err
		}
		sensorTokens[sensor.ID] = id
		record := SensorRecord{
			recordBase:            base(id),
			ID:                    id,
			LabelToken:            label,
			SensorVersion:         boundedSoftwareVersion(sensor.Version),
			CaptureState:          boundedEnumLike(sensor.CaptureState, 64),
			CoverageState:         boundedEnumLike(string(sensor.CoverageMode), 64),
			PacketDrops:           sensor.PacketDrops,
			DecodeFailures:        sensor.DecodeFailures,
			FlowTableEntries:      sensor.FlowTableEntries,
			FlowTableCapacity:     sensor.FlowTableCapacity,
			CapacityFlowFlushes:   sensor.CapacityFlowFlushes,
			QueueDepth:            sensor.EventQueueEntries,
			QueueCapacity:         sensor.EventQueueCapacity,
			SpoolBytes:            sensor.SpoolBytes,
			SpoolCapacityBytes:    sensor.SpoolCapacityBytes,
			SpoolRejectedEvents:   sensor.SpoolRejectedEvents,
			UploadLagSeconds:      sensor.CaptureToIngestionLagMS / 1000,
			HostInspectionEnabled: sensor.HostMonitorState != "" && sensor.HostMonitorState != "disabled",
		}
		if sensor.LastHeartbeat != nil {
			record.LastHeartbeat = formatTime(*sensor.LastHeartbeat)
		}
		if sensor.LastSuccessfulDelivery != nil {
			record.LastSuccessfulDelivery = formatTime(*sensor.LastSuccessfulDelivery)
		}
		sensorRecords = append(sensorRecords, record)
	}

	alertCounts := map[string]int{}
	for _, alert := range collected.alerts {
		if err := ctx.Err(); err != nil {
			return builtBundle{}, err
		}
		if alert.AssetID != "" {
			alertCounts[alert.AssetID]++
		}
	}
	investigationCounts := map[string]int{}
	for _, investigation := range collected.investigations {
		if err := ctx.Err(); err != nil {
			return builtBundle{}, err
		}
		if investigation.PrimaryAssetID != "" {
			investigationCounts[investigation.PrimaryAssetID]++
		}
	}

	assetRecords := make([]AssetRecord, 0, len(assets))
	assetTokens := map[string]string{}
	for _, assetID := range sortedKeys(assets) {
		if err := ctx.Err(); err != nil {
			return builtBundle{}, err
		}
		asset := assets[assetID]
		id, err := pseudonymizer.Token("asset", asset.ID)
		if err != nil {
			return builtBundle{}, err
		}
		displaySource := asset.DisplayName
		if strings.TrimSpace(displaySource) == "" {
			displaySource = asset.ID
		}
		display, err := pseudonymizer.Token("asset-label", displaySource)
		if err != nil {
			return builtBundle{}, err
		}
		assetTokens[asset.ID] = id
		assetRecords = append(assetRecords, AssetRecord{
			recordBase:         base(id),
			ID:                 id,
			DisplayToken:       display,
			Role:               boundedEnumLike(asset.Role, 64),
			IdentityConfidence: clampConfidence(asset.IdentityConfidence),
			FirstSeen:          formatTime(asset.FirstSeen),
			LastSeen:           formatTime(asset.LastSeen),
			Merged:             false,
			ServiceCount:       len(asset.Services),
			AlertCount:         alertCounts[asset.ID],
			InvestigationCount: investigationCounts[asset.ID],
		})
	}

	flowRecords := make([]FlowRecord, 0, len(collected.flows))
	flowTokens := map[string]string{}
	domainByID := map[string]DomainRecord{}
	sensorFlowLinks := []SensorObservedFlowLink{}
	assetFlowLinks := []AssetParticipatedInFlowLink{}
	domainFlowLinks := []FlowAttributedToDomainLink{}
	linkCompleteness := map[string]*collectionMeta{
		"sensor_observed_flow":       derivedCollectionMeta("sensor_observed_flow", "/api/v1/flows", collected.meta["flows"]),
		"asset_participated_in_flow": derivedCollectionMeta("asset_participated_in_flow", "/api/v1/flows", collected.meta["flows"]),
		"flow_attributed_to_domain":  derivedCollectionMeta("flow_attributed_to_domain", "/api/v1/flows", collected.meta["flows"]),
	}
	linkCompleteness["flow_attributed_to_domain"].ProjectionNotice = "Only unambiguous selected attribution facts exposed by each included Flow are linked."
	for _, flow := range sortedByID(collected.flows, func(item contracts.Flow) string { return item.ID }) {
		if err := ctx.Err(); err != nil {
			return builtBundle{}, err
		}
		flowID, err := pseudonymizer.Token("flow", flow.ID)
		if err != nil {
			return builtBundle{}, err
		}
		flowTokens[flow.ID] = flowID
		record := FlowRecord{
			recordBase:                  base(flowID),
			ID:                          flowID,
			StartedAt:                   formatTime(flow.FirstSeen),
			EndedAt:                     formatTime(flow.LastSeen),
			AddressFamily:               addressFamily(flow.InitiatorIP),
			Protocol:                    boundedEnumLike(flow.Protocol, 32),
			Direction:                   boundedEnumLike(flow.Direction, 64),
			InitiatorScope:              endpointScope(flow.Initiator.Local),
			ResponderScope:              endpointScope(flow.Responder.Local),
			InitiatorPort:               flow.InitiatorPort,
			ResponderPort:               flow.ResponderPort,
			InitiatorPackets:            flow.InitiatorPackets,
			ResponderPackets:            flow.ResponderPackets,
			InitiatorBytes:              flow.InitiatorBytes,
			ResponderBytes:              flow.ResponderBytes,
			Partial:                     flow.Partial,
			CaptureComplete:             flow.CaptureComplete,
			FlushReason:                 boundedEnumLike(flow.FlushReason, 64),
			OrientationConfidence:       orientationConfidence(flow.InitiatorInferred),
			DomainAttributionStatus:     boundedEnumLike(flow.AttributionStatus, 32),
			DomainAttributionCandidates: flow.AttributionCandidates,
			ASN:                         flow.Enrichment.ASN,
			CloudProvider:               boundedEnumLike(flow.Enrichment.CloudProvider, 128),
		}
		if sensorID, exists := sensorTokens[flow.SensorID]; exists {
			record.SensorID = sensorID
			linkID, linkErr := pseudonymizer.LinkToken("sensor_observed_flow", sensorID, flowID)
			if linkErr != nil {
				return builtBundle{}, linkErr
			}
			sensorFlowLinks = append(sensorFlowLinks, SensorObservedFlowLink{linkBase: linkBase{recordBase: base(linkID), ID: linkID, SourceObjectID: sensorID, TargetObjectID: flowID}, ObservedAt: formatTime(flow.LastSeen)})
		} else {
			if err := markRelationshipPartial(options, collected, linkCompleteness["sensor_observed_flow"], "one or more included flows referenced a sensor absent from the bounded sensor API response"); err != nil {
				return builtBundle{}, err
			}
		}
		participationRoles := map[string]string{}
		participationOrder := []string{}
		for _, participant := range []struct {
			assetID string
			role    string
		}{{flow.Initiator.AssetID, "initiator"}, {flow.Responder.AssetID, "responder"}} {
			if participant.assetID == "" {
				continue
			}
			assetID, exists := assetTokens[participant.assetID]
			if !exists {
				if err := markRelationshipPartial(options, collected, linkCompleteness["asset_participated_in_flow"], "one or more included flow participants could not be closed through the exact asset endpoint"); err != nil {
					return builtBundle{}, err
				}
				continue
			}
			if participant.role == "initiator" {
				record.InitiatorAssetID = assetID
			} else {
				record.ResponderAssetID = assetID
			}
			if existingRole, exists := participationRoles[assetID]; exists {
				if existingRole != participant.role {
					participationRoles[assetID] = "both"
				}
				continue
			}
			participationRoles[assetID] = participant.role
			participationOrder = append(participationOrder, assetID)
		}
		for _, assetID := range participationOrder {
			linkID, linkErr := pseudonymizer.LinkToken("asset_participated_in_flow", assetID, flowID)
			if linkErr != nil {
				return builtBundle{}, linkErr
			}
			assetFlowLinks = append(assetFlowLinks, AssetParticipatedInFlowLink{linkBase: linkBase{recordBase: base(linkID), ID: linkID, SourceObjectID: assetID, TargetObjectID: flowID}, ParticipationRole: participationRoles[assetID], OrientationConfidence: orientationConfidence(flow.InitiatorInferred)})
		}
		if flow.CommunityID != "" {
			record.CommunityIDToken, err = pseudonymizer.Token("community-id", flow.CommunityID)
			if err != nil {
				return builtBundle{}, err
			}
		}
		remote := flow.Responder
		if flow.Responder.Local && !flow.Initiator.Local {
			remote = flow.Initiator
		}
		if remote.IP != "" {
			record.RemoteIPToken, err = pseudonymizer.Token("ip", remote.IP)
			if err != nil {
				return builtBundle{}, err
			}
		}
		record.CountryCode = normalizedCountryCode(remote.Geo.CountryCode)
		if record.CountryCode == "" {
			record.CountryCode = normalizedCountryCode(flow.Responder.Geo.CountryCode)
		}
		record.ApplicationClassification, record.ClassificationConfidence = selectedClassification(flow.Intelligence)

		selected := unambiguousSelectedAttribution(flow.Attributions)
		if selected != nil {
			domainID, tokenErr := pseudonymizer.Token("domain", selected.NormalizedDomain)
			if tokenErr != nil {
				return builtBundle{}, tokenErr
			}
			domainToken := domainID
			registrableToken := ""
			if selected.RegistrableDomain != "" {
				registrableToken, tokenErr = pseudonymizer.Token("registrable-domain", selected.RegistrableDomain)
				if tokenErr != nil {
					return builtBundle{}, tokenErr
				}
			}
			domain := DomainRecord{
				recordBase:             base(domainID),
				ID:                     domainID,
				DomainToken:            domainToken,
				RegistrableDomainToken: registrableToken,
				AttributionSource:      boundedEnumLike(selected.Source, 64),
				Confidence:             clampConfidence(selected.Confidence),
				ASN:                    record.ASN,
				CountryCode:            record.CountryCode,
				CloudProvider:          record.CloudProvider,
				FirstSeen:              formatTime(selected.FlowTime),
				LastSeen:               formatTime(selected.FlowTime),
			}
			if existing, exists := domainByID[domainID]; exists {
				domain = mergeDomain(existing, domain)
			}
			domainByID[domainID] = domain
			record.DomainID = domainID
			record.DomainAttributionSource = boundedEnumLike(selected.Source, 64)
			record.DomainAttributionConfidence = clampConfidence(selected.Confidence)
			linkID, linkErr := pseudonymizer.LinkToken("flow_attributed_to_domain", flowID, domainID)
			if linkErr != nil {
				return builtBundle{}, linkErr
			}
			domainFlowLinks = append(domainFlowLinks, FlowAttributedToDomainLink{
				linkBase:              linkBase{recordBase: base(linkID), ID: linkID, SourceObjectID: flowID, TargetObjectID: domainID},
				AttributionSource:     boundedEnumLike(selected.Source, 64),
				AttributionConfidence: clampConfidence(selected.Confidence),
				TTLValid:              attributionTTLValid(*selected),
				Ambiguous:             false,
			})
		} else if selectedCount(flow.Attributions) > 1 {
			record.DomainAttributionStatus = "ambiguous"
			linkCompleteness["flow_attributed_to_domain"].Omitted++
		}
		flowRecords = append(flowRecords, record)
	}

	domainRecords := make([]DomainRecord, 0, len(domainByID))
	for _, domainID := range sortedKeys(domainByID) {
		if err := ctx.Err(); err != nil {
			return builtBundle{}, err
		}
		domainRecords = append(domainRecords, domainByID[domainID])
	}
	alertRecords := make([]AlertRecord, 0, len(collected.alerts))
	alertTokens := map[string]string{}
	assetAlertLinks := []AssetHasAlertLink{}
	assetAlertMeta := derivedCollectionMeta("asset_has_alert", "/api/v1/alerts", collected.meta["alerts"])
	for _, alert := range sortedByID(collected.alerts, func(item contracts.Alert) string { return item.ID }) {
		if err := ctx.Err(); err != nil {
			return builtBundle{}, err
		}
		id, err := pseudonymizer.Token("alert", alert.ID)
		if err != nil {
			return builtBundle{}, err
		}
		alertTokens[alert.ID] = id
		record := AlertRecord{
			recordBase:           base(id),
			ID:                   id,
			RuleID:               boundedRuleID(alert.RuleID),
			DetectorFamily:       detectorFamily(alert.RuleID),
			Severity:             boundedEnumLike(alert.Severity, 32),
			Confidence:           clampConfidence(alert.Confidence),
			Status:               boundedEnumLike(alert.Status, 32),
			FirstOccurrence:      formatTime(alert.FirstOccurrence),
			LastOccurrence:       formatTime(alert.LastOccurrence),
			OccurrenceCount:      alert.OccurrenceCount,
			StructuredReasonCode: boundedRuleID(alert.RuleID),
		}
		if alert.AssetID != "" {
			if assetID, exists := assetTokens[alert.AssetID]; exists {
				record.AssetID = assetID
				linkID, linkErr := pseudonymizer.LinkToken("asset_has_alert", assetID, id)
				if linkErr != nil {
					return builtBundle{}, linkErr
				}
				assetAlertLinks = append(assetAlertLinks, AssetHasAlertLink{linkBase: linkBase{recordBase: base(linkID), ID: linkID, SourceObjectID: assetID, TargetObjectID: id}, ObservedAt: formatTime(alert.LastOccurrence)})
			} else {
				if err := markRelationshipPartial(options, collected, assetAlertMeta, "one or more included alerts referenced an asset that could not be closed through the exact asset endpoint"); err != nil {
					return builtBundle{}, err
				}
			}
		}
		alertRecords = append(alertRecords, record)
	}
	_ = alertTokens // Alert IDs remain available for future API-backed relationships; none exist in Phase 1.

	investigationRecords := make([]InvestigationRecord, 0, len(collected.investigations))
	investigationTokens := map[string]string{}
	for _, investigation := range sortedByID(collected.investigations, func(item contracts.Investigation) string { return item.ID }) {
		if err := ctx.Err(); err != nil {
			return builtBundle{}, err
		}
		id, err := pseudonymizer.Token("investigation", investigation.ID)
		if err != nil {
			return builtBundle{}, err
		}
		investigationTokens[investigation.ID] = id
		record := InvestigationRecord{
			recordBase:          base(id),
			ID:                  id,
			Status:              boundedEnumLike(investigation.Status, 32),
			PriorityScore:       boundedPriority(investigation.RiskScore),
			Confidence:          clampConfidence(investigation.Confidence),
			OpenedAt:            formatTime(investigation.FirstSeen),
			UpdatedAt:           formatTime(investigation.LastSeen),
			FirstOccurrence:     formatTime(investigation.FirstSeen),
			LastOccurrence:      formatTime(investigation.LastSeen),
			OccurrenceCount:     investigation.OccurrenceCount,
			EvidenceCount:       len(collected.evidence[investigation.ID]),
			SuppressionAdjusted: investigation.Suppressed,
			PrioritySemantics:   "bounded heuristic operator priority; not a probability of compromise",
		}
		if assetID, exists := assetTokens[investigation.PrimaryAssetID]; exists {
			record.PrimaryAssetID = assetID
		}
		if investigation.CorrelationKey != "" {
			record.CorrelationToken, err = pseudonymizer.Token("correlation", investigation.CorrelationKey)
			if err != nil {
				return builtBundle{}, err
			}
		}
		investigationRecords = append(investigationRecords, record)
	}

	evidenceRecords := []InvestigationEvidenceRecord{}
	investigationEvidenceLinks := []InvestigationContainsEvidenceLink{}
	for _, investigationID := range sortedKeys(collected.evidence) {
		if err := ctx.Err(); err != nil {
			return builtBundle{}, err
		}
		parentID, exists := investigationTokens[investigationID]
		if !exists {
			continue
		}
		items := sortedByID(collected.evidence[investigationID], func(item contracts.InvestigationEvidence) string { return item.ID })
		for _, evidence := range items {
			if err := ctx.Err(); err != nil {
				return builtBundle{}, err
			}
			id, err := pseudonymizer.Token("evidence", evidence.ID)
			if err != nil {
				return builtBundle{}, err
			}
			kind := sanitizedEvidenceKind(evidence.Type)
			record := InvestigationEvidenceRecord{
				recordBase:           base(id),
				ID:                   id,
				InvestigationID:      parentID,
				OccurredAt:           formatTime(evidence.ObservedAt),
				Kind:                 kind,
				SourceType:           sanitizedEvidenceSource(evidence.Source),
				Confidence:           clampConfidence(evidence.Confidence),
				StructuredReasonCode: kind,
			}
			if evidence.ResourceID != "" {
				record.ResourceToken, err = pseudonymizer.Token(kind, evidence.ResourceID)
				if err != nil {
					return builtBundle{}, err
				}
			}
			evidenceRecords = append(evidenceRecords, record)
			linkID, linkErr := pseudonymizer.LinkToken("investigation_contains_evidence", parentID, id)
			if linkErr != nil {
				return builtBundle{}, linkErr
			}
			investigationEvidenceLinks = append(investigationEvidenceLinks, InvestigationContainsEvidenceLink{linkBase: linkBase{recordBase: base(linkID), ID: linkID, SourceObjectID: parentID, TargetObjectID: id}, OccurredAt: formatTime(evidence.ObservedAt)})
		}
	}

	scanRecords := make([]ScanRecord, 0, len(collected.scans))
	for _, scan := range sortedByID(collected.scans, func(item contracts.ScanRun) string { return item.ID }) {
		if err := ctx.Err(); err != nil {
			return builtBundle{}, err
		}
		id, err := pseudonymizer.Token("scan", scan.ID)
		if err != nil {
			return builtBundle{}, err
		}
		complete := scan.Status == "completed" && scan.FinishedAt != nil && len(scan.Errors) == 0
		cancelled := scan.Status == "cancelled" || scan.Status == "cancelling"
		record := ScanRecord{
			recordBase:            base(id),
			ID:                    id,
			Profile:               boundedEnumLike(scan.Profile, 64),
			Status:                boundedEnumLike(scan.Status, 32),
			StartedAt:             formatTime(scan.StartedAt),
			TargetCount:           scan.TargetCount,
			DiscoveredAssetCount:  scan.Discovered,
			Complete:              complete,
			Cancelled:             cancelled,
			Partial:               !complete,
			NegativeDiffPermitted: complete,
		}
		if sensorID, exists := sensorTokens[scan.SensorID]; exists {
			record.SensorID = sensorID
		} else if strings.TrimSpace(scan.SensorID) != "" {
			reason := "one or more included scans referenced a sensor absent from the bounded sensor API response"
			markPartial(collected.meta["scans"], reason)
			if err := acceptPartial(options, collected, reason, errors.New(reason)); err != nil {
				return builtBundle{}, err
			}
		}
		if scan.FinishedAt != nil {
			record.CompletedAt = formatTime(*scan.FinishedAt)
		}
		scanRecords = append(scanRecords, record)
	}

	complete := len(collected.partialReasons) == 0
	snapshotID, err := pseudonymizer.Token("export-snapshot", exportID)
	if err != nil {
		return builtBundle{}, err
	}
	snapshot := ExportSnapshotRecord{
		recordBase:                base(snapshotID),
		ID:                        snapshotID,
		CreatedAt:                 formatTime(createdAt),
		SourceKind:                options.sourceKind,
		ExportTimeBasis:           options.exportTimeBasis,
		RequestedFrom:             formatTime(options.From),
		RequestedTo:               formatTime(options.To),
		EffectiveFrom:             formatTime(options.From),
		EffectiveTo:               formatTime(options.To),
		Complete:                  complete,
		TransactionallyConsistent: false,
		CutoffEnforced:            false,
		PrivacyMode:               PrivacyMode,
		SourceServerVersion:       collected.version.Version,
		SourceAPIVersion:          collected.apiDigest,
		AssetCount:                len(assetRecords),
		FlowCount:                 len(flowRecords),
		AlertCount:                len(alertRecords),
		InvestigationCount:        len(investigationRecords),
		EvidenceCount:             len(evidenceRecords),
		ScanCount:                 len(scanRecords),
		SensorCount:               len(sensorRecords),
		DomainCount:               len(domainRecords),
		WarningCount:              len(collected.warnings),
	}

	files := []outputFile{
		objectOutput("export_snapshots", "/api/v1/version", []ExportSnapshotRecord{snapshot}, ExportSnapshotRecord{}, collectionMeta{Name: "export_snapshots", Endpoint: "/api/v1/version", Complete: true, Pages: 1}),
		objectOutput("sensors", "/api/v1/sensors", sensorRecords, SensorRecord{}, *collected.meta["sensors"]),
		objectOutput("assets", "/api/v1/assets", assetRecords, AssetRecord{}, *collected.meta["assets"]),
		objectOutput("flows", "/api/v1/flows", flowRecords, FlowRecord{}, *collected.meta["flows"]),
		objectOutput("alerts", "/api/v1/alerts", alertRecords, AlertRecord{}, *collected.meta["alerts"]),
		objectOutput("investigations", "/api/v1/investigations", investigationRecords, InvestigationRecord{}, *collected.meta["investigations"]),
		objectOutput("investigation_evidence", "/api/v1/investigations/{id}/evidence", evidenceRecords, InvestigationEvidenceRecord{}, combinedInvestigationEvidenceMeta(collected, "investigation_evidence")),
		objectOutput("scans", "/api/v1/scans", scanRecords, ScanRecord{}, *collected.meta["scans"]),
		objectOutput("domains", "/api/v1/flows", domainRecords, DomainRecord{}, derivedDomainMeta(collected.meta["flows"])),
		linkOutput("sensor_observed_flow", sensorFlowLinks, SensorObservedFlowLink{}, *linkCompleteness["sensor_observed_flow"]),
		linkOutput("asset_participated_in_flow", assetFlowLinks, AssetParticipatedInFlowLink{}, *linkCompleteness["asset_participated_in_flow"]),
		linkOutput("flow_attributed_to_domain", domainFlowLinks, FlowAttributedToDomainLink{}, *linkCompleteness["flow_attributed_to_domain"]),
		linkOutput("asset_has_alert", assetAlertLinks, AssetHasAlertLink{}, *assetAlertMeta),
		linkOutput("investigation_contains_evidence", investigationEvidenceLinks, InvestigationContainsEvidenceLink{}, derivedInvestigationEvidenceMeta(collected)),
	}
	for index := range files {
		setFileTimes(&files[index])
	}
	return builtBundleFromFiles(files), nil
}

func closeAssets(ctx context.Context, source Source, options Options, collected *collectedSource) (map[string]contracts.Asset, assetClosureStats, error) {
	assets := map[string]contracts.Asset{}
	stats := assetClosureStats{}
	for _, asset := range collected.assets {
		assets[asset.ID] = asset
	}
	required := map[string]bool{}
	for _, flow := range collected.flows {
		if flow.Initiator.AssetID != "" {
			required[flow.Initiator.AssetID] = true
		}
		if flow.Responder.AssetID != "" {
			required[flow.Responder.AssetID] = true
		}
	}
	for _, alert := range collected.alerts {
		if alert.AssetID != "" {
			required[alert.AssetID] = true
		}
	}
	for _, investigation := range collected.investigations {
		if investigation.PrimaryAssetID != "" {
			required[investigation.PrimaryAssetID] = true
		}
	}
	for _, assetID := range sortedKeys(required) {
		if err := ctx.Err(); err != nil {
			return nil, stats, err
		}
		if _, exists := assets[assetID]; exists {
			continue
		}
		if asset, exists := collected.allAssets[assetID]; exists {
			assets[assetID] = asset
			stats.FromCollection++
			if !overlaps(asset.FirstSeen, asset.LastSeen, options.From, options.To) {
				stats.OutsideWindow++
			}
			if collected.meta["assets"].Omitted > 0 {
				collected.meta["assets"].Omitted--
			}
			continue
		}
		if err := collected.budget.take(1); err != nil {
			reason := "asset relationship closure reached the global export record limit"
			markPartial(collected.meta["assets"], reason)
			if partialErr := acceptPartial(options, collected, reason, err); partialErr != nil {
				return nil, stats, partialErr
			}
			continue
		}
		var asset contracts.Asset
		stats.ExactRequests++
		endpoint := "/api/v1/assets/" + url.PathEscape(assetID)
		if err := source.GetJSON(ctx, endpoint, &asset); err != nil {
			reason := "one or more exact asset relationship-closure requests failed"
			markPartial(collected.meta["assets"], reason)
			if partialErr := acceptPartial(options, collected, reason, err); partialErr != nil {
				return nil, stats, partialErr
			}
			continue
		}
		if asset.ID != assetID {
			return nil, stats, errors.New("exact asset endpoint returned a mismatched stable ID")
		}
		assets[asset.ID] = asset
		stats.ExactEmitted++
		if !overlaps(asset.FirstSeen, asset.LastSeen, options.From, options.To) {
			stats.OutsideWindow++
		}
	}
	return assets, stats, nil
}

func derivedCollectionMeta(name, endpoint string, source *collectionMeta) *collectionMeta {
	meta := &collectionMeta{Name: name, Endpoint: endpoint, Complete: source != nil && source.Complete}
	if source != nil && !source.Complete {
		meta.PartialReason = source.PartialReason
	}
	return meta
}

func derivedDomainMeta(flows *collectionMeta) collectionMeta {
	meta := *derivedCollectionMeta("domains", "/api/v1/flows", flows)
	if flows != nil {
		meta.Pages = flows.Pages
	}
	meta.ProjectionNotice = "Selected current attribution view only; historical attribution evidence is unsupported by the public API."
	return meta
}

func combinedInvestigationEvidenceMeta(collected *collectedSource, name string) collectionMeta {
	evidence := collected.meta["investigation_evidence"]
	investigations := collected.meta["investigations"]
	meta := collectionMeta{Name: name, Endpoint: "/api/v1/investigations/{id}/evidence"}
	if evidence != nil {
		meta = *evidence
		meta.Name = name
	}
	if investigations != nil && !investigations.Complete {
		meta.Complete = false
		if meta.PartialReason == "" {
			meta.PartialReason = investigations.PartialReason
		}
	}
	return meta
}

func derivedInvestigationEvidenceMeta(collected *collectedSource) collectionMeta {
	return combinedInvestigationEvidenceMeta(collected, "investigation_contains_evidence")
}

func objectOutput[T any](name, endpoint string, records []T, example T, meta collectionMeta) outputFile {
	return outputFile{Name: name, Path: "objects/" + name + ".jsonl", SchemaPath: "schemas/" + name + ".schema.json", SourceEndpoint: endpoint, Records: anyRecords(records), SchemaRecord: example, Meta: meta}
}

func linkOutput[T any](name string, records []T, example T, meta collectionMeta) outputFile {
	return outputFile{Name: name, Path: "links/" + name + ".jsonl", SchemaPath: "schemas/" + name + ".schema.json", SourceEndpoint: meta.Endpoint, Records: anyRecords(records), SchemaRecord: example, Meta: meta, Link: true}
}

func anyRecords[T any](records []T) []any {
	values := make([]any, len(records))
	for index := range records {
		values[index] = records[index]
	}
	return values
}

func builtBundleFromFiles(files []outputFile) builtBundle {
	built := builtBundle{Files: files, RecordCounts: map[string]int{}, Omitted: map[string]int{}}
	for _, file := range files {
		built.RecordCounts[file.Name] = len(file.Records)
		built.Omitted[file.Name] = file.Meta.Omitted
	}
	return built
}

func setFileTimes(file *outputFile) {
	times := make([]string, 0, len(file.Records))
	for _, record := range file.Records {
		if value := recordTime(record); value != "" {
			times = append(times, value)
		}
	}
	if len(times) == 0 {
		return
	}
	sort.Strings(times)
	file.Meta.FirstRecordTime = times[0]
	file.Meta.LastRecordTime = times[len(times)-1]
}

func recordTime(record any) string {
	switch item := record.(type) {
	case ExportSnapshotRecord:
		return item.CreatedAt
	case SensorRecord:
		return item.LastHeartbeat
	case AssetRecord:
		return item.LastSeen
	case FlowRecord:
		return item.EndedAt
	case AlertRecord:
		return item.LastOccurrence
	case InvestigationRecord:
		return item.LastOccurrence
	case InvestigationEvidenceRecord:
		return item.OccurredAt
	case ScanRecord:
		return item.StartedAt
	case DomainRecord:
		return item.LastSeen
	case SensorObservedFlowLink:
		return item.ObservedAt
	case AssetHasAlertLink:
		return item.ObservedAt
	case InvestigationContainsEvidenceLink:
		return item.OccurredAt
	default:
		return ""
	}
}

func markRelationshipPartial(options Options, collected *collectedSource, meta *collectionMeta, reason string) error {
	meta.Omitted++
	markPartial(meta, reason)
	return acceptPartial(options, collected, reason, errors.New(reason))
}

func sortedByID[T any](items []T, idOf func(T) string) []T {
	result := append([]T(nil), items...)
	sort.Slice(result, func(left, right int) bool { return idOf(result[left]) < idOf(result[right]) })
	return result
}

func addressFamily(raw string) string {
	address, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "unknown"
	}
	if address.Is4() {
		return "ipv4"
	}
	return "ipv6"
}

func endpointScope(local bool) string {
	if local {
		return "local"
	}
	return "remote"
}

func orientationConfidence(inferred bool) string {
	if inferred {
		return "inferred"
	}
	return "observed"
}

func boundedEnumLike(value string, maximum int) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	if len(value) > maximum {
		return "other"
	}
	for index, character := range []byte(value) {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') {
			continue
		}
		if (character == '-' || character == '_' || character == ' ') && index > 0 && index < len(value)-1 {
			continue
		}
		return "other"
	}
	return value
}

func boundedRuleID(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	if len(value) > 256 {
		return "other"
	}
	for index, character := range []byte(value) {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') {
			continue
		}
		if (character == '-' || character == '_' || character == '.' || character == ':') && index > 0 && index < len(value)-1 {
			continue
		}
		return "other"
	}
	return value
}

func boundedSoftwareVersion(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "unknown"
	}
	if len(value) > 128 {
		return "unknown"
	}
	for index, character := range []byte(value) {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9') {
			continue
		}
		if (character == '-' || character == '_' || character == '.' || character == '+') && index > 0 && index < len(value)-1 {
			continue
		}
		return "unknown"
	}
	return value
}

func detectorFamily(ruleID string) string {
	ruleID = boundedRuleID(ruleID)
	if family, _, found := strings.Cut(ruleID, "."); found {
		return boundedEnumLike(family, 64)
	}
	return boundedEnumLike(ruleID, 64)
}

func clampConfidence(value float64) float64 {
	if value < 0 {
		return 0
	}
	if value > 1 {
		return 1
	}
	return value
}

func boundedPriority(value int) int {
	if value < 0 {
		return 0
	}
	if value > 100 {
		return 100
	}
	return value
}

func normalizedCountryCode(value string) string {
	value = strings.ToUpper(strings.TrimSpace(value))
	if len(value) != 2 {
		return ""
	}
	for _, character := range value {
		if character < 'A' || character > 'Z' {
			return ""
		}
	}
	return value
}

func selectedClassification(values []contracts.TrafficClassification) (string, float64) {
	values = append([]contracts.TrafficClassification(nil), values...)
	sort.Slice(values, func(left, right int) bool {
		if values[left].Confidence != values[right].Confidence {
			return values[left].Confidence > values[right].Confidence
		}
		leftKey := values[left].Category + "\x00" + values[left].Service
		rightKey := values[right].Category + "\x00" + values[right].Service
		return leftKey < rightKey
	})
	if len(values) == 0 {
		return "", 0
	}
	category := boundedEnumLike(values[0].Category, 64)
	service := boundedEnumLike(values[0].Service, 128)
	if category == "" {
		return service, clampConfidence(values[0].Confidence)
	}
	if service == "" {
		return category, clampConfidence(values[0].Confidence)
	}
	return category + ":" + service, clampConfidence(values[0].Confidence)
}

func selectedCount(values []contracts.DomainAttribution) int {
	seen := map[string]bool{}
	for _, value := range values {
		if value.Selected && value.NormalizedDomain != "" {
			seen[strings.ToLower(strings.TrimSpace(value.NormalizedDomain))] = true
		}
	}
	return len(seen)
}

func unambiguousSelectedAttribution(values []contracts.DomainAttribution) *contracts.DomainAttribution {
	selected := []contracts.DomainAttribution{}
	seen := map[string]bool{}
	for _, value := range values {
		domain := strings.ToLower(strings.TrimSpace(value.NormalizedDomain))
		if !value.Selected || domain == "" || seen[domain] {
			continue
		}
		seen[domain] = true
		value.NormalizedDomain = domain
		selected = append(selected, value)
	}
	if len(selected) != 1 {
		return nil
	}
	return &selected[0]
}

func attributionTTLValid(value contracts.DomainAttribution) bool {
	if value.Source != "client-scoped-dns" {
		return true
	}
	return value.ExpiresAt != nil && !value.FlowTime.After(*value.ExpiresAt)
}

func mergeDomain(existing, candidate DomainRecord) DomainRecord {
	if candidate.FirstSeen < existing.FirstSeen {
		existing.FirstSeen = candidate.FirstSeen
	}
	if candidate.LastSeen > existing.LastSeen {
		existing.LastSeen = candidate.LastSeen
	}
	if candidate.Confidence > existing.Confidence {
		existing.Confidence = candidate.Confidence
		existing.AttributionSource = candidate.AttributionSource
	}
	if existing.RegistrableDomainToken == "" {
		existing.RegistrableDomainToken = candidate.RegistrableDomainToken
	}
	if existing.ASN == 0 {
		existing.ASN = candidate.ASN
	}
	if existing.CountryCode == "" {
		existing.CountryCode = candidate.CountryCode
	}
	if existing.CloudProvider == "" {
		existing.CloudProvider = candidate.CloudProvider
	}
	return existing
}

func sanitizedEvidenceKind(value string) string {
	switch boundedEnumLike(value, 64) {
	case "detection", "flow", "asset", "alert", "scan", "sensor":
		return boundedEnumLike(value, 64)
	default:
		return "other"
	}
}

func sanitizedEvidenceSource(value string) string {
	value = boundedEnumLike(value, 64)
	switch {
	case value == "overwatch-rule", value == "active-discovery", value == "host-inspection",
		value == "suricata", value == "zeek", value == "pcap":
		return value
	case strings.HasPrefix(value, "suricata"):
		return "suricata"
	case strings.HasPrefix(value, "zeek"):
		return "zeek"
	case strings.HasPrefix(value, "pcap"):
		return "pcap"
	default:
		return "other"
	}
}
