package foundrylab

import "time"

func buildManifest(options Options, exportID string, startedAt, completedAt time.Time, collected *collectedSource, built builtBundle) Manifest {
	datasets := []DatasetEntry{}
	links := []LinkEntry{}
	complete := len(collected.partialReasons) == 0
	for _, file := range built.Files {
		if !file.Meta.Complete {
			complete = false
		}
		if file.Link {
			links = append(links, LinkEntry{
				Name:           file.Name,
				Path:           file.Path,
				SchemaPath:     file.SchemaPath,
				RecordCount:    len(file.Records),
				OmittedRecords: file.Meta.Omitted,
				Complete:       file.Meta.Complete,
				PartialReason:  file.Meta.PartialReason,
				SourceEndpoint: file.SourceEndpoint,
			})
			continue
		}
		datasets = append(datasets, DatasetEntry{
			Name:             file.Name,
			Path:             file.Path,
			SchemaPath:       file.SchemaPath,
			RecordCount:      len(file.Records),
			OmittedRecords:   file.Meta.Omitted,
			Complete:         file.Meta.Complete,
			PartialReason:    file.Meta.PartialReason,
			SourceEndpoint:   file.SourceEndpoint,
			PagesFetched:     file.Meta.Pages,
			FirstRecordTime:  file.Meta.FirstRecordTime,
			LastRecordTime:   file.Meta.LastRecordTime,
			ProjectionNotice: file.Meta.ProjectionNotice,
		})
	}
	partialReasons := append([]string(nil), collected.partialReasons...)
	warnings := append([]string(nil), collected.warnings...)
	unsupported := []UnsupportedDataset{
		{Name: "detections", Reason: "The REST API exposes no stable Detection resource or exact detail contract; allowlisted detector facts remain represented by Alert."},
		{Name: "services", Reason: "Services are current active projections nested in Asset and expose no stable service ID or service timestamps."},
		{Name: "domain_attribution_history", Reason: "Flow responses expose a bounded selected/best-head projection, not the durable attribution-evidence corpus."},
		{Name: "scan_findings", Reason: "The REST API exposes scan-run summaries and diffs, but no complete scan-finding enumeration endpoint."},
		{Name: "flow_has_alert", Reason: "Alert exposes no formal flow ID field."},
		{Name: "investigation_contains_alert", Reason: "Investigation evidence identifies Detection records, while Alert has a distinct ID and does not expose detection_id."},
		{Name: "scan_discovered_asset", Reason: "Scan responses expose only a discovered count; scan diffs are changes, not complete membership."},
	}
	return Manifest{
		BundleSchemaVersion:       BundleSchemaVersion,
		ExportID:                  exportID,
		CreatedAt:                 formatTime(completedAt),
		ExportStartedAt:           formatTime(startedAt),
		ExportCompletedAt:         formatTime(completedAt),
		RequestedFrom:             formatTime(options.From),
		RequestedTo:               formatTime(options.To),
		EffectiveFrom:             formatTime(options.From),
		EffectiveTo:               formatTime(options.To),
		SourceKind:                options.sourceKind,
		ExportTimeBasis:           options.exportTimeBasis,
		SourceServerVersion:       collected.version.Version,
		SourceAPIVersion:          collected.apiDigest,
		PrivacyMode:               PrivacyMode,
		PseudonymAlgorithm:        PseudonymAlgorithm,
		TransactionallyConsistent: false,
		CutoffEnforced:            false,
		Complete:                  complete,
		PartialReasons:            partialReasons,
		Datasets:                  datasets,
		Links:                     links,
		RecordCounts:              cloneCounts(built.RecordCounts),
		OmittedRecordCounts:       cloneCounts(built.Omitted),
		UnsupportedDatasets:       unsupported,
		Warnings:                  warnings,
		FileChecksums:             map[string]string{},
	}
}

func cloneCounts(values map[string]int) map[string]int {
	copy := make(map[string]int, len(values))
	for name, value := range values {
		copy[name] = value
	}
	return copy
}
