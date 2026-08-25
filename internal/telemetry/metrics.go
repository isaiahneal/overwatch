package telemetry

import (
	"fmt"
	"io"
	"sync/atomic"
)

type Metrics struct {
	IngestedEvents    atomic.Uint64
	DuplicateEvents   atomic.Uint64
	QuarantinedEvents atomic.Uint64
	IngestionErrors   atomic.Uint64
	SSEConnections    atomic.Int64
	ScansScheduled    atomic.Uint64
	ScanFailures      atomic.Uint64
	SpoolOverflows    atomic.Uint64
	RetentionRuns     atomic.Uint64
	RetentionFailures atomic.Uint64
	RetentionDeleted  atomic.Uint64
}

func (metrics *Metrics) WritePrometheus(writer io.Writer) {
	values := []struct {
		name  string
		help  string
		value any
	}{
		{"overwatch_ingested_events_total", "Validated normalized events accepted by the control plane.", metrics.IngestedEvents.Load()},
		{"overwatch_duplicate_events_total", "Idempotent event replays ignored.", metrics.DuplicateEvents.Load()},
		{"overwatch_quarantined_events_total", "Invalid events placed in quarantine.", metrics.QuarantinedEvents.Load()},
		{"overwatch_ingestion_errors_total", "Storage or ingestion failures.", metrics.IngestionErrors.Load()},
		{"overwatch_sse_connections", "Current live-event stream connections.", metrics.SSEConnections.Load()},
		{"overwatch_scans_scheduled_total", "Authorized scan runs accepted.", metrics.ScansScheduled.Load()},
		{"overwatch_scan_failures_total", "Scan runs ending in failure.", metrics.ScanFailures.Load()},
		{"overwatch_spool_overflows_total", "Sensor events rejected because the disk spool was full.", metrics.SpoolOverflows.Load()},
		{"overwatch_retention_runs_total", "Completed retention jobs.", metrics.RetentionRuns.Load()},
		{"overwatch_retention_failures_total", "Failed retention jobs.", metrics.RetentionFailures.Load()},
		{"overwatch_retention_deleted_rows_total", "Rows deleted by retention jobs.", metrics.RetentionDeleted.Load()},
	}
	for _, value := range values {
		_, _ = fmt.Fprintf(writer, "# HELP %s %s\n# TYPE %s gauge\n%s %v\n", value.name, value.help, value.name, value.name, value.value)
	}
}
