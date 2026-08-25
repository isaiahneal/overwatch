package apidocs

import (
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type contractSchema struct {
	Reference  string                    `yaml:"$ref"`
	Type       string                    `yaml:"type"`
	Required   []string                  `yaml:"required"`
	Properties map[string]contractSchema `yaml:"properties"`
	Items      *contractSchema           `yaml:"items"`
}

type contractMediaType struct {
	Schema contractSchema `yaml:"schema"`
}

type contractResponse struct {
	Reference   string                       `yaml:"$ref"`
	Description string                       `yaml:"description"`
	Headers     map[string]any               `yaml:"headers"`
	Content     map[string]contractMediaType `yaml:"content"`
}

type contractRequestBody struct {
	Required bool                         `yaml:"required"`
	Content  map[string]contractMediaType `yaml:"content"`
}

type contractOperation struct {
	OperationID string                      `yaml:"operationId"`
	RequestBody contractRequestBody         `yaml:"requestBody"`
	Responses   map[string]contractResponse `yaml:"responses"`
}

type contractPath struct {
	Get    contractOperation `yaml:"get"`
	Patch  contractOperation `yaml:"patch"`
	Post   contractOperation `yaml:"post"`
	Delete contractOperation `yaml:"delete"`
}

type contractDocument struct {
	Paths      map[string]contractPath `yaml:"paths"`
	Components struct {
		Schemas map[string]contractSchema `yaml:"schemas"`
	} `yaml:"components"`
}

func loadContract(t *testing.T) contractDocument {
	t.Helper()
	var document contractDocument
	if err := yaml.Unmarshal([]byte(Document()), &document); err != nil {
		t.Fatal(err)
	}
	return document
}

func assertResponse(t *testing.T, name string, responses map[string]contractResponse, status, schema string) {
	t.Helper()
	response, ok := responses[status]
	if !ok {
		t.Fatalf("%s response %s is undocumented", name, status)
	}
	if schema == "" {
		return
	}
	if strings.HasPrefix(schema, "#/components/responses/") {
		if response.Reference != schema {
			t.Fatalf("%s response %s reference=%q want=%q", name, status, response.Reference, schema)
		}
		return
	}
	if got := response.Content["application/json"].Schema.Reference; got != schema {
		t.Fatalf("%s response %s schema=%q want=%q", name, status, got, schema)
	}
}

func assertRequest(t *testing.T, name string, operation contractOperation, schema string) {
	t.Helper()
	if !operation.RequestBody.Required {
		t.Fatalf("%s request body is not required", name)
	}
	if got := operation.RequestBody.Content["application/json"].Schema.Reference; got != schema {
		t.Fatalf("%s request schema=%q want=%q", name, got, schema)
	}
}

func assertExactKeys[T any](t *testing.T, name string, values map[string]T, want []string) {
	t.Helper()
	got := make([]string, 0, len(values))
	for value := range values {
		got = append(got, value)
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("%s keys=%v want=%v", name, got, want)
	}
}

func assertExactStrings(t *testing.T, name string, got, want []string) {
	t.Helper()
	got = append([]string(nil), got...)
	want = append([]string(nil), want...)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("%s=%v want=%v", name, got, want)
	}
}

func TestGlobalSearchContractDocumentsSuccessValidationAndInternalErrors(t *testing.T) {
	document := loadContract(t)
	responses := document.Paths["/search"].Get.Responses
	assertResponse(t, "global search", responses, "200", "#/components/schemas/SearchResponse")
	assertResponse(t, "global search", responses, "400", "#/components/schemas/APIError")
	assertResponse(t, "global search", responses, "500", "#/components/schemas/APIError")
}

func TestMutationContractsDocumentRequestsSuccessAndErrors(t *testing.T) {
	document := loadContract(t)
	tests := []struct {
		name          string
		operation     contractOperation
		requestSchema string
		responses     map[string]string
	}{
		{name: "asset role", operation: document.Paths["/assets/{id}/role"].Patch, requestSchema: "#/components/schemas/AssetRolePatch", responses: map[string]string{"200": "#/components/schemas/Asset", "400": "#/components/schemas/APIError", "404": "#/components/responses/NotFound", "500": "#/components/schemas/APIError"}},
		{name: "merge asset", operation: document.Paths["/assets/{id}/merge"].Post, requestSchema: "#/components/schemas/MergeAssetInput", responses: map[string]string{"200": "#/components/schemas/IdentityAction", "400": "#/components/schemas/APIError", "404": "#/components/responses/NotFound", "409": "#/components/schemas/APIError", "500": "#/components/schemas/APIError"}},
		{name: "split asset", operation: document.Paths["/assets/{id}/split"].Post, requestSchema: "#/components/schemas/SplitAssetInput", responses: map[string]string{"200": "#/components/schemas/IdentityAction", "400": "#/components/schemas/APIError", "404": "#/components/responses/NotFound", "409": "#/components/schemas/APIError", "500": "#/components/schemas/APIError"}},
		{name: "update alert", operation: document.Paths["/alerts/{id}/{action}"].Post, requestSchema: "#/components/schemas/LifecycleActionInput", responses: map[string]string{"200": "#/components/schemas/Alert", "400": "#/components/schemas/APIError", "404": "#/components/responses/NotFound", "500": "#/components/schemas/APIError"}},
		{name: "update investigation", operation: document.Paths["/investigations/{id}/{action}"].Post, requestSchema: "#/components/schemas/LifecycleActionInput", responses: map[string]string{"200": "#/components/schemas/Investigation", "400": "#/components/schemas/APIError", "404": "#/components/responses/NotFound", "500": "#/components/schemas/APIError"}},
		{name: "create suppression", operation: document.Paths["/suppressions"].Post, requestSchema: "#/components/schemas/CreateSuppressionInput", responses: map[string]string{"201": "#/components/schemas/Suppression", "400": "#/components/schemas/APIError", "404": "#/components/responses/NotFound", "500": "#/components/schemas/APIError"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertRequest(t, test.name, test.operation, test.requestSchema)
			for status, schema := range test.responses {
				assertResponse(t, test.name, test.operation.Responses, status, schema)
			}
		})
	}
	deleteResponses := document.Paths["/suppressions/{id}"].Delete.Responses
	assertResponse(t, "delete suppression", deleteResponses, "204", "")
	assertResponse(t, "delete suppression", deleteResponses, "404", "#/components/responses/NotFound")
	assertResponse(t, "delete suppression", deleteResponses, "500", "#/components/schemas/APIError")
}

func TestScanAndAuthenticationMutationContractsMatchRuntime(t *testing.T) {
	document := loadContract(t)
	tests := []struct {
		name          string
		operation     contractOperation
		requestSchema string
		successStatus string
		successSchema string
		errors        map[string]string
		retryStatus   string
	}{
		{
			name:          "schedule scan",
			operation:     document.Paths["/scans"].Post,
			requestSchema: "#/components/schemas/ScheduleScanInput",
			successStatus: "202",
			successSchema: "#/components/schemas/ScanRun",
			errors: map[string]string{
				"400": "#/components/schemas/APIError",
				"401": "#/components/responses/Unauthorized",
				"403": "#/components/responses/Forbidden",
				"415": "#/components/responses/UnsupportedMediaType",
				"500": "#/components/schemas/APIError",
				"503": "#/components/schemas/APIError",
			},
			retryStatus: "503",
		},
		{
			name:          "cancel scan",
			operation:     document.Paths["/scans/{id}/cancel"].Post,
			requestSchema: "#/components/schemas/EmptyObject",
			successStatus: "202",
			successSchema: "#/components/schemas/CancelScanResponse",
			errors: map[string]string{
				"401": "#/components/responses/Unauthorized",
				"403": "#/components/responses/Forbidden",
				"404": "#/components/responses/NotFound",
				"415": "#/components/responses/UnsupportedMediaType",
				"500": "#/components/schemas/APIError",
			},
		},
		{
			name:          "operator login",
			operation:     document.Paths["/auth/login"].Post,
			requestSchema: "#/components/schemas/LoginInput",
			successStatus: "200",
			successSchema: "#/components/schemas/AuthSession",
			errors: map[string]string{
				"400": "#/components/schemas/APIError",
				"401": "#/components/responses/Unauthorized",
				"403": "#/components/responses/Forbidden",
				"415": "#/components/responses/UnsupportedMediaType",
				"429": "#/components/schemas/APIError",
				"500": "#/components/schemas/APIError",
			},
			retryStatus: "429",
		},
		{
			name:          "operator logout",
			operation:     document.Paths["/auth/logout"].Post,
			requestSchema: "#/components/schemas/EmptyObject",
			successStatus: "200",
			successSchema: "#/components/schemas/LogoutResponse",
			errors: map[string]string{
				"401": "#/components/responses/Unauthorized",
				"403": "#/components/responses/Forbidden",
				"415": "#/components/responses/UnsupportedMediaType",
				"500": "#/components/schemas/APIError",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertRequest(t, test.name, test.operation, test.requestSchema)
			assertResponse(t, test.name, test.operation.Responses, test.successStatus, test.successSchema)
			for status, schema := range test.errors {
				assertResponse(t, test.name, test.operation.Responses, status, schema)
			}
			if test.retryStatus != "" {
				if _, ok := test.operation.Responses[test.retryStatus].Headers["Retry-After"]; !ok {
					t.Fatalf("%s response %s omits Retry-After", test.name, test.retryStatus)
				}
			}
		})
	}
}

func TestSecurityMiddlewareResponsesAreDocumentedForEveryOperation(t *testing.T) {
	document := loadContract(t)
	operations := map[string]contractOperation{}
	for path, item := range document.Paths {
		for method, operation := range map[string]contractOperation{
			"GET": item.Get, "PATCH": item.Patch, "POST": item.Post, "DELETE": item.Delete,
		} {
			if operation.OperationID != "" {
				operations[method+" "+path] = operation
			}
		}
	}
	for route, operation := range operations {
		if route != "GET /auth/session" {
			assertResponse(t, route, operation.Responses, "401", "#/components/responses/Unauthorized")
		}
	}
	jsonMutations := []string{
		"PATCH /assets/{id}/role",
		"POST /assets/{id}/merge",
		"POST /assets/{id}/split",
		"POST /alerts/{id}/{action}",
		"POST /investigations/{id}/{action}",
		"POST /suppressions",
		"POST /scans",
		"POST /scans/{id}/cancel",
		"POST /auth/login",
		"POST /auth/logout",
	}
	for _, route := range jsonMutations {
		operation := operations[route]
		assertResponse(t, route, operation.Responses, "403", "#/components/responses/Forbidden")
		assertResponse(t, route, operation.Responses, "415", "#/components/responses/UnsupportedMediaType")
	}
	assertResponse(t, "event ingestion", operations["POST /events"].Responses, "403", "#/components/schemas/APIError")
	assertResponse(t, "event ingestion", operations["POST /events"].Responses, "415", "#/components/schemas/APIError")
	assertResponse(t, "delete suppression", operations["DELETE /suppressions/{id}"].Responses, "403", "#/components/responses/Forbidden")
}

func TestQueryContractsDocumentTypedSuccessValidationAndInternalErrors(t *testing.T) {
	document := loadContract(t)
	tests := []struct {
		name      string
		operation contractOperation
		responses map[string]string
	}{
		{name: "list assets", operation: document.Paths["/assets"].Get, responses: map[string]string{"200": "#/components/schemas/AssetPage", "400": "#/components/schemas/APIError", "500": "#/components/schemas/APIError"}},
		{name: "asset timeline", operation: document.Paths["/assets/{id}/timeline"].Get, responses: map[string]string{"200": "#/components/schemas/TimelinePage", "400": "#/components/schemas/APIError", "404": "#/components/responses/NotFound", "500": "#/components/schemas/APIError"}},
		{name: "list flows", operation: document.Paths["/flows"].Get, responses: map[string]string{"200": "#/components/schemas/FlowPage", "400": "#/components/schemas/APIError", "500": "#/components/schemas/APIError"}},
		{name: "list alerts", operation: document.Paths["/alerts"].Get, responses: map[string]string{"200": "#/components/schemas/AlertPage", "400": "#/components/schemas/APIError", "500": "#/components/schemas/APIError"}},
		{name: "list investigations", operation: document.Paths["/investigations"].Get, responses: map[string]string{"200": "#/components/schemas/InvestigationPage", "400": "#/components/schemas/APIError", "500": "#/components/schemas/APIError"}},
		{name: "investigation evidence", operation: document.Paths["/investigations/{id}/evidence"].Get, responses: map[string]string{"200": "#/components/schemas/InvestigationEvidencePage", "400": "#/components/schemas/APIError", "404": "#/components/responses/NotFound", "500": "#/components/schemas/APIError"}},
		{name: "list suppressions", operation: document.Paths["/suppressions"].Get, responses: map[string]string{"200": "#/components/schemas/SuppressionPage", "400": "#/components/schemas/APIError", "500": "#/components/schemas/APIError"}},
		{name: "list scans", operation: document.Paths["/scans"].Get, responses: map[string]string{"200": "#/components/schemas/ScanPage", "400": "#/components/schemas/APIError", "500": "#/components/schemas/APIError"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for status, schema := range test.responses {
				assertResponse(t, test.name, test.operation.Responses, status, schema)
			}
		})
	}

	details := []struct {
		name      string
		operation contractOperation
		schema    string
	}{
		{name: "get asset", operation: document.Paths["/assets/{id}"].Get, schema: "#/components/schemas/Asset"},
		{name: "get flow", operation: document.Paths["/flows/{id}"].Get, schema: "#/components/schemas/Flow"},
		{name: "get alert", operation: document.Paths["/alerts/{id}"].Get, schema: "#/components/schemas/Alert"},
		{name: "get investigation", operation: document.Paths["/investigations/{id}"].Get, schema: "#/components/schemas/Investigation"},
		{name: "get scan", operation: document.Paths["/scans/{id}"].Get, schema: "#/components/schemas/ScanRun"},
	}
	for _, detail := range details {
		assertResponse(t, detail.name, detail.operation.Responses, "200", detail.schema)
		assertResponse(t, detail.name, detail.operation.Responses, "404", "#/components/responses/NotFound")
		assertResponse(t, detail.name, detail.operation.Responses, "500", "#/components/schemas/APIError")
	}
	if description := document.Paths["/investigations/{id}"].Get.Responses["500"].Description; !strings.Contains(description, "Investigation lookup") || strings.Contains(description, "Scan lookup") {
		t.Fatalf("investigation lookup 500 description is misplaced: %q", description)
	}
}

func TestRemainingQueryContractsMatchRuntime(t *testing.T) {
	document := loadContract(t)
	tests := []struct {
		name      string
		operation contractOperation
		schema    string
		errors    map[string]string
	}{
		{name: "version", operation: document.Paths["/version"].Get, schema: "#/components/schemas/VersionInfo", errors: map[string]string{"401": "#/components/responses/Unauthorized"}},
		{name: "summary", operation: document.Paths["/summary"].Get, schema: "#/components/schemas/Summary", errors: map[string]string{"401": "#/components/responses/Unauthorized", "500": "#/components/schemas/APIError"}},
		{name: "scan difference", operation: document.Paths["/scans/{id}/diff"].Get, schema: "#/components/schemas/ScanDiff", errors: map[string]string{"401": "#/components/responses/Unauthorized", "404": "#/components/responses/NotFound", "500": "#/components/schemas/APIError"}},
		{name: "discovery suggestions", operation: document.Paths["/discovery/suggestions"].Get, schema: "#/components/schemas/NetworkSuggestionResponse", errors: map[string]string{"401": "#/components/responses/Unauthorized", "500": "#/components/schemas/APIError"}},
		{name: "sensors", operation: document.Paths["/sensors"].Get, schema: "#/components/schemas/SensorResponse", errors: map[string]string{"401": "#/components/responses/Unauthorized", "500": "#/components/schemas/APIError"}},
		{name: "datasets", operation: document.Paths["/datasets"].Get, schema: "#/components/schemas/DatasetResponse", errors: map[string]string{"401": "#/components/responses/Unauthorized", "500": "#/components/schemas/APIError"}},
		{name: "privacy", operation: document.Paths["/privacy"].Get, schema: "#/components/schemas/PrivacySummary", errors: map[string]string{"401": "#/components/responses/Unauthorized", "500": "#/components/schemas/APIError"}},
		{name: "redacted config", operation: document.Paths["/config"].Get, schema: "#/components/schemas/RedactedConfig", errors: map[string]string{"401": "#/components/responses/Unauthorized"}},
		{name: "auth session", operation: document.Paths["/auth/session"].Get, schema: "#/components/schemas/AuthSession", errors: map[string]string{"500": "#/components/schemas/APIError", "503": "#/components/schemas/APIError"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertResponse(t, test.name, test.operation.Responses, "200", test.schema)
			for status, schema := range test.errors {
				assertResponse(t, test.name, test.operation.Responses, status, schema)
			}
		})
	}

	stream := document.Paths["/events/stream"].Get.Responses["200"]
	if got := stream.Content["text/event-stream"].Schema.Type; got != "string" {
		t.Fatalf("event stream response type=%q want=string", got)
	}
	openAPI := document.Paths["/openapi.yaml"].Get.Responses["200"]
	if got := openAPI.Content["application/yaml"].Schema.Type; got != "string" {
		t.Fatalf("OpenAPI document response type=%q want=string", got)
	}
}

func TestEventIngestionContractDocumentsFullRequestSuccessAndRuntimeErrors(t *testing.T) {
	document := loadContract(t)
	operation := document.Paths["/events"].Post
	assertRequest(t, "event ingestion", operation, "#/components/schemas/Event")
	responses := map[string]string{
		"202": "#/components/schemas/IngestResult",
		"400": "#/components/schemas/APIError",
		"401": "#/components/responses/Unauthorized",
		"403": "#/components/schemas/APIError",
		"413": "#/components/schemas/APIError",
		"415": "#/components/schemas/APIError",
		"422": "#/components/schemas/APIError",
		"429": "#/components/schemas/APIError",
		"500": "#/components/schemas/APIError",
	}
	for status, schema := range responses {
		assertResponse(t, "event ingestion", operation.Responses, status, schema)
	}
	if _, ok := operation.Responses["429"].Headers["Retry-After"]; !ok {
		t.Fatal("event ingestion 429 response omits Retry-After")
	}
}

func TestAssetAndEventSchemasMatchPublicContracts(t *testing.T) {
	document := loadContract(t)
	asset := document.Components.Schemas["Asset"]
	assetProperties := []string{"id", "display_name", "user_label", "device_type", "role", "this_device", "vendor", "identity_confidence", "confidence_reason", "identity_evidence", "first_seen", "last_seen", "macs", "ips", "hostnames", "services", "tags"}
	assertExactKeys(t, "Asset properties", asset.Properties, assetProperties)
	assertExactStrings(t, "Asset required", asset.Required, []string{"id", "display_name", "device_type", "role", "this_device", "identity_confidence", "confidence_reason", "identity_evidence", "first_seen", "last_seen", "macs", "ips", "hostnames", "services", "tags"})
	if got := asset.Properties["role"].Reference; got != "#/components/schemas/AssetRole" {
		t.Fatalf("Asset role schema=%q", got)
	}
	if got := asset.Properties["identity_evidence"].Items.Reference; got != "#/components/schemas/Evidence" {
		t.Fatalf("Asset identity evidence schema=%q", got)
	}
	if got := asset.Properties["services"].Items.Reference; got != "#/components/schemas/Service" {
		t.Fatalf("Asset service schema=%q", got)
	}

	event := document.Components.Schemas["Event"]
	eventProperties := []string{"schema_version", "event_id", "idempotency_key", "sensor_id", "kind", "observed_at", "interface", "vlan", "ip_version", "transport", "source", "destination", "packets", "bytes", "tcp_flags", "direction", "observation_source", "community_id", "ja4", "partial", "capture_complete", "flush_reason", "service", "health", "host", "evidence", "metadata"}
	assertExactKeys(t, "Event properties", event.Properties, eventProperties)
	assertExactStrings(t, "Event required", event.Required, []string{"schema_version", "event_id", "idempotency_key", "sensor_id", "kind", "observed_at", "evidence"})
	wantReferences := map[string]string{
		"event_id":        "#/components/schemas/EventIdentifier",
		"idempotency_key": "#/components/schemas/EventIdentifier",
		"sensor_id":       "#/components/schemas/SensorID",
		"kind":            "#/components/schemas/EventKind",
		"source":          "#/components/schemas/EventEndpoint",
		"destination":     "#/components/schemas/EventEndpoint",
		"service":         "#/components/schemas/Service",
		"health":          "#/components/schemas/SensorHealthEvent",
		"host":            "#/components/schemas/HostObservation",
	}
	for property, want := range wantReferences {
		if got := event.Properties[property].Reference; got != want {
			t.Fatalf("Event %s schema=%q want=%q", property, got, want)
		}
	}
	if got := event.Properties["evidence"].Items.Reference; got != "#/components/schemas/Evidence" {
		t.Fatalf("Event evidence schema=%q", got)
	}

	ingest := document.Components.Schemas["IngestResult"]
	assertExactKeys(t, "IngestResult properties", ingest.Properties, []string{"duplicate", "asset_id", "flow_id", "alert_id"})
	assertExactStrings(t, "IngestResult required", ingest.Required, []string{"duplicate"})
}

func TestRuntimeResponseAndRequestSchemasMatchPublicShapes(t *testing.T) {
	document := loadContract(t)
	tests := []struct {
		name       string
		properties []string
		required   []string
	}{
		{name: "VersionInfo", properties: []string{"product", "version", "go_version", "os", "arch"}, required: []string{"product", "version", "go_version", "os", "arch"}},
		{name: "Summary", properties: []string{"active_assets", "new_assets", "open_alerts", "critical_alerts", "recent_scans", "sensor_packet_drops", "generated_at"}, required: []string{"active_assets", "new_assets", "open_alerts", "critical_alerts", "recent_scans", "sensor_packet_drops", "generated_at"}},
		{name: "LoginInput", properties: []string{"password"}, required: []string{"password"}},
		{name: "CancelScanResponse", properties: []string{"status"}, required: []string{"status"}},
		{name: "LogoutResponse", properties: []string{"logged_out"}, required: []string{"logged_out"}},
		{name: "NetworkSuggestion", properties: []string{"interface", "address", "cidr"}, required: []string{"interface", "address", "cidr"}},
		{name: "NetworkSuggestionResponse", properties: []string{"items"}, required: []string{"items"}},
		{name: "DatasetState", properties: []string{"name", "type", "source", "local_path", "format", "version", "checksum", "downloaded_at", "imported_at", "last_validated_at", "last_update_attempt", "last_error", "expires_at", "stale", "record_count", "valid"}, required: []string{"name", "type", "source", "local_path", "format", "stale", "valid"}},
		{name: "AuthSession", properties: []string{"enabled", "authenticated", "actor", "expires_at", "csrf_token"}, required: []string{"enabled", "authenticated"}},
	}
	for _, test := range tests {
		schema := document.Components.Schemas[test.name]
		assertExactKeys(t, test.name+" properties", schema.Properties, test.properties)
		assertExactStrings(t, test.name+" required", schema.Required, test.required)
	}
}

func TestRedactedConfigSchemaMatchesReturnedConfigShape(t *testing.T) {
	document := loadContract(t)
	tests := []struct {
		name       string
		properties []string
	}{
		{name: "RedactedConfig", properties: []string{"config_version", "server", "database", "sensor", "capture", "authorized_scopes", "scan_profiles", "detections", "retention", "privacy", "telemetry", "authentication", "ai", "adapters", "enrichment", "threat_intelligence", "host_intelligence"}},
		{name: "ServerConfig", properties: []string{"listen_address", "public_base_url", "tls_certificate_file", "tls_private_key_file", "read_timeout", "write_timeout", "request_body_limit_bytes"}},
		{name: "DatabaseConfig", properties: []string{"url", "max_connections", "min_connections"}},
		{name: "SensorConfig", properties: []string{"id", "name", "coverage_mode", "control_plane_url", "spool_directory", "spool_max_bytes", "queue_capacity"}},
		{name: "CaptureConfig", properties: []string{"interface", "promiscuous", "payload_retention", "http_metadata"}},
		{name: "ScanProfileConfig", properties: []string{"timeout", "batch_size", "max_parallel_batches", "service_detection"}},
		{name: "DetectionsConfig", properties: []string{"rules"}},
		{name: "RetentionConfig", properties: []string{"observations_days", "flows_days", "audit_days"}},
		{name: "PrivacyConfig", properties: []string{"retain_payloads", "retain_http_metadata", "redact_domains"}},
		{name: "TelemetryConfig", properties: []string{"enabled", "path"}},
		{name: "AuthenticationConfig", properties: []string{"sensor_tokens", "operator_enabled", "session_ttl", "max_sessions"}},
		{name: "AIConfig", properties: []string{"enabled", "provider", "model"}},
		{name: "AdapterConfig", properties: []string{"enabled"}},
		{name: "AdaptersConfig", properties: []string{"zeek", "suricata"}},
		{name: "GeoIPConfig", properties: []string{"database_path", "source"}},
		{name: "DatasetFileConfig", properties: []string{"path", "source"}},
		{name: "EnrichmentConfig", properties: []string{"geoip", "asn", "oui", "public_suffix", "cloud_ranges", "max_dataset_bytes", "dataset_max_age"}},
		{name: "ThreatIntelligenceConfig", properties: []string{"watched_country_codes"}},
		{name: "HostIntelligenceConfig", properties: []string{"enabled", "interval", "watch_paths", "max_processes", "max_files", "hash_max_bytes"}},
	}
	for _, test := range tests {
		schema := document.Components.Schemas[test.name]
		assertExactKeys(t, test.name+" properties", schema.Properties, test.properties)
		assertExactStrings(t, test.name+" required", schema.Required, test.properties)
	}

	config := document.Components.Schemas["RedactedConfig"]
	wantReferences := map[string]string{
		"server":              "#/components/schemas/ServerConfig",
		"database":            "#/components/schemas/DatabaseConfig",
		"sensor":              "#/components/schemas/SensorConfig",
		"capture":             "#/components/schemas/CaptureConfig",
		"detections":          "#/components/schemas/DetectionsConfig",
		"retention":           "#/components/schemas/RetentionConfig",
		"privacy":             "#/components/schemas/PrivacyConfig",
		"telemetry":           "#/components/schemas/TelemetryConfig",
		"authentication":      "#/components/schemas/AuthenticationConfig",
		"ai":                  "#/components/schemas/AIConfig",
		"adapters":            "#/components/schemas/AdaptersConfig",
		"enrichment":          "#/components/schemas/EnrichmentConfig",
		"threat_intelligence": "#/components/schemas/ThreatIntelligenceConfig",
		"host_intelligence":   "#/components/schemas/HostIntelligenceConfig",
	}
	for property, want := range wantReferences {
		if got := config.Properties[property].Reference; got != want {
			t.Fatalf("RedactedConfig %s schema=%q want=%q", property, got, want)
		}
	}
}

func TestImplementedOperationSetMatchesRuntimeRoutes(t *testing.T) {
	document := loadContract(t)
	got := map[string]string{}
	for path, item := range document.Paths {
		for method, operation := range map[string]contractOperation{
			"GET": item.Get, "PATCH": item.Patch, "POST": item.Post, "DELETE": item.Delete,
		} {
			if operation.OperationID != "" {
				got[method+" "+path] = operation.OperationID
			}
		}
	}
	want := map[string]string{
		"GET /version":                       "getVersion",
		"GET /summary":                       "getSummary",
		"GET /assets":                        "listAssets",
		"GET /assets/{id}":                   "getAsset",
		"PATCH /assets/{id}/role":            "updateAssetRole",
		"GET /assets/{id}/timeline":          "getAssetTimeline",
		"POST /assets/{id}/merge":            "mergeAssetIdentity",
		"POST /assets/{id}/split":            "splitAssetIdentity",
		"GET /flows":                         "listFlows",
		"GET /flows/{id}":                    "getFlow",
		"GET /alerts":                        "listAlerts",
		"GET /alerts/{id}":                   "getAlert",
		"POST /alerts/{id}/{action}":         "updateAlert",
		"GET /investigations":                "listInvestigations",
		"GET /investigations/{id}":           "getInvestigation",
		"GET /investigations/{id}/evidence":  "listInvestigationEvidence",
		"POST /investigations/{id}/{action}": "updateInvestigation",
		"GET /search":                        "globalSearch",
		"GET /suppressions":                  "listSuppressions",
		"POST /suppressions":                 "createSuppression",
		"DELETE /suppressions/{id}":          "deleteSuppression",
		"GET /scans":                         "listScans",
		"POST /scans":                        "scheduleScan",
		"POST /scans/{id}/cancel":            "cancelScan",
		"GET /scans/{id}":                    "getScan",
		"GET /scans/{id}/diff":               "getScanDiff",
		"GET /discovery/suggestions":         "listDiscoverySuggestions",
		"GET /sensors":                       "listSensors",
		"GET /datasets":                      "listDatasets",
		"GET /privacy":                       "getPrivacySummary",
		"POST /events":                       "ingestEvent",
		"GET /events/stream":                 "streamEvents",
		"GET /config":                        "getPublicConfig",
		"GET /openapi.yaml":                  "getOpenAPI",
		"GET /auth/session":                  "getAuthSession",
		"POST /auth/login":                   "operatorLogin",
		"POST /auth/logout":                  "operatorLogout",
	}
	assertExactKeys(t, "implemented operations", got, func() []string {
		keys := make([]string, 0, len(want))
		for key := range want {
			keys = append(keys, key)
		}
		return keys
	}())
	for route, operationID := range want {
		if got[route] != operationID {
			t.Fatalf("%s operationId=%q want=%q", route, got[route], operationID)
		}
	}
}

func TestAllLocalComponentReferencesResolve(t *testing.T) {
	var document map[string]any
	if err := yaml.Unmarshal([]byte(Document()), &document); err != nil {
		t.Fatal(err)
	}
	var walk func(any)
	walk = func(value any) {
		switch typed := value.(type) {
		case map[string]any:
			for key, child := range typed {
				if key == "$ref" {
					reference, ok := child.(string)
					if !ok || !strings.HasPrefix(reference, "#/components/") {
						continue
					}
					current := any(document)
					for _, segment := range strings.Split(strings.TrimPrefix(reference, "#/"), "/") {
						mapping, ok := current.(map[string]any)
						if !ok {
							t.Errorf("reference %q traverses a non-object at %q", reference, segment)
							break
						}
						current, ok = mapping[segment]
						if !ok {
							t.Errorf("reference %q is unresolved", reference)
							break
						}
					}
				}
				walk(child)
			}
		case []any:
			for _, child := range typed {
				walk(child)
			}
		}
	}
	walk(document)
}
