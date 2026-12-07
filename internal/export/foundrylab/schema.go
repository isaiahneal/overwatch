package foundrylab

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

type jsonSchema struct {
	Schema               string                    `json:"$schema"`
	ID                   string                    `json:"$id"`
	Title                string                    `json:"title"`
	Type                 string                    `json:"type"`
	Properties           map[string]schemaProperty `json:"properties"`
	Required             []string                  `json:"required"`
	AdditionalProperties bool                      `json:"additionalProperties"`
}

type schemaProperty struct {
	Type        string `json:"type"`
	Format      string `json:"format,omitempty"`
	Pattern     string `json:"pattern,omitempty"`
	Description string `json:"description,omitempty"`
}

type outputSchemaDefinition struct {
	Path       string
	SchemaPath string
	Link       bool
	Record     any
}

var outputSchemaDefinitions = map[string]outputSchemaDefinition{
	"export_snapshots":                {Path: "objects/export_snapshots.jsonl", SchemaPath: "schemas/export_snapshots.schema.json", Record: ExportSnapshotRecord{}},
	"sensors":                         {Path: "objects/sensors.jsonl", SchemaPath: "schemas/sensors.schema.json", Record: SensorRecord{}},
	"assets":                          {Path: "objects/assets.jsonl", SchemaPath: "schemas/assets.schema.json", Record: AssetRecord{}},
	"flows":                           {Path: "objects/flows.jsonl", SchemaPath: "schemas/flows.schema.json", Record: FlowRecord{}},
	"alerts":                          {Path: "objects/alerts.jsonl", SchemaPath: "schemas/alerts.schema.json", Record: AlertRecord{}},
	"investigations":                  {Path: "objects/investigations.jsonl", SchemaPath: "schemas/investigations.schema.json", Record: InvestigationRecord{}},
	"investigation_evidence":          {Path: "objects/investigation_evidence.jsonl", SchemaPath: "schemas/investigation_evidence.schema.json", Record: InvestigationEvidenceRecord{}},
	"scans":                           {Path: "objects/scans.jsonl", SchemaPath: "schemas/scans.schema.json", Record: ScanRecord{}},
	"domains":                         {Path: "objects/domains.jsonl", SchemaPath: "schemas/domains.schema.json", Record: DomainRecord{}},
	"sensor_observed_flow":            {Path: "links/sensor_observed_flow.jsonl", SchemaPath: "schemas/sensor_observed_flow.schema.json", Link: true, Record: SensorObservedFlowLink{}},
	"asset_participated_in_flow":      {Path: "links/asset_participated_in_flow.jsonl", SchemaPath: "schemas/asset_participated_in_flow.schema.json", Link: true, Record: AssetParticipatedInFlowLink{}},
	"flow_attributed_to_domain":       {Path: "links/flow_attributed_to_domain.jsonl", SchemaPath: "schemas/flow_attributed_to_domain.schema.json", Link: true, Record: FlowAttributedToDomainLink{}},
	"asset_has_alert":                 {Path: "links/asset_has_alert.jsonl", SchemaPath: "schemas/asset_has_alert.schema.json", Link: true, Record: AssetHasAlertLink{}},
	"investigation_contains_evidence": {Path: "links/investigation_contains_evidence.jsonl", SchemaPath: "schemas/investigation_contains_evidence.schema.json", Link: true, Record: InvestigationContainsEvidenceLink{}},
}

func schemaDefinition(name string) (outputSchemaDefinition, bool) {
	definition, exists := outputSchemaDefinitions[name]
	return definition, exists
}

func marshalSchema(name string, record any) ([]byte, error) {
	typeOf := reflect.TypeOf(record)
	if typeOf.Kind() == reflect.Pointer {
		typeOf = typeOf.Elem()
	}
	if typeOf.Kind() != reflect.Struct {
		return nil, fmt.Errorf("schema %s does not describe an object", name)
	}
	document := jsonSchema{
		Schema:               "https://json-schema.org/draft/2020-12/schema",
		ID:                   name + ".schema.json",
		Title:                "Overwatch Foundry Lab " + name,
		Type:                 "object",
		Properties:           map[string]schemaProperty{},
		Required:             []string{},
		AdditionalProperties: false,
	}
	if err := appendSchemaFields(typeOf, &document); err != nil {
		return nil, err
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode schema %s: %w", name, err)
	}
	return append(encoded, '\n'), nil
}

func appendSchemaFields(typeOf reflect.Type, document *jsonSchema) error {
	for index := 0; index < typeOf.NumField(); index++ {
		field := typeOf.Field(index)
		if field.Anonymous {
			if err := appendSchemaFields(field.Type, document); err != nil {
				return err
			}
			continue
		}
		tag := field.Tag.Get("json")
		name, options, _ := strings.Cut(tag, ",")
		if name == "" || name == "-" {
			continue
		}
		property := schemaProperty{Type: schemaPrimitive(field.Type)}
		if property.Type == "" {
			return fmt.Errorf("schema field %s has unsupported Go type %s", name, field.Type)
		}
		if isTimestampField(name) {
			property.Format = "date-time"
		}
		if isPseudonymField(name) {
			property.Pattern = `^[a-z0-9][a-z0-9._-]*:[0-9a-f]{64}$`
		}
		switch name {
		case "priority_score":
			property.Description = "Bounded heuristic operator priority from 0 through 100; not a probability of compromise."
		case "transactionally_consistent":
			property.Description = "False for Phase 1 because the REST API offers no shared snapshot token."
		case "cutoff_enforced":
			property.Description = "False because source collection endpoints do not accept a common upper cutoff."
		case "source_kind":
			property.Description = "authenticated_rest_api for a live read-only REST export or synthetic_fixture for the offline evaluation fixture."
		case "export_time_basis":
			property.Description = "wall_clock for a live export or fixture_window_upper_bound for deterministic synthetic fixture timestamps."
		case "country_code":
			property.Description = "Approximate routing or registration context; not malicious actor attribution."
		case "ambiguous":
			property.Description = "True means the relationship must not be presented as definitive attribution."
		}
		document.Properties[name] = property
		if !strings.Contains(options, "omitempty") {
			document.Required = append(document.Required, name)
		}
	}
	return nil
}

func isPseudonymField(name string) bool {
	if name == "id" || name == "export_id" || name == "source_record_id" || name == "source_api_version" || name == "source_object_id" || name == "target_object_id" {
		return true
	}
	if strings.HasSuffix(name, "_token") {
		return true
	}
	switch name {
	case "sensor_id", "initiator_asset_id", "responder_asset_id", "domain_id", "asset_id", "primary_asset_id", "investigation_id":
		return true
	default:
		return false
	}
}

func schemaPrimitive(typeOf reflect.Type) string {
	switch typeOf.Kind() {
	case reflect.String:
		return "string"
	case reflect.Bool:
		return "boolean"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "integer"
	case reflect.Float32, reflect.Float64:
		return "number"
	default:
		return ""
	}
}

func isTimestampField(name string) bool {
	return name == "created_at" || name == "requested_from" || name == "requested_to" ||
		name == "effective_from" || name == "effective_to" || name == "export_started_at" ||
		name == "export_completed_at" || strings.HasSuffix(name, "_at") ||
		strings.HasSuffix(name, "_seen") || strings.HasSuffix(name, "_heartbeat") ||
		strings.HasSuffix(name, "_occurrence") || strings.HasSuffix(name, "_delivery")
}
