package events

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

var safeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
var advertisingIdentifierHash = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

var safeMetadataRetentionFlags = map[string]struct{}{
	"content_retained":             {},
	"payload_retained":             {},
	"process_arguments_retained":   {},
	"process_environment_retained": {},
}

var forbiddenMetadataKeyFragments = []string{
	"rawpacket",
	"packetpayload",
	"packetbytes",
	"packetdata",
	"payload",
	"body",
	"filecontent",
	"messagecontent",
	"advertisingid",
	"idfa",
	"gaid",
	"aaid",
	"credential",
	"password",
	"passwd",
	"passphrase",
	"argv",
	"arguments",
	"cmdline",
	"commandline",
	"environment",
	"environ",
}

// CanonicalMAC48 parses a link-layer address, rejects non-MAC-48 formats such
// as EUI-64, and returns PostgreSQL macaddr's canonical lower-case form.
func CanonicalMAC48(raw string) (string, error) {
	hardware, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(hardware) != 6 {
		return "", errors.New("must be a 48-bit MAC address")
	}
	return strings.ToLower(hardware.String()), nil
}

func Validate(event contracts.Event, now time.Time) error {
	var problems []error
	if event.SchemaVersion != contracts.SchemaVersion {
		problems = append(problems, fmt.Errorf("schema_version must be %d", contracts.SchemaVersion))
	}
	for label, value := range map[string]string{"event_id": event.EventID, "idempotency_key": event.IdempotencyKey, "sensor_id": event.SensorID} {
		if !safeID.MatchString(value) {
			problems = append(problems, fmt.Errorf("%s is missing or invalid", label))
		}
	}
	if event.ObservedAt.IsZero() || event.ObservedAt.After(now.Add(10*time.Minute)) {
		problems = append(problems, errors.New("observed_at is missing or implausibly far in the future"))
	}
	if len(event.Observation) > 128 {
		problems = append(problems, errors.New("observation_source exceeds 128 characters"))
	}
	if len(event.Interface) > 128 || len(event.Transport) > 32 || len(event.Direction) > 32 || len(event.Source.Hostname) > 253 || len(event.Destination.Hostname) > 253 {
		problems = append(problems, errors.New("event endpoint or transport metadata exceeds bounded limits"))
	}
	if event.CommunityID != "" && len(event.CommunityID) > 192 {
		problems = append(problems, errors.New("community_id exceeds 192 characters"))
	}
	if event.JA4 != "" && (len(event.JA4) < 8 || len(event.JA4) > 192) {
		problems = append(problems, errors.New("ja4 length is invalid"))
	}
	allowedFlushReasons := map[string]bool{"": true, "idle-timeout": true, "active-timeout": true, "capacity": true, "shutdown": true, "manual": true}
	if !allowedFlushReasons[event.FlushReason] {
		problems = append(problems, errors.New("flush_reason is unsupported"))
	}
	if event.Partial && event.CaptureComplete {
		problems = append(problems, errors.New("a partial flow cannot be capture_complete"))
	}
	if event.VLAN < 0 || event.VLAN > 4095 {
		problems = append(problems, errors.New("vlan must be between 0 and 4095"))
	}
	if event.IPVersion != 0 && event.IPVersion != 4 && event.IPVersion != 6 {
		problems = append(problems, errors.New("ip_version must be 0, 4, or 6"))
	}
	if event.Packets > math.MaxInt64 || event.Bytes > math.MaxInt64 {
		problems = append(problems, errors.New("packet and byte counters exceed the storage limit"))
	}
	if event.Source.MAC != "" {
		if _, err := CanonicalMAC48(event.Source.MAC); err != nil {
			problems = append(problems, fmt.Errorf("source.mac %w", err))
		}
	}
	if event.Destination.MAC != "" {
		if _, err := CanonicalMAC48(event.Destination.MAC); err != nil {
			problems = append(problems, fmt.Errorf("destination.mac %w", err))
		}
	}
	switch event.Kind {
	case contracts.EventNetworkObservation, contracts.EventServiceObservation:
		if event.Source.IP == "" && event.Source.MAC == "" {
			problems = append(problems, errors.New("network event requires a source IP or MAC"))
		}
		if event.Source.IP != "" && net.ParseIP(event.Source.IP) == nil {
			problems = append(problems, errors.New("source.ip is invalid"))
		}
		if event.Destination.IP != "" && net.ParseIP(event.Destination.IP) == nil {
			problems = append(problems, errors.New("destination.ip is invalid"))
		}
		if event.Kind == contracts.EventServiceObservation && event.Service == nil {
			problems = append(problems, errors.New("service observation requires service"))
		} else if event.Service != nil {
			if event.Service.Port == 0 || strings.TrimSpace(event.Service.Protocol) == "" || len(event.Service.Protocol) > 32 || strings.TrimSpace(event.Service.Name) == "" || len(event.Service.Name) > 256 || len(event.Service.Product) > 512 || len(event.Service.Version) > 512 || len(event.Service.ExtraInfo) > 2048 || event.Service.Confidence < 0 || event.Service.Confidence > 100 {
				problems = append(problems, errors.New("service fields are outside bounded storage limits"))
			}
		}
	case contracts.EventSensorHealth:
		if event.Health == nil {
			problems = append(problems, errors.New("sensor health event requires health"))
		} else {
			allowedCaptureStates := map[string]bool{"unknown": true, "ready": true, "running": true, "degraded": true, "stopped": true, "unavailable": true}
			if !allowedCaptureStates[event.Health.CaptureState] {
				problems = append(problems, errors.New("sensor health capture_state is invalid"))
			}
			if event.Health.CoverageMode != "" && !event.Health.CoverageMode.Valid() {
				problems = append(problems, errors.New("sensor health coverage_mode is invalid"))
			}
			if len(event.Health.Capabilities) > 32 || event.Health.FlowTableEntries < 0 || event.Health.FlowTableEntries > math.MaxInt32 || event.Health.FlowTableCapacity < 0 || event.Health.FlowTableCapacity > math.MaxInt32 || event.Health.FlowTableEntries > event.Health.FlowTableCapacity && event.Health.FlowTableCapacity > 0 || event.Health.EventQueueEntries < 0 || event.Health.EventQueueEntries > math.MaxInt32 || event.Health.EventQueueCapacity < 0 || event.Health.EventQueueCapacity > math.MaxInt32 || event.Health.EventQueueEntries > event.Health.EventQueueCapacity && event.Health.EventQueueCapacity > 0 || event.Health.SpoolBytes < 0 || event.Health.SpoolCapacityBytes < 0 || event.Health.CaptureToIngestionLagMS < 0 || event.Health.PacketDrops > math.MaxInt64 || event.Health.DecodeFailures > math.MaxInt64 || event.Health.CapacityFlowFlushes > math.MaxInt64 || event.Health.SpoolRejectedEvents > math.MaxInt64 || math.IsNaN(event.Health.PacketRate) || math.IsInf(event.Health.PacketRate, 0) || event.Health.PacketRate < 0 {
				problems = append(problems, errors.New("sensor health counters or capabilities are outside bounded limits"))
			}
		}
	case contracts.EventHostObservation:
		if event.Host == nil {
			problems = append(problems, errors.New("host observation requires host metadata"))
		} else {
			if event.Host.Type == "" || len(event.Host.Type) > 64 || event.Host.Subject == "" || len(event.Host.Subject) > 1024 {
				problems = append(problems, errors.New("host observation type or subject is invalid"))
			}
			if event.Host.PID < 0 || event.Host.ParentPID < 0 || event.Host.UID < 0 || event.Host.ProcessesSeen < 0 || event.Host.FilesSeen < 0 || event.Host.MemoryRegions < 0 {
				problems = append(problems, errors.New("host observation counters must not be negative"))
			}
			if len(event.Host.Indicators) > 16 || len(event.Host.Coverage) > 32 || len(event.Host.Executable) > 4096 || len(event.Host.Path) > 4096 || len(event.Host.SHA256) > 128 {
				problems = append(problems, errors.New("host observation exceeds bounded field limits"))
			}
			allowedTypes := map[string]bool{"coverage": true, "process": true, "file": true, "memory": true}
			if !allowedTypes[event.Host.Type] {
				problems = append(problems, errors.New("host observation type is unsupported"))
			}
		}
	default:
		problems = append(problems, fmt.Errorf("unsupported event kind %q", event.Kind))
	}
	if len(event.Evidence) == 0 || len(event.Evidence) > 64 {
		problems = append(problems, errors.New("between 1 and 64 evidence items are required"))
	}
	if err := ValidateMetadataPrivacy(event.Metadata); err != nil {
		problems = append(problems, err)
	}
	for i, evidence := range event.Evidence {
		if evidence.ID == "" || len(evidence.ID) > 128 || strings.TrimSpace(evidence.Source) == "" || len(evidence.Source) > 128 || len(evidence.Summary) > 2048 || evidence.Confidence < 0 || evidence.Confidence > 1 || math.IsNaN(evidence.Confidence) || math.IsInf(evidence.Confidence, 0) {
			problems = append(problems, fmt.Errorf("evidence[%d] is invalid", i))
		}
	}
	if err := validateMetadataBounds(event.Metadata, 0); err != nil {
		problems = append(problems, err)
	}
	if err := validateStorageMetadataFields(event.Metadata); err != nil {
		problems = append(problems, err)
	}
	return errors.Join(problems...)
}

func validateStorageMetadataFields(metadata map[string]any) error {
	for _, field := range []struct {
		key     string
		maximum int
	}{{"community_id", 192}, {"community_flow_id", 192}, {"suricata_flow_id", 64}, {"adapter_flow_id", 192}} {
		if value, exists := metadata[field.key]; exists {
			text, ok := value.(string)
			if !ok || len(text) > field.maximum {
				return fmt.Errorf("metadata.%s must be a string of at most %d characters", field.key, field.maximum)
			}
		}
	}
	if value, exists := metadata["flow_initiator_ip"]; exists {
		text, ok := value.(string)
		if !ok || net.ParseIP(text) == nil {
			return errors.New("metadata.flow_initiator_ip is invalid")
		}
	}
	if value, exists := metadata["flow_initiator_port"]; exists {
		port, ok := exactMetadataUint64(value)
		if !ok || port > 65535 {
			return errors.New("metadata.flow_initiator_port is invalid")
		}
	}
	if value, exists := metadata["flow_initiator_inferred"]; exists {
		if _, ok := value.(bool); !ok {
			return errors.New("metadata.flow_initiator_inferred must be boolean")
		}
	}
	for _, keys := range [][4]string{
		{"packets_originator", "packets_responder", "bytes_originator", "bytes_responder"},
		{"packets_to_server", "packets_to_client", "bytes_to_server", "bytes_to_client"},
	} {
		present := 0
		for _, key := range keys {
			if _, exists := metadata[key]; exists {
				present++
			}
		}
		if present != 0 && present != len(keys) {
			return errors.New("directional flow counters must be complete")
		}
		for _, key := range keys {
			if value, exists := metadata[key]; exists {
				counter, ok := exactMetadataUint64(value)
				if !ok || counter > math.MaxInt64 {
					return fmt.Errorf("metadata.%s exceeds the storage limit", key)
				}
			}
		}
	}
	var firstSeen, lastSeen time.Time
	for _, item := range []struct {
		key    string
		target *time.Time
	}{{"flow_first_seen", &firstSeen}, {"flow_last_seen", &lastSeen}} {
		if value, exists := metadata[item.key]; exists {
			text, ok := value.(string)
			if !ok || len(text) > 64 {
				return fmt.Errorf("metadata.%s is invalid", item.key)
			}
			parsed, err := time.Parse(time.RFC3339Nano, text)
			if err != nil {
				return fmt.Errorf("metadata.%s is invalid", item.key)
			}
			*item.target = parsed
		}
	}
	if !firstSeen.IsZero() && !lastSeen.IsZero() && (firstSeen.After(lastSeen) || lastSeen.Sub(firstSeen) > 30*24*time.Hour) {
		return errors.New("flow aggregate time range is invalid")
	}
	return nil
}

func exactMetadataUint64(value any) (uint64, bool) {
	switch typed := value.(type) {
	case uint64:
		return typed, true
	case uint, uint32, uint16, uint8:
		return uint64(reflect.ValueOf(typed).Uint()), true
	case int:
		if typed < 0 {
			return 0, false
		}
		return uint64(typed), true
	case int64:
		if typed < 0 {
			return 0, false
		}
		return uint64(typed), true
	case int32:
		if typed < 0 {
			return 0, false
		}
		return uint64(typed), true
	case float64:
		if typed < 0 || typed > math.MaxInt64 || math.Trunc(typed) != typed {
			return 0, false
		}
		return uint64(typed), true
	case json.Number:
		parsed, err := typed.Int64()
		if err != nil || parsed < 0 {
			return 0, false
		}
		return uint64(parsed), true
	default:
		return 0, false
	}
}

// ValidateMetadataPrivacy enforces the metadata-only privacy boundary for an
// event metadata tree. It is exported so persistence boundaries can apply the
// same check even when they receive an event outside the normal validator.
func ValidateMetadataPrivacy(metadata map[string]any) error {
	return errors.Join(validateMetadataPrivacy(metadata, "metadata"), validateAdvertisingIdentifiers(metadata))
}

func validateMetadataPrivacy(value any, path string) error {
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			normalized := normalizeMetadataPrivacyKey(key)
			itemPath := path + "." + key
			if path == "metadata" && normalized == "advertising_id_hashes" {
				continue
			}
			if _, safe := safeMetadataRetentionFlags[normalized]; safe {
				if _, ok := item.(bool); !ok {
					return fmt.Errorf("%s must be boolean to cross the metadata-only privacy boundary", itemPath)
				}
				continue
			}
			if forbiddenMetadataPrivacyKey(normalized) {
				return fmt.Errorf("%s is forbidden by the metadata-only privacy boundary", itemPath)
			}
			if err := validateMetadataPrivacy(item, itemPath); err != nil {
				return err
			}
		}
	case []any:
		for index, item := range typed {
			if err := validateMetadataPrivacy(item, fmt.Sprintf("%s[%d]", path, index)); err != nil {
				return err
			}
		}
	case []map[string]any:
		for index, item := range typed {
			if err := validateMetadataPrivacy(item, fmt.Sprintf("%s[%d]", path, index)); err != nil {
				return err
			}
		}
	}
	return nil
}

func forbiddenMetadataPrivacyKey(normalized string) bool {
	compact := strings.ReplaceAll(normalized, "_", "")
	for _, fragment := range forbiddenMetadataKeyFragments {
		if strings.Contains(compact, fragment) {
			return true
		}
	}
	for _, token := range strings.Split(normalized, "_") {
		switch token {
		case "arg", "args", "env":
			return true
		}
	}
	return false
}

func normalizeMetadataPrivacyKey(key string) string {
	runes := []rune(strings.TrimSpace(key))
	var normalized strings.Builder
	separatorPending := false
	for index, current := range runes {
		if !unicode.IsLetter(current) && !unicode.IsDigit(current) {
			separatorPending = normalized.Len() > 0
			continue
		}
		if unicode.IsUpper(current) && normalized.Len() > 0 {
			previous := runes[index-1]
			nextIsLower := index+1 < len(runes) && unicode.IsLower(runes[index+1])
			if unicode.IsLower(previous) || unicode.IsDigit(previous) || unicode.IsUpper(previous) && nextIsLower {
				separatorPending = true
			}
		}
		if separatorPending && normalized.Len() > 0 {
			normalized.WriteByte('_')
		}
		normalized.WriteRune(unicode.ToLower(current))
		separatorPending = false
	}
	return normalized.String()
}

func validateMetadataBounds(value any, depth int) error {
	if depth > 5 {
		return errors.New("metadata nesting exceeds five levels")
	}
	switch typed := value.(type) {
	case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, json.Number:
		return nil
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) {
			return errors.New("metadata numbers must be finite")
		}
		return nil
	case string:
		if len(typed) > 4096 {
			return errors.New("metadata string exceeds 4096 characters")
		}
	case []string:
		if len(typed) > 64 {
			return errors.New("metadata array exceeds 64 items")
		}
		for _, item := range typed {
			if err := validateMetadataBounds(item, depth+1); err != nil {
				return err
			}
		}
	case []any:
		if len(typed) > 64 {
			return errors.New("metadata array exceeds 64 items")
		}
		for _, item := range typed {
			if err := validateMetadataBounds(item, depth+1); err != nil {
				return err
			}
		}
	case []map[string]any:
		if len(typed) > 64 {
			return errors.New("metadata array exceeds 64 items")
		}
		for _, item := range typed {
			if err := validateMetadataBounds(item, depth+1); err != nil {
				return err
			}
		}
	case map[string]any:
		if len(typed) > 64 {
			return errors.New("metadata object exceeds 64 fields")
		}
		for key, item := range typed {
			if len(key) > 128 {
				return errors.New("metadata key exceeds 128 characters")
			}
			switch normalizeMetadataPrivacyKey(key) {
			case "community_id", "community_flow_id":
				if text, ok := item.(string); ok && len(text) > 192 {
					return fmt.Errorf("metadata.%s exceeds 192 characters", key)
				}
			case "suricata_flow_id":
				if text, ok := item.(string); ok && len(text) > 64 {
					return fmt.Errorf("metadata.%s exceeds 64 characters", key)
				}
			}
			if err := validateMetadataBounds(item, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("metadata contains unsupported value type %T", value)
	}
	return nil
}

func validateAdvertisingIdentifiers(metadata map[string]any) error {
	for _, key := range []string{"advertising_id", "idfa", "gaid", "aaid"} {
		if value, exists := metadata[key]; exists && fmt.Sprint(value) != "" {
			return fmt.Errorf("metadata.%s must not contain a raw advertising identifier; provide advertising_id_hashes with a sha256 value", key)
		}
	}
	raw, exists := metadata["advertising_id_hashes"]
	if !exists {
		return nil
	}
	items, ok := raw.([]any)
	if !ok {
		if typed, typedOK := raw.([]map[string]any); typedOK {
			items = make([]any, len(typed))
			for index := range typed {
				items[index] = typed[index]
			}
		} else {
			return errors.New("metadata.advertising_id_hashes must be an array")
		}
	}
	if len(items) > 16 {
		return errors.New("metadata.advertising_id_hashes exceeds the 16-item limit")
	}
	allowedKinds := map[string]bool{"idfa": true, "gaid": true, "aaid": true, "advertising-id": true}
	for index, rawItem := range items {
		item, ok := rawItem.(map[string]any)
		if !ok {
			return fmt.Errorf("metadata.advertising_id_hashes[%d] must be an object", index)
		}
		kind, _ := item["kind"].(string)
		hash, _ := item["hash"].(string)
		allowedFields := map[string]bool{"kind": true, "hash": true, "domain": true, "source": true}
		for key := range item {
			if !allowedFields[key] {
				return fmt.Errorf("metadata.advertising_id_hashes[%d].%s is unsupported", index, key)
			}
		}
		if !allowedKinds[strings.ToLower(strings.TrimSpace(kind))] || !advertisingIdentifierHash.MatchString(strings.ToLower(strings.TrimSpace(hash))) {
			return fmt.Errorf("metadata.advertising_id_hashes[%d] must contain a supported kind and sha256:<64 lowercase hex> hash", index)
		}
		if domain, _ := item["domain"].(string); len(domain) > 253 {
			return fmt.Errorf("metadata.advertising_id_hashes[%d].domain exceeds 253 characters", index)
		}
		if source, _ := item["source"].(string); len(source) > 128 {
			return fmt.Errorf("metadata.advertising_id_hashes[%d].source exceeds 128 characters", index)
		}
	}
	return nil
}
