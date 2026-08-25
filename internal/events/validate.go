package events

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

var safeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
var advertisingIdentifierHash = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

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
		if event.Source.MAC != "" {
			if _, err := net.ParseMAC(event.Source.MAC); err != nil {
				problems = append(problems, errors.New("source.mac is invalid"))
			}
		}
		if event.Kind == contracts.EventServiceObservation && event.Service == nil {
			problems = append(problems, errors.New("service observation requires service"))
		}
	case contracts.EventSensorHealth:
		if event.Health == nil {
			problems = append(problems, errors.New("sensor health event requires health"))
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
	if len(event.Evidence) == 0 {
		problems = append(problems, errors.New("at least one evidence item is required"))
	}
	if err := validateAdvertisingIdentifiers(event.Metadata); err != nil {
		problems = append(problems, err)
	}
	for i, evidence := range event.Evidence {
		if evidence.ID == "" || strings.TrimSpace(evidence.Source) == "" || evidence.Confidence < 0 || evidence.Confidence > 1 {
			problems = append(problems, fmt.Errorf("evidence[%d] is invalid", i))
		}
	}
	return errors.Join(problems...)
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
		if !allowedKinds[strings.ToLower(strings.TrimSpace(kind))] || !advertisingIdentifierHash.MatchString(strings.ToLower(strings.TrimSpace(hash))) {
			return fmt.Errorf("metadata.advertising_id_hashes[%d] must contain a supported kind and sha256:<64 lowercase hex> hash", index)
		}
		if domain, _ := item["domain"].(string); len(domain) > 253 {
			return fmt.Errorf("metadata.advertising_id_hashes[%d].domain exceeds 253 characters", index)
		}
	}
	return nil
}
