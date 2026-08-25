package events

import (
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestValidate(t *testing.T) {
	now := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	valid := contracts.Event{
		SchemaVersion: 1, EventID: "evt-1", IdempotencyKey: "sensor:1", SensorID: "sensor-1",
		Kind: contracts.EventNetworkObservation, ObservedAt: now, Source: contracts.Endpoint{MAC: "02:00:00:00:00:01", IP: "192.168.1.2"},
		Evidence: []contracts.Evidence{{ID: "e-1", Source: "fixture", Confidence: 1}},
	}
	if err := Validate(valid, now); err != nil {
		t.Fatalf("valid event rejected: %v", err)
	}
	invalid := valid
	invalid.Source.IP = "not-an-ip"
	invalid.Evidence = nil
	if err := Validate(invalid, now); err == nil {
		t.Fatal("invalid event accepted")
	}
}

func TestCanonicalMAC48AcceptsOnlySixByteAddresses(t *testing.T) {
	t.Parallel()

	for _, input := range []string{"AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff", " aa:bb:cc:dd:ee:ff "} {
		canonical, err := CanonicalMAC48(input)
		if err != nil || canonical != "aa:bb:cc:dd:ee:ff" {
			t.Fatalf("CanonicalMAC48(%q) = %q, %v; want canonical MAC-48", input, canonical, err)
		}
	}
	for _, input := range []string{"", "02:00:00:ff:fe:00:00:01", "not-a-mac"} {
		if canonical, err := CanonicalMAC48(input); err == nil {
			t.Fatalf("CanonicalMAC48(%q) = %q, nil; want rejection", input, canonical)
		}
	}
}

func TestValidateRejectsEUI64AtEitherEndpoint(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	valid := contracts.Event{
		SchemaVersion: contracts.SchemaVersion, EventID: "evt-mac-48", IdempotencyKey: "mac:48", SensorID: "sensor-1",
		Kind: contracts.EventNetworkObservation, ObservedAt: now, Source: contracts.Endpoint{IP: "192.168.1.10"},
		Evidence: []contracts.Evidence{{ID: "evidence-1", Source: "fixture", Confidence: 1}},
	}
	for _, test := range []struct {
		name string
		set  func(*contracts.Event)
		want string
	}{
		{name: "source", set: func(event *contracts.Event) { event.Source.MAC = "02:00:00:ff:fe:00:00:01" }, want: "source.mac must be a 48-bit MAC address"},
		{name: "destination", set: func(event *contracts.Event) { event.Destination.MAC = "02:00:00:ff:fe:00:00:02" }, want: "destination.mac must be a 48-bit MAC address"},
	} {
		t.Run(test.name, func(t *testing.T) {
			event := valid
			test.set(&event)
			err := Validate(event, now)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestValidateMetadataPrivacyRejectsSensitiveAliases(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		key  string
	}{
		{name: "raw packet", key: "raw_packet"},
		{name: "raw packet camel case", key: "rawPacketBase64"},
		{name: "packet payload", key: "packet-payload"},
		{name: "payload bytes", key: "payload_bytes"},
		{name: "packet bytes", key: "packet.bytes"},
		{name: "HTTP body", key: "HTTPBody"},
		{name: "request body", key: "request_body"},
		{name: "file content", key: "fileContentBase64"},
		{name: "unapproved file content retention flag", key: "file_content_retained"},
		{name: "credentials", key: "user_credentials"},
		{name: "password", key: "passwordHash"},
		{name: "passwd", key: "passwd"},
		{name: "argv", key: "argv"},
		{name: "process args", key: "processArgs"},
		{name: "arguments", key: "process.arguments"},
		{name: "command line", key: "commandLine"},
		{name: "cmdline", key: "cmd_line"},
		{name: "environment", key: "processEnvironment"},
		{name: "environ", key: "environ"},
		{name: "env alias", key: "env_vars"},
		{name: "nested IDFA alias", key: "tracking_idfa"},
		{name: "advertising identifier alias", key: "advertisingIdentifier"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateMetadataPrivacy(map[string]any{test.key: "sensitive"})
			if err == nil || !strings.Contains(err.Error(), "metadata-only privacy boundary") {
				t.Fatalf("ValidateMetadataPrivacy(%q) error = %v, want privacy-boundary rejection", test.key, err)
			}
		})
	}
}

func TestValidateMetadataPrivacyRejectsSensitiveNestedAliases(t *testing.T) {
	t.Parallel()

	metadata := map[string]any{
		"records": []any{
			map[string]any{"safe": true},
			map[string]any{"details": map[string]any{"response-body": "secret"}},
		},
	}
	err := ValidateMetadataPrivacy(metadata)
	if err == nil || !strings.Contains(err.Error(), "metadata.records[1].details.response-body") {
		t.Fatalf("nested sensitive metadata error = %v, want path-specific rejection", err)
	}
}

func TestValidateMetadataPrivacyAllowsOnlyBooleanRetentionFlags(t *testing.T) {
	t.Parallel()

	allowed := map[string]any{
		"capture_kernel_packets":          42,
		"decoder_bytes":                   2048,
		"content_retained":                false,
		"payload-retained":                false,
		"processArgumentsRetained":        false,
		"process_environment_retained":    false,
		"nested":                          []map[string]any{{"content_retained": false}},
		"unrelated_retention_description": "metadata only",
	}
	if err := ValidateMetadataPrivacy(allowed); err != nil {
		t.Fatalf("safe metadata rejected: %v", err)
	}

	for _, key := range []string{"content_retained", "payload_retained", "process_arguments_retained", "process_environment_retained"} {
		t.Run(key+" must be boolean", func(t *testing.T) {
			err := ValidateMetadataPrivacy(map[string]any{key: "false"})
			if err == nil || !strings.Contains(err.Error(), "must be boolean") {
				t.Fatalf("ValidateMetadataPrivacy(%q string) error = %v, want boolean-only rejection", key, err)
			}
		})
	}
}

func TestValidateMetadataPrivacyEnforcesHashedAdvertisingIdentifierSchema(t *testing.T) {
	t.Parallel()
	validHash := "sha256:" + strings.Repeat("a", 64)
	if err := ValidateMetadataPrivacy(map[string]any{"advertising_id_hashes": []any{map[string]any{"kind": "idfa", "hash": validHash, "domain": "example.test", "source": "fixture"}}}); err != nil {
		t.Fatalf("valid hashed advertising identifier rejected: %v", err)
	}
	if err := ValidateMetadataPrivacy(map[string]any{"advertising_id_hashes": []any{map[string]any{"kind": "idfa", "hash": validHash, "raw": "identifier"}}}); err == nil || !strings.Contains(err.Error(), ".raw is unsupported") {
		t.Fatalf("hash container raw-field error = %v", err)
	}
	if err := ValidateMetadataPrivacy(map[string]any{"tracking": map[string]any{"idfa": "identifier"}}); err == nil {
		t.Fatal("nested raw advertising identifier was accepted")
	}
}

func TestValidateUsesMetadataPrivacyValidator(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	event := contracts.Event{
		SchemaVersion:  contracts.SchemaVersion,
		EventID:        "evt-private-metadata",
		IdempotencyKey: "privacy:1",
		SensorID:       "sensor-1",
		Kind:           contracts.EventNetworkObservation,
		ObservedAt:     now,
		Source:         contracts.Endpoint{IP: "192.168.1.10"},
		Evidence:       []contracts.Evidence{{ID: "evidence-1", Source: "fixture", Confidence: 1}},
		Metadata:       map[string]any{"nested": map[string]any{"CredentialValue": "secret"}},
	}
	if err := Validate(event, now); err == nil || !strings.Contains(err.Error(), "metadata-only privacy boundary") {
		t.Fatalf("Validate() error = %v, want shared metadata privacy rejection", err)
	}
}

func TestValidateRejectsUnsupportedSensorCaptureState(t *testing.T) {
	now := time.Now().UTC()
	event := contracts.Event{
		SchemaVersion: contracts.SchemaVersion, EventID: "evt-health-state", IdempotencyKey: "health:state", SensorID: "sensor-1",
		Kind: contracts.EventSensorHealth, ObservedAt: now, Health: &contracts.SensorHealth{CaptureState: "healthy"},
		Evidence: []contracts.Evidence{{ID: "evidence-health-state", Source: "fixture", Summary: "health state", Confidence: 1}},
	}
	if err := Validate(event, now); err == nil || !strings.Contains(err.Error(), "capture_state") {
		t.Fatalf("unsupported capture state error=%v", err)
	}
	event.Health.CaptureState = "running"
	if err := Validate(event, now); err != nil {
		t.Fatalf("supported capture state rejected: %v", err)
	}
}

func FuzzValidate(f *testing.F) {
	f.Add("192.168.1.1", "02:00:00:00:00:01")
	f.Fuzz(func(t *testing.T, ip, mac string) {
		if len(ip) > 1024 || len(mac) > 1024 {
			return
		}
		event := contracts.Event{SchemaVersion: 1, EventID: "evt", IdempotencyKey: "idem", SensorID: "sensor", Kind: contracts.EventNetworkObservation, ObservedAt: time.Now(), Source: contracts.Endpoint{IP: ip, MAC: mac}, Evidence: []contracts.Evidence{{ID: "e", Source: "fuzz", Confidence: 1}}}
		_ = Validate(event, time.Now())
	})
}
