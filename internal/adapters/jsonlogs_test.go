package adapters

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/isaiahneal/overwatch/internal/events"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestFixtureAdapters(t *testing.T) {
	zeek, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "zeek", "conn.json"))
	if err != nil {
		t.Fatal(err)
	}
	zeekEvent, err := ParseZeekConnection(zeek, Options{SensorID: "sensor-fixture", Version: "8.0"})
	if err != nil || events.Validate(zeekEvent, zeekEvent.ObservedAt) != nil || zeekEvent.Metadata["community_flow_id"] == "" {
		t.Fatalf("Zeek event=%#v err=%v", zeekEvent, err)
	}
	suricata, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "suricata", "flow.json"))
	if err != nil {
		t.Fatal(err)
	}
	suricataEvent, err := ParseSuricataFlow(suricata, Options{SensorID: "sensor-fixture", Version: "8.0"})
	if err != nil || events.Validate(suricataEvent, suricataEvent.ObservedAt) != nil || suricataEvent.Packets != 12 {
		t.Fatalf("Suricata event=%#v err=%v", suricataEvent, err)
	}
}

func TestAdaptersRejectMalformedAndWrongType(t *testing.T) {
	if _, err := ParseZeekConnection([]byte(`{"ts":"wrong"}`), Options{SensorID: "sensor"}); err == nil {
		t.Fatal("malformed Zeek input was accepted")
	}
	if _, err := ParseSuricataFlow([]byte(`{"event_type":"alert","flow_id":1}`), Options{SensorID: "sensor"}); err == nil {
		t.Fatal("non-flow Suricata event was accepted")
	}
	if _, err := ParseZeekConnection([]byte(`{"ts":1e20,"uid":"C1","id.orig_h":"10.0.0.1","id.orig_p":1,"id.resp_h":"10.0.0.2","id.resp_p":2,"proto":"tcp"}`), Options{SensorID: "sensor"}); err == nil {
		t.Fatal("unsafe Zeek timestamp was accepted")
	}
	if _, err := ParseZeekConnection([]byte(`{"ts":1700000000,"uid":"C1","id.orig_h":"10.0.0.1","id.orig_p":1,"id.resp_h":"10.0.0.2","id.resp_p":2,"proto":"tcp","orig_pkts":18446744073709551615,"resp_pkts":1}`), Options{SensorID: "sensor"}); err == nil {
		t.Fatal("overflowing Zeek counters were accepted")
	}
	if _, err := ParseSuricataFlow([]byte(`{"timestamp":"2026-08-25T00:00:00Z","event_type":"flow","flow_id":1,"src_ip":"10.0.0.1","dest_ip":"2001:db8::1","proto":"TCP","src_port":1,"dest_port":2}`), Options{SensorID: "sensor"}); err == nil {
		t.Fatal("mixed-family Suricata flow was accepted")
	}
	icmp, err := ParseSuricataFlow([]byte(`{"timestamp":"2026-08-25T00:00:00Z","event_type":"flow","flow_id":2,"src_ip":"10.0.0.1","dest_ip":"10.0.0.2","proto":"ICMP","flow":{"pkts_toserver":1,"bytes_toserver":64}}`), Options{SensorID: "sensor"})
	if err != nil || icmp.Transport != "icmp" || icmp.Source.Port != 0 || icmp.Destination.Port != 0 {
		t.Fatalf("portless ICMP flow was not normalized: %#v err=%v", icmp, err)
	}
}

func TestSuricataEVEFixtures(t *testing.T) {
	tests := []struct {
		name        string
		metadataKey string
	}{
		{name: "alert", metadataKey: "alert_signature_id"},
		{name: "flow", metadataKey: "packets_to_server"},
		{name: "dns", metadataKey: "dns_rrname"},
		{name: "tls", metadataKey: "ja4"},
		{name: "quic", metadataKey: "ja4"},
		{name: "anomaly", metadataKey: "anomaly_event"},
		{name: "stats", metadataKey: "capture_kernel_packets"},
		{name: "dhcp", metadataKey: "dhcp_client_mac"},
		{name: "fileinfo", metadataKey: "file_sha256"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "suricata", test.name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			event, err := ParseSuricataEVE(raw, Options{SensorID: "sensor-fixture", Version: "8.0"})
			if err != nil {
				t.Fatal(err)
			}
			if err := events.Validate(event, event.ObservedAt); err != nil {
				t.Fatalf("normalized %s event is invalid: %v\n%#v", test.name, err, event)
			}
			if _, ok := event.Metadata[test.metadataKey]; !ok {
				t.Fatalf("%s metadata missing %q: %#v", test.name, test.metadataKey, event.Metadata)
			}
			if (test.name == "tls" || test.name == "quic") && event.JA4 == "" {
				t.Fatalf("%s did not expose JA4 on the typed event", test.name)
			}
			if test.name == "tls" && (event.Metadata["ja3"] != "fixture-ja3" || event.Metadata["ja3_string"] == "") {
				t.Fatalf("TLS nested JA3 was not normalized: %#v", event.Metadata)
			}
			normalized, err := json.Marshal(event)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(normalized, []byte("must-not-be-retained")) || bytes.Contains(normalized, []byte(`"payload"`)) || bytes.Contains(normalized, []byte(`"filedata"`)) {
				t.Fatalf("%s retained excluded content: %s", test.name, normalized)
			}
		})
	}
}

func TestParseSuricataFlowCompatibility(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "suricata", "flow.json"))
	if err != nil {
		t.Fatal(err)
	}
	options := Options{SensorID: "sensor-fixture", Version: "8.0"}
	legacy, legacyErr := ParseSuricataFlow(raw, options)
	expanded, expandedErr := ParseSuricataEVE(raw, options)
	if legacyErr != nil || expandedErr != nil || !reflect.DeepEqual(legacy, expanded) {
		t.Fatalf("legacy=%#v err=%v\nexpanded=%#v err=%v", legacy, legacyErr, expanded, expandedErr)
	}
}

func TestSuricataCanonicalStorageMetadata(t *testing.T) {
	alertRaw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "suricata", "alert.json"))
	if err != nil {
		t.Fatal(err)
	}
	alert, err := ParseSuricataEVE(alertRaw, Options{SensorID: "sensor-fixture", Version: "8.0"})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"suricata_event_type", "suricata_flow_id", "signature_id", "signature_revision", "signature", "category", "severity", "action", "references", "rule_metadata", "community_id", "community_flow_id"} {
		if _, exists := alert.Metadata[key]; !exists {
			t.Fatalf("canonical alert metadata missing %q: %#v", key, alert.Metadata)
		}
	}
	if alert.CommunityID == "" {
		t.Fatal("canonical alert Community ID field is empty")
	}
	if _, ok := alert.Metadata["suricata_flow_id"].(string); !ok {
		t.Fatalf("suricata_flow_id must be storage-compatible text: %#v", alert.Metadata["suricata_flow_id"])
	}
	var payloadFree map[string]any
	if err := json.Unmarshal(alertRaw, &payloadFree); err != nil {
		t.Fatal(err)
	}
	delete(payloadFree, "payload")
	reformatted, _ := json.MarshalIndent(payloadFree, "", "  ")
	replayed, err := ParseSuricataEVE(reformatted, Options{SensorID: "sensor-fixture", Version: "8.0"})
	if err != nil || replayed.IdempotencyKey != alert.IdempotencyKey || replayed.EventID != alert.EventID {
		t.Fatalf("semantic alert replay was not idempotent: first=%s replay=%s err=%v", alert.IdempotencyKey, replayed.IdempotencyKey, err)
	}

	statsRaw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "suricata", "stats.json"))
	if err != nil {
		t.Fatal(err)
	}
	stats, err := ParseSuricataEVE(statsRaw, Options{SensorID: "sensor-fixture", Version: "8.0"})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Health == nil || stats.Health.CoverageMode != contracts.CoverageAdapterImport || len(stats.Health.Capabilities) != 1 || stats.Health.Capabilities[0] != contracts.CapabilitySuricataImport {
		t.Fatalf("stats health coverage=%#v", stats.Health)
	}
	if stats.Health.CaptureState != "degraded" {
		t.Fatalf("stats capture state=%q", stats.Health.CaptureState)
	}
	healthyStats := []byte(`{"timestamp":"2026-08-25T00:00:00Z","event_type":"stats","stats":{"uptime":1,"capture":{"kernel_packets":1,"kernel_drops":0,"errors":0},"decoder":{"pkts":1,"bytes":64,"invalid":0}}}`)
	healthy, err := ParseSuricataEVE(healthyStats, Options{SensorID: "sensor-fixture", Version: "8.0"})
	if err != nil || healthy.Health == nil || healthy.Health.CaptureState != "running" {
		t.Fatalf("healthy stats=%#v err=%v", healthy.Health, err)
	}
}

func TestSuricataProtocolMetadataMatchesStorageContract(t *testing.T) {
	options := Options{SensorID: "sensor-fixture", Version: "8.0"}
	parseFixture := func(name string) contracts.Event {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "suricata", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		event, err := ParseSuricataEVE(raw, options)
		if err != nil {
			t.Fatalf("parse %s fixture: %v", name, err)
		}
		return event
	}

	dns := parseFixture("dns")
	if dns.Metadata["dns_rrname"] != "updates.example.test" || dns.Metadata["dns_question"] != "updates.example.test" || dns.Metadata["dns_question_type"] != "A" || dns.Metadata["dns_response_code"] != "NOERROR" || dns.Metadata["dns_response"] != true {
		t.Fatalf("DNS storage aliases were not normalized: %#v", dns.Metadata)
	}
	resolutions, ok := dns.Metadata["dns_resolutions"].([]map[string]any)
	if !ok || len(resolutions) != 1 || resolutions[0]["domain"] != "updates.example.test" || resolutions[0]["address"] != "203.0.113.20" || resolutions[0]["ttl"] != 300 {
		t.Fatalf("DNS answers were not converted to canonical resolutions: %#v", dns.Metadata["dns_resolutions"])
	}
	if answers, ok := dns.Metadata["dns_answers"].([]map[string]any); !ok || len(answers) != 1 {
		t.Fatalf("original Suricata DNS evidence was not retained: %#v", dns.Metadata["dns_answers"])
	}

	tls := parseFixture("tls")
	if tls.Metadata["tls_sni"] != "updates.example.test" || tls.Metadata["tls_server_name"] != "updates.example.test" || tls.JA4 == "" || tls.Metadata["ja4"] != tls.JA4 {
		t.Fatalf("TLS storage aliases were not normalized: %#v", tls)
	}
	quic := parseFixture("quic")
	if quic.Metadata["quic_sni"] != "media.example.test" || quic.Metadata["quic_server_name"] != "media.example.test" || quic.JA4 == "" || quic.Metadata["ja4"] != quic.JA4 {
		t.Fatalf("QUIC storage aliases were not normalized: %#v", quic)
	}

	nonAddress := []byte(`{"timestamp":"2026-08-25T00:00:00Z","event_type":"dns","src_ip":"10.0.0.1","src_port":53000,"dest_ip":"10.0.0.2","dest_port":53,"proto":"udp","dns":{"type":"answer","rrname":"alias.example.test","rrtype":"A","answers":[{"rrname":"alias.example.test","rrtype":"CNAME","rdata":"target.example.test","ttl":30},{"rrname":"alias.example.test","rrtype":"A","rdata":"not-an-ip","ttl":30}]}}`)
	filtered, err := ParseSuricataEVE(nonAddress, Options{SensorID: "sensor"})
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := filtered.Metadata["dns_resolutions"]; exists {
		t.Fatalf("non-address DNS answers became storage resolutions: %#v", filtered.Metadata)
	}
	if answers, ok := filtered.Metadata["dns_answers"].([]map[string]any); !ok || len(answers) != 2 {
		t.Fatalf("filtered answers were not retained as bounded evidence: %#v", filtered.Metadata)
	}
}

func TestSuricataEVERejectsOversizedAndUnboundedValues(t *testing.T) {
	options := Options{SensorID: "sensor"}
	if _, err := ParseSuricataEVE(bytes.Repeat([]byte{'x'}, maximumAdapterEventBytes+1), options); err == nil {
		t.Fatal("oversized EVE record was accepted")
	}
	longSignature := `{"timestamp":"2026-08-25T00:00:00Z","event_type":"alert","src_ip":"10.0.0.1","src_port":1,"dest_ip":"10.0.0.2","dest_port":2,"proto":"tcp","alert":{"signature_id":1,"signature":"` + strings.Repeat("x", 1025) + `","severity":1}}`
	if _, err := ParseSuricataEVE([]byte(longSignature), options); err == nil {
		t.Fatal("oversized alert signature was accepted")
	}
	references := make([]string, maximumAdapterListItems+1)
	for index := range references {
		references[index] = "cve,2026-0001"
	}
	oversizedAlert, _ := json.Marshal(map[string]any{"timestamp": "2026-08-25T00:00:00Z", "event_type": "alert", "src_ip": "10.0.0.1", "src_port": 1, "dest_ip": "10.0.0.2", "dest_port": 2, "proto": "tcp", "alert": map[string]any{"signature_id": 1, "signature": "fixture", "severity": 1, "references": references}})
	if _, err := ParseSuricataEVE(oversizedAlert, options); err == nil {
		t.Fatal("oversized alert references were accepted")
	}
	answers := make([]map[string]any, maximumAdapterListItems+1)
	for index := range answers {
		answers[index] = map[string]any{"rrname": "example.test", "rrtype": "A", "rdata": "203.0.113.1"}
	}
	dns, _ := json.Marshal(map[string]any{"timestamp": "2026-08-25T00:00:00Z", "event_type": "dns", "src_ip": "10.0.0.1", "src_port": 53, "dest_ip": "10.0.0.2", "dest_port": 53000, "proto": "udp", "dns": map[string]any{"answers": answers}})
	if _, err := ParseSuricataEVE(dns, options); err == nil {
		t.Fatal("oversized DNS answer set was accepted")
	}
	oversizedDomain, _ := json.Marshal(map[string]any{"timestamp": "2026-08-25T00:00:00Z", "event_type": "dns", "src_ip": "10.0.0.1", "src_port": 53, "dest_ip": "10.0.0.2", "dest_port": 53000, "proto": "udp", "dns": map[string]any{"type": "answer", "rrname": strings.Repeat("d", 254), "rrtype": "A", "answers": []map[string]any{{"rrname": strings.Repeat("d", 254), "rrtype": "A", "rdata": "203.0.113.10", "ttl": 60}}}})
	if _, err := ParseSuricataEVE(oversizedDomain, options); err == nil {
		t.Fatal("oversized DNS domain was accepted")
	}
	if _, err := ParseSuricataEVE([]byte(`{"timestamp":"2026-08-25T00:00:00Z","event_type":"http"}`), options); err == nil {
		t.Fatal("unsupported EVE type was accepted")
	}
	invalidJA3 := []byte(`{"timestamp":"2026-08-25T00:00:00Z","event_type":"tls","src_ip":"10.0.0.1","src_port":1234,"dest_ip":"10.0.0.2","dest_port":443,"proto":"tcp","tls":{"sni":"example.test","ja3":{"unexpected":true}}}`)
	if _, err := ParseSuricataEVE(invalidJA3, options); err == nil {
		t.Fatal("malformed nested JA3 was accepted")
	}
}

func TestZeekCommunityIDIsBoundedAndStable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "zeek", "conn.json"))
	if err != nil {
		t.Fatal(err)
	}
	options := Options{SensorID: "sensor-fixture", Version: "8.0"}
	first, firstErr := ParseZeekConnection(raw, options)
	second, secondErr := ParseZeekConnection(raw, options)
	if firstErr != nil || secondErr != nil || first.Metadata["community_flow_id"] != "1:OverwatchFixtureFlow" || first.CommunityID != "1:OverwatchFixtureFlow" || first.IdempotencyKey != second.IdempotencyKey {
		t.Fatalf("first=%#v err=%v second=%#v err=%v", first, firstErr, second, secondErr)
	}
	oversized := []byte(`{"ts":1700000000,"uid":"C1","id.orig_h":"10.0.0.1","id.orig_p":1234,"id.resp_h":"1.1.1.1","id.resp_p":53,"proto":"udp","community_id":"` + strings.Repeat("x", 193) + `"}`)
	if _, err := ParseZeekConnection(oversized, options); err == nil {
		t.Fatal("oversized Zeek Community ID was accepted")
	}
}

func FuzzZeekJSON(f *testing.F) {
	f.Add([]byte(`{"ts":1700000000,"uid":"C1","id.orig_h":"10.0.0.1","id.orig_p":1234,"id.resp_h":"1.1.1.1","id.resp_p":53,"proto":"udp"}`))
	f.Add([]byte(`{"ts":1700000000,"uid":"C2","id.orig_h":"10.0.0.1","id.orig_p":1234,"id.resp_h":"1.1.1.1","id.resp_p":53,"proto":"udp","community_id":"1:fixture"}`))
	f.Add([]byte(`{"ts":"wrong","community_id":{"nested":true}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = ParseZeekConnection(raw, Options{SensorID: "sensor-fuzz"})
	})
}

func FuzzSuricataEVE(f *testing.F) {
	for _, name := range []string{"alert", "flow", "dns", "tls", "quic", "anomaly", "stats", "dhcp", "fileinfo", "malformed"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "suricata", name+".json"))
		if err == nil {
			f.Add(raw)
		}
	}
	f.Add([]byte(`{"event_type":"tls","tls":{"ja4":{"unexpected":true}}}`))
	f.Add([]byte(`{"event_type":"tls","tls":{"ja3":{"unexpected":true}}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = ParseSuricataEVE(raw, Options{SensorID: "sensor-fuzz", Version: "fuzz"})
	})
}
