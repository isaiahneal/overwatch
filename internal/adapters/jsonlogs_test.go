package adapters

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/isaiahneal/overwatch/internal/events"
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
}

func FuzzZeekJSON(f *testing.F) {
	f.Add([]byte(`{"ts":1700000000,"uid":"C1","id.orig_h":"10.0.0.1","id.orig_p":1234,"id.resp_h":"1.1.1.1","id.resp_p":53,"proto":"udp"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = ParseZeekConnection(raw, Options{SensorID: "sensor-fuzz"})
	})
}
