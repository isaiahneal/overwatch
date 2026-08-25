package command

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/adapters"
	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/spool"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestReplayAdapterQuarantinesMalformedRecordsAndContinues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eve.json")
	valid := `{"timestamp":"2026-08-25T12:00:00Z","event_type":"alert","flow_id":7,"src_ip":"10.0.0.2","src_port":12345,"dest_ip":"10.0.0.1","dest_port":443,"proto":"TCP","alert":{"signature_id":42,"signature":"Fixture alert","category":"Fixture","severity":2}}`
	data := []byte("{malformed\n" + valid + "\n")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sensorSpool, err := spool.Open(filepath.Join(t.TempDir(), "spool"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	parse := func(raw []byte) (contracts.Event, error) {
		return adapters.ParseSuricataEVE(raw, adapters.Options{SensorID: "sensor-fixture"})
	}
	var firstIDs []string
	first, err := replayAdapter(path, "suricata", parse, func(event contracts.Event) error {
		firstIDs = append(firstIDs, event.EventID)
		return nil
	}, sensorSpool.QuarantineAdapter)
	if err != nil {
		t.Fatal(err)
	}
	if first.Normalized != 1 || first.Malformed != 1 || first.Quarantined != 1 || first.QuarantineFailures != 0 || len(firstIDs) != 1 {
		t.Fatalf("first replay stats=%+v ids=%v", first, firstIDs)
	}
	var secondIDs []string
	second, err := replayAdapter(path, "suricata", parse, func(event contracts.Event) error {
		secondIDs = append(secondIDs, event.EventID)
		return nil
	}, sensorSpool.QuarantineAdapter)
	if err != nil {
		t.Fatal(err)
	}
	if second.Normalized != 1 || !reflect.DeepEqual(firstIDs, secondIDs) {
		t.Fatalf("replay was not idempotent: first=%v second=%v stats=%+v", firstIDs, secondIDs, second)
	}
	stats, err := sensorSpool.Stats()
	if err != nil || stats.Quarantined != 2 {
		t.Fatalf("quarantine stats=%+v err=%v", stats, err)
	}
}

func TestReplayAdapterDiscardsOversizedLineAndProcessesNextRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "adapter.json")
	oversized := bytes.Repeat([]byte{'x'}, maxAdapterReplayRecordBytes+1)
	valid := []byte("valid")
	data := append(append(append([]byte(nil), oversized...), '\n'), valid...)
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	quarantined := 0
	stats, err := replayAdapter(path, "zeek", func(raw []byte) (contracts.Event, error) {
		return contracts.Event{EventID: string(raw), Source: contracts.Endpoint{IP: netip.MustParseAddr("10.0.0.1").String()}}, nil
	}, func(contracts.Event) error { return nil }, func(failure spool.AdapterFailure) error {
		quarantined++
		if failure.RecordBytes != maxAdapterReplayRecordBytes+1 || failure.Digest == "" {
			t.Fatalf("oversized failure metadata=%+v", failure)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Oversized != 1 || stats.Malformed != 1 || stats.Quarantined != 1 || stats.Normalized != 1 || quarantined != 1 {
		t.Fatalf("stats=%+v quarantined=%d", stats, quarantined)
	}
}

func TestSensorRunRequiresOneSuricataMode(t *testing.T) {
	cfg := config.Default()
	var stdout, stderr bytes.Buffer
	status := runSensor(context.Background(), Environment{Stdout: &stdout, Stderr: &stderr}, cfg, []string{"--suricata", "one.json", "--suricata-follow", "two.json"}, false)
	if status != ExitUsage || !strings.Contains(stderr.String(), "requires exactly one") {
		t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout.String(), stderr.String())
	}
}

func TestSensorRunSuricataEmitsRuntimeHealthAndContinuesAfterQuarantine(t *testing.T) {
	directory := t.TempDir()
	cfg := config.Default()
	cfg.Sensor.ID = "sensor-suricata-fixture"
	cfg.Sensor.SpoolDirectory = filepath.Join(directory, "spool")
	cfg.Sensor.SpoolMaxBytes = 1 << 20
	cfg.Server.TLSCertificateFile = filepath.Join(directory, "overwatch.crt")
	cfg.Server.TLSPrivateKeyFile = filepath.Join(directory, "overwatch.key")
	if _, err := ensureTLSCertificate(cfg.Server); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(cfg.Server.TLSCertificateFile, cfg.Server.TLSPrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	var (
		receivedMu sync.Mutex
		received   []contracts.Event
	)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/api/v1/events" {
			http.NotFound(writer, request)
			return
		}
		if request.Header.Get("Authorization") != "Bearer fixture-token" {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		var event contracts.Event
		if err := json.NewDecoder(request.Body).Decode(&event); err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		receivedMu.Lock()
		received = append(received, event)
		receivedMu.Unlock()
		writer.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	server.StartTLS()
	t.Cleanup(server.Close)
	cfg.Sensor.ControlPlaneURL = server.URL
	t.Setenv("OVERWATCH_SENSOR_TOKEN", "fixture-token")

	observedAt := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	valid := fmt.Sprintf(`{"timestamp":%q,"event_type":"alert","flow_id":7,"src_ip":"10.0.0.2","src_port":12345,"dest_ip":"10.0.0.1","dest_port":443,"proto":"TCP","alert":{"signature_id":42,"signature":"Fixture alert","category":"Fixture","severity":2}}`, observedAt)
	inputPath := filepath.Join(directory, "eve.json")
	if err := os.WriteFile(inputPath, []byte("{malformed\n"+valid+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	status := runSensor(context.Background(), Environment{Stdout: &stdout, Stderr: &stderr}, cfg, []string{"--suricata", inputPath}, false)
	if status != ExitOK {
		t.Fatalf("status=%d stdout=%s stderr=%s", status, stdout.String(), stderr.String())
	}
	receivedMu.Lock()
	events := append([]contracts.Event(nil), received...)
	receivedMu.Unlock()
	if len(events) != 3 {
		t.Fatalf("received %d events, want initial health, alert, and final health: %+v", len(events), events)
	}
	if events[0].Kind != contracts.EventSensorHealth || events[0].Health == nil || events[0].Health.CaptureState != "running" {
		t.Fatalf("initial health=%+v", events[0])
	}
	if events[1].Kind != contracts.EventNetworkObservation || events[1].Observation != "suricata-eve/alert/v1" {
		t.Fatalf("normalized alert=%+v", events[1])
	}
	final := events[2]
	if final.Kind != contracts.EventSensorHealth || final.Health == nil || final.Health.CaptureState != "stopped" || final.Health.CoverageMode != contracts.CoverageAdapterImport || final.Health.DecodeFailures != 1 || final.Health.LastSuccessfulDelivery == nil {
		t.Fatalf("final health=%+v", final)
	}
	spoolStats, err := spool.Inspect(cfg.Sensor.SpoolDirectory, cfg.Sensor.SpoolMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if spoolStats.Quarantined != 1 || spoolStats.Events != 0 {
		t.Fatalf("spool stats=%+v", spoolStats)
	}
}
