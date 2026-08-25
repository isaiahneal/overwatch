package config

import (
	"strings"
	"testing"
	"time"
)

func TestDecodeRejectsUnknownKeys(t *testing.T) {
	_, err := Decode(strings.NewReader("config_version: 1\nunknown: true\n"))
	if err == nil {
		t.Fatal("unknown configuration key accepted")
	}
}

func TestRejectsImplicitOrNamedBind(t *testing.T) {
	for _, address := range []string{":7842", "example.com:7842"} {
		cfg := Default()
		cfg.Server.ListenAddress = address
		if err := cfg.Validate(); err == nil {
			t.Fatalf("ambiguous listen address %q was accepted", address)
		}
	}
}

func TestAcceptsExplicitLoopbackAndAuthenticatedLANBinds(t *testing.T) {
	for _, address := range []string{"127.0.0.1:7842", "192.168.1.20:7842", "0.0.0.0:7842", "[::]:7842"} {
		cfg := Default()
		cfg.Server.ListenAddress = address
		cfg.Authentication.OperatorEnabled = address != "127.0.0.1:7842"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("explicit listen address %q was rejected: %v", address, err)
		}
	}
}

func TestRejectsUnauthenticatedNonLoopbackBind(t *testing.T) {
	cfg := Default()
	cfg.Server.ListenAddress = "0.0.0.0:7842"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "operator_enabled") {
		t.Fatalf("unauthenticated wildcard bind accepted: %v", err)
	}
}

func TestRejectsUnencryptedControlPlaneURLs(t *testing.T) {
	cfg := Default()
	cfg.Server.PublicBaseURL = "http://127.0.0.1:7842"
	cfg.Sensor.ControlPlaneURL = "http://127.0.0.1:7842"
	if err := cfg.Validate(); err == nil {
		t.Fatal("unencrypted control-plane URLs were accepted")
	}
}

func TestDefaultIsValidAndRedactsDatabasePassword(t *testing.T) {
	cfg := Default()
	cfg.HostIntelligence.WatchPaths = []string{"/Users/operator/private-watch"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
	cfg.Database.URL = "postgres://test:redaction-fixture@localhost/test"
	if strings.Contains(cfg.Redacted().Database.URL, "redaction-fixture") {
		t.Fatal("database password was not redacted")
	}
	if strings.Contains(strings.Join(cfg.Redacted().HostIntelligence.WatchPaths, ","), "operator") {
		t.Fatal("host intelligence paths were not redacted")
	}
}

func TestSensorSpoolBudgetHasAnUpperBound(t *testing.T) {
	cfg := Default()
	cfg.Sensor.SpoolMaxBytes = (16 << 30) + 1
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "spool_max_bytes") {
		t.Fatalf("unbounded sensor spool budget accepted: %v", err)
	}
}

func TestSensorAndScanProfileIdentifiersAreBounded(t *testing.T) {
	cfg := Default()
	cfg.Sensor.ID = strings.Repeat("s", MaxSensorIDBytes)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("maximum-length safe sensor ID rejected: %v", err)
	}
	cfg = Default()
	cfg.Sensor.ID = strings.Repeat("s", MaxSensorIDBytes+1)
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "sensor id") {
		t.Fatalf("oversized sensor ID accepted: %v", err)
	}
	cfg = Default()
	cfg.ScanProfiles[strings.Repeat("p", MaxScanProfileNameBytes+1)] = cfg.ScanProfiles["fast"]
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "scan profile") {
		t.Fatalf("oversized scan profile accepted: %v", err)
	}
	cfg = Default()
	cfg.Sensor.ID = "sensor id with spaces"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "sensor id") {
		t.Fatalf("unsafe sensor ID accepted: %v", err)
	}
}

func TestTelemetryPathCannotCollideWithPublicOrAPIRoutes(t *testing.T) {
	for _, candidate := range []string{"/api/v1/auth/login", "/api/v1/events", "/healthz", "/readyz", "/", "metrics", "/metrics/../api/v1/events"} {
		cfg := Default()
		cfg.Telemetry.Path = candidate
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "telemetry.path") {
			t.Fatalf("unsafe telemetry path %q accepted: %v", candidate, err)
		}
	}
	cfg := Default()
	cfg.Telemetry.Path = "/internal/metrics"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("safe custom telemetry path rejected: %v", err)
	}
}

func TestWatchedCountryCodesMustBeUniqueISOAlpha2(t *testing.T) {
	cfg := Default()
	cfg.ThreatIntelligence.WatchedCountryCodes = []string{"CN", "ru", "RUS"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "invalid ISO 3166-1") {
		t.Fatalf("invalid country code validation err=%v", err)
	}
	cfg.ThreatIntelligence.WatchedCountryCodes = []string{"CN", "cn"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate code") {
		t.Fatalf("duplicate country code validation err=%v", err)
	}
	cfg.ThreatIntelligence.WatchedCountryCodes = []string{}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("empty country watchlist should be valid: %v", err)
	}
}

func TestDatasetFreshnessWindowIsBounded(t *testing.T) {
	for _, candidate := range []Duration{Duration(23 * time.Hour), Duration(3651 * 24 * time.Hour)} {
		cfg := Default()
		cfg.Enrichment.DatasetMaxAge = candidate
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "dataset_max_age") {
			t.Fatalf("unsafe dataset freshness window %s accepted: %v", candidate.Value(), err)
		}
	}
	cfg := Default()
	cfg.Enrichment.DatasetMaxAge = Duration(45 * 24 * time.Hour)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid dataset freshness window rejected: %v", err)
	}
}
