package config

import (
	"strings"
	"testing"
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

func TestAcceptsExplicitLoopbackLANAndWildcardBinds(t *testing.T) {
	for _, address := range []string{"127.0.0.1:7842", "192.168.1.20:7842", "0.0.0.0:7842", "[::]:7842"} {
		cfg := Default()
		cfg.Server.ListenAddress = address
		if err := cfg.Validate(); err != nil {
			t.Fatalf("explicit listen address %q was rejected: %v", address, err)
		}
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
