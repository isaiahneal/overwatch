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

func TestRejectsImplicitOrNamedPublicBind(t *testing.T) {
	for _, address := range []string{":7842", "0.0.0.0:7842", "example.com:7842"} {
		cfg := Default()
		cfg.Server.ListenAddress = address
		if err := cfg.Validate(); err == nil {
			t.Fatalf("unsafe listen address %q was accepted", address)
		}
	}
}

func TestDefaultIsValidAndRedactsDatabasePassword(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
	cfg.Database.URL = "postgres://test:redaction-fixture@localhost/test"
	if strings.Contains(cfg.Redacted().Database.URL, "redaction-fixture") {
		t.Fatal("database password was not redacted")
	}
}
