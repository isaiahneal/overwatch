package command

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/isaiahneal/overwatch/internal/config"
)

func TestDoctorSensorTransportUsesConfiguredTLSCertificate(t *testing.T) {
	directory := t.TempDir()
	cfg := config.Default()
	cfg.Server.TLSCertificateFile = filepath.Join(directory, "overwatch.crt")
	cfg.Server.TLSPrivateKeyFile = filepath.Join(directory, "overwatch.key")
	if _, err := ensureTLSCertificate(cfg.Server); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(cfg.Server.TLSCertificateFile, cfg.Server.TLSPrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/healthz" {
			http.NotFound(writer, request)
			return
		}
		writer.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	server.StartTLS()
	defer server.Close()
	for _, controlPlaneURL := range []string{server.URL, server.URL + "/"} {
		cfg.Sensor.ControlPlaneURL = controlPlaneURL
		check := doctorSensorTransport(context.Background(), cfg)
		if check.Status != "pass" {
			t.Fatalf("doctor did not use configured TLS trust for %q: %+v", controlPlaneURL, check)
		}
	}
}
