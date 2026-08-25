package command

import (
	"context"
	"crypto/tls"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/isaiahneal/overwatch/internal/config"
)

func TestFilesystemAvailableBytesRejectsInvalidAndOverflowingValues(t *testing.T) {
	tests := []struct {
		name      string
		blocks    uint64
		blockSize int64
		want      uint64
		ok        bool
	}{
		{name: "normal", blocks: 1024, blockSize: 4096, want: 4 << 20, ok: true},
		{name: "maximum", blocks: math.MaxUint64, blockSize: 1, want: math.MaxUint64, ok: true},
		{name: "zero block size", blocks: 1024, blockSize: 0},
		{name: "negative block size", blocks: 1024, blockSize: -1},
		{name: "multiplication overflow", blocks: math.MaxUint64, blockSize: 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := filesystemAvailableBytes(test.blocks, test.blockSize)
			if ok != test.ok || got != test.want {
				t.Fatalf("filesystemAvailableBytes(%d, %d)=(%d, %t), want (%d, %t)", test.blocks, test.blockSize, got, ok, test.want, test.ok)
			}
		})
	}
}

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
