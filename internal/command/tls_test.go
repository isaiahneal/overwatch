package command

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/isaiahneal/overwatch/internal/config"
)

func TestEnsureTLSCertificateCreatesReusableLocalCertificate(t *testing.T) {
	directory := t.TempDir()
	server := config.Default().Server
	server.PublicBaseURL = "https://overwatch.local:7842"
	server.TLSCertificateFile = filepath.Join(directory, "overwatch.crt")
	server.TLSPrivateKeyFile = filepath.Join(directory, "overwatch.key")

	generated, err := ensureTLSCertificate(server)
	if err != nil {
		t.Fatal(err)
	}
	if !generated {
		t.Fatal("first call did not generate a certificate")
	}
	pair, err := tls.LoadX509KeyPair(server.TLSCertificateFile, server.TLSPrivateKeyFile)
	if err != nil {
		t.Fatalf("generated key pair is invalid: %v", err)
	}
	certificate, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := certificate.VerifyHostname("localhost"); err != nil {
		t.Fatalf("certificate does not cover localhost: %v", err)
	}
	if err := certificate.VerifyHostname("overwatch.local"); err != nil {
		t.Fatalf("certificate does not cover configured public hostname: %v", err)
	}
	if err := certificate.VerifyHostname(net.ParseIP("127.0.0.1").String()); err != nil {
		t.Fatalf("certificate does not cover loopback: %v", err)
	}
	keyInfo, err := os.Stat(server.TLSPrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm()&0o077 != 0 {
		t.Fatalf("private key permissions are too broad: %o", keyInfo.Mode().Perm())
	}

	generated, err = ensureTLSCertificate(server)
	if err != nil {
		t.Fatal(err)
	}
	if generated {
		t.Fatal("existing certificate was unexpectedly replaced")
	}
}

func TestControlPlaneHTTPClientTrustsGeneratedCertificate(t *testing.T) {
	directory := t.TempDir()
	cfg := config.Default()
	cfg.Server.TLSCertificateFile = filepath.Join(directory, "overwatch.crt")
	cfg.Server.TLSPrivateKeyFile = filepath.Join(directory, "overwatch.key")
	if _, err := ensureTLSCertificate(cfg.Server); err != nil {
		t.Fatal(err)
	}
	client, err := controlPlaneHTTPClient(cfg, 0)
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil || transport.TLSClientConfig.RootCAs == nil {
		t.Fatal("control-plane client did not configure TLS roots")
	}
	redirectRequest, err := http.NewRequest(http.MethodGet, "https://other.invalid/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if client.CheckRedirect == nil || !errors.Is(client.CheckRedirect(redirectRequest, nil), http.ErrUseLastResponse) {
		t.Fatal("control-plane client did not fail closed on redirects")
	}
	certificatePEM, err := os.ReadFile(cfg.Server.TLSCertificateFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certificatePEM)
	if block == nil {
		t.Fatal("generated certificate is not PEM")
	}
	pair, err := tls.LoadX509KeyPair(cfg.Server.TLSCertificateFile, cfg.Server.TLSPrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	server.StartTLS()
	defer server.Close()
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("client did not trust generated certificate: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("unexpected HTTPS status: %s", response.Status)
	}
}
