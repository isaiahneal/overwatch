package command

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
)

func ensureTLSCertificate(server config.Server) (bool, error) {
	certificateExists := fileExists(server.TLSCertificateFile)
	keyExists := fileExists(server.TLSPrivateKeyFile)
	if certificateExists && keyExists {
		_, err := tls.LoadX509KeyPair(server.TLSCertificateFile, server.TLSPrivateKeyFile)
		return false, err
	}
	if certificateExists != keyExists {
		return false, errors.New("TLS certificate and private key must either both exist or both be absent")
	}

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return false, fmt.Errorf("generate TLS private key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return false, fmt.Errorf("generate TLS certificate serial: %w", err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Overwatch local control plane", Organization: []string{"Overwatch"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(3, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if hostname, hostnameErr := os.Hostname(); hostnameErr == nil && hostname != "" {
		template.DNSNames = appendUniqueString(template.DNSNames, hostname)
	}
	if publicURL, parseErr := url.Parse(server.PublicBaseURL); parseErr == nil {
		if hostname := publicURL.Hostname(); hostname != "" {
			if ip := net.ParseIP(hostname); ip != nil {
				template.IPAddresses = appendUniqueIP(template.IPAddresses, ip)
			} else {
				template.DNSNames = appendUniqueString(template.DNSNames, hostname)
			}
		}
	}
	if addresses, addressesErr := net.InterfaceAddrs(); addressesErr == nil {
		for _, address := range addresses {
			ip, _, parseErr := net.ParseCIDR(address.String())
			if parseErr == nil && ip != nil && !ip.IsUnspecified() {
				template.IPAddresses = appendUniqueIP(template.IPAddresses, ip)
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return false, fmt.Errorf("create TLS certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return false, fmt.Errorf("encode TLS private key: %w", err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := writePrivateFile(server.TLSPrivateKeyFile, privateKeyPEM, 0o600); err != nil {
		return false, err
	}
	if err := writePrivateFile(server.TLSCertificateFile, certificatePEM, 0o644); err != nil {
		_ = os.Remove(server.TLSPrivateKeyFile)
		return false, err
	}
	return true, nil
}

func controlPlaneHTTPClient(cfg config.Config, timeout time.Duration) (*http.Client, error) {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	certificate, err := os.ReadFile(filepath.Clean(cfg.Server.TLSCertificateFile))
	if err != nil {
		return nil, fmt.Errorf("read control-plane TLS certificate: %w", err)
	}
	if !roots.AppendCertsFromPEM(certificate) {
		return nil, errors.New("control-plane TLS certificate does not contain a valid PEM certificate")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		// Control-plane API endpoints are canonical and never require a
		// redirect. Returning the 3xx response prevents a password, session
		// cookie, or mutation body from being replayed to another destination.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func writePrivateFile(path string, data []byte, mode os.FileMode) error {
	cleanPath := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o700); err != nil {
		return fmt.Errorf("create TLS directory: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(cleanPath), ".overwatch-tls-*")
	if err != nil {
		return fmt.Errorf("create temporary TLS file: %w", err)
	}
	temporaryName := temporary.Name()
	defer func() { _ = os.Remove(temporaryName) }()
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryName, cleanPath); err != nil {
		return fmt.Errorf("install TLS file: %w", err)
	}
	return nil
}

func appendUniqueIP(addresses []net.IP, candidate net.IP) []net.IP {
	for _, address := range addresses {
		if address.Equal(candidate) {
			return addresses
		}
	}
	return append(addresses, candidate)
}

func appendUniqueString(values []string, candidate string) []string {
	for _, value := range values {
		if value == candidate {
			return values
		}
	}
	return append(values, candidate)
}

func fileExists(path string) bool {
	_, err := os.Stat(filepath.Clean(path))
	return err == nil
}
