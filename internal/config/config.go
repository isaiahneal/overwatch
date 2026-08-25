package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Duration time.Duration

func (d *Duration) UnmarshalText(text []byte) error {
	parsed, err := time.ParseDuration(string(text))
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

func (d Duration) Value() time.Duration { return time.Duration(d) }

type Config struct {
	ConfigVersion      int                    `yaml:"config_version" json:"config_version"`
	Server             Server                 `yaml:"server" json:"server"`
	Database           Database               `yaml:"database" json:"database"`
	Sensor             Sensor                 `yaml:"sensor" json:"sensor"`
	Capture            Capture                `yaml:"capture" json:"capture"`
	AuthorizedScopes   []string               `yaml:"authorized_scopes" json:"authorized_scopes"`
	ScanProfiles       map[string]ScanProfile `yaml:"scan_profiles" json:"scan_profiles"`
	Detections         Detections             `yaml:"detections" json:"detections"`
	Retention          Retention              `yaml:"retention" json:"retention"`
	Privacy            Privacy                `yaml:"privacy" json:"privacy"`
	Telemetry          Telemetry              `yaml:"telemetry" json:"telemetry"`
	Authentication     Authentication         `yaml:"authentication" json:"authentication"`
	AI                 AI                     `yaml:"ai" json:"ai"`
	Adapters           Adapters               `yaml:"adapters" json:"adapters"`
	Enrichment         Enrichment             `yaml:"enrichment" json:"enrichment"`
	ThreatIntelligence ThreatIntelligence     `yaml:"threat_intelligence" json:"threat_intelligence"`
	HostIntelligence   HostIntelligence       `yaml:"host_intelligence" json:"host_intelligence"`
}

type Server struct {
	ListenAddress         string   `yaml:"listen_address" json:"listen_address"`
	PublicBaseURL         string   `yaml:"public_base_url" json:"public_base_url"`
	TLSCertificateFile    string   `yaml:"tls_certificate_file" json:"tls_certificate_file"`
	TLSPrivateKeyFile     string   `yaml:"tls_private_key_file" json:"tls_private_key_file"`
	ReadTimeout           Duration `yaml:"read_timeout" json:"read_timeout"`
	WriteTimeout          Duration `yaml:"write_timeout" json:"write_timeout"`
	RequestBodyLimitBytes int64    `yaml:"request_body_limit_bytes" json:"request_body_limit_bytes"`
}

type Database struct {
	URL            string `yaml:"url" json:"url"`
	MaxConnections int32  `yaml:"max_connections" json:"max_connections"`
	MinConnections int32  `yaml:"min_connections" json:"min_connections"`
}

type Sensor struct {
	ID              string `yaml:"id" json:"id"`
	Name            string `yaml:"name" json:"name"`
	ControlPlaneURL string `yaml:"control_plane_url" json:"control_plane_url"`
	SpoolDirectory  string `yaml:"spool_directory" json:"spool_directory"`
	SpoolMaxBytes   int64  `yaml:"spool_max_bytes" json:"spool_max_bytes"`
	QueueCapacity   int    `yaml:"queue_capacity" json:"queue_capacity"`
}

type Capture struct {
	Interface        string `yaml:"interface" json:"interface"`
	PayloadRetention bool   `yaml:"payload_retention" json:"payload_retention"`
	HTTPMetadata     bool   `yaml:"http_metadata" json:"http_metadata"`
}

type ScanProfile struct {
	Timeout            Duration `yaml:"timeout" json:"timeout"`
	BatchSize          int      `yaml:"batch_size" json:"batch_size"`
	MaxParallelBatches int      `yaml:"max_parallel_batches" json:"max_parallel_batches"`
	ServiceDetection   bool     `yaml:"service_detection" json:"service_detection"`
}

type Retention struct {
	ObservationsDays int `yaml:"observations_days" json:"observations_days"`
	FlowsDays        int `yaml:"flows_days" json:"flows_days"`
	AuditDays        int `yaml:"audit_days" json:"audit_days"`
}

type Detections struct {
	Rules map[string]bool `yaml:"rules" json:"rules"`
}

type Adapter struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
}

type Adapters struct {
	Zeek     Adapter `yaml:"zeek" json:"zeek"`
	Suricata Adapter `yaml:"suricata" json:"suricata"`
}

type Enrichment struct {
	GeoIP GeoIP `yaml:"geoip" json:"geoip"`
}

type HostIntelligence struct {
	Enabled      bool     `yaml:"enabled" json:"enabled"`
	Interval     Duration `yaml:"interval" json:"interval"`
	WatchPaths   []string `yaml:"watch_paths" json:"watch_paths"`
	MaxProcesses int      `yaml:"max_processes" json:"max_processes"`
	MaxFiles     int      `yaml:"max_files" json:"max_files"`
	HashMaxBytes int64    `yaml:"hash_max_bytes" json:"hash_max_bytes"`
}

type GeoIP struct {
	DatabasePath string `yaml:"database_path" json:"database_path"`
	Source       string `yaml:"source" json:"source"`
}

// ThreatIntelligence contains local policy, not a claim that every host in a
// country is malicious. Country matching is only applied when the configured
// local GeoIP database returns a country code.
type ThreatIntelligence struct {
	WatchedCountryCodes []string `yaml:"watched_country_codes" json:"watched_country_codes"`
}

type Privacy struct {
	RetainPayloads     bool `yaml:"retain_payloads" json:"retain_payloads"`
	RetainHTTPMetadata bool `yaml:"retain_http_metadata" json:"retain_http_metadata"`
	RedactDomains      bool `yaml:"redact_domains" json:"redact_domains"`
}

type Telemetry struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Path    string `yaml:"path" json:"path"`
}

type Authentication struct {
	// SensorTokens contains SHA-256 hashes using the sha256:<hex> form, never plaintext tokens.
	SensorTokens map[string]string `yaml:"sensor_tokens" json:"sensor_tokens"`
}

type AI struct {
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	Provider string `yaml:"provider" json:"provider"`
	Model    string `yaml:"model" json:"model"`
}

func Default() Config {
	return Config{
		ConfigVersion:    1,
		Server:           Server{ListenAddress: "0.0.0.0:7842", PublicBaseURL: "https://127.0.0.1:7842", TLSCertificateFile: "data/tls/overwatch.crt", TLSPrivateKeyFile: "data/tls/overwatch.key", ReadTimeout: Duration(15 * time.Second), WriteTimeout: Duration(30 * time.Second), RequestBodyLimitBytes: 1 << 20},
		Database:         Database{URL: "postgres://overwatch@127.0.0.1:54329/overwatch?sslmode=disable", MaxConnections: 12, MinConnections: 2},
		Sensor:           Sensor{ID: "sensor-local", Name: "Local sensor", ControlPlaneURL: "https://127.0.0.1:7842", SpoolDirectory: "data/spool", SpoolMaxBytes: 64 << 20, QueueCapacity: 2048},
		AuthorizedScopes: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		ScanProfiles: map[string]ScanProfile{
			"fast":     {Timeout: Duration(3 * time.Minute), BatchSize: 256, MaxParallelBatches: 1},
			"routine":  {Timeout: Duration(10 * time.Minute), BatchSize: 64, MaxParallelBatches: 2, ServiceDetection: true},
			"thorough": {Timeout: Duration(30 * time.Minute), BatchSize: 32, MaxParallelBatches: 1, ServiceDetection: true},
		},
		Detections: Detections{Rules: map[string]bool{
			"asset.new":                      true,
			"service.new":                    true,
			"identity.ip_conflict":           true,
			"sensor.packet_drops":            true,
			"network.watched_country":        true,
			"network.suspicious_egress_port": true,
			"network.beacon_pattern":         true,
			"network.destination_fanout":     true,
			"network.dns_tunnel_pattern":     true,
			"network.nxdomain_burst":         true,
			"privacy.ad_identifier_movement": true,
			"host.privilege_mismatch":        true,
			"host.suspicious_executable":     true,
			"host.persistence_change":        true,
			"host.memory_anomaly":            true,
		}},
		Retention:          Retention{ObservationsDays: 30, FlowsDays: 14, AuditDays: 365},
		Telemetry:          Telemetry{Enabled: true, Path: "/metrics"},
		Authentication:     Authentication{SensorTokens: map[string]string{}},
		Adapters:           Adapters{Zeek: Adapter{Enabled: true}, Suricata: Adapter{Enabled: true}},
		Enrichment:         Enrichment{GeoIP: GeoIP{DatabasePath: "data/geoip/dbip-city-lite.mmdb", Source: "DB-IP Lite"}},
		ThreatIntelligence: ThreatIntelligence{WatchedCountryCodes: []string{"CN", "HK", "MO", "CU", "IR", "KP", "RU"}},
		HostIntelligence:   HostIntelligence{Enabled: true, Interval: Duration(2 * time.Minute), MaxProcesses: 4096, MaxFiles: 4096, HashMaxBytes: 4 << 20},
	}
}

func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		file, err := os.Open(filepath.Clean(path))
		if err != nil {
			return Config{}, fmt.Errorf("open config: %w", err)
		}
		defer file.Close()
		if err := decode(file, &cfg); err != nil {
			return Config{}, err
		}
	}
	applyEnvironment(&cfg)
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func Decode(reader io.Reader) (Config, error) {
	cfg := Default()
	if err := decode(reader, &cfg); err != nil {
		return Config{}, err
	}
	return cfg, cfg.Validate()
}

func decode(reader io.Reader, cfg *Config) error {
	decoder := yaml.NewDecoder(reader)
	decoder.KnownFields(true)
	if err := decoder.Decode(cfg); err != nil {
		return fmt.Errorf("decode config: %w", err)
	}
	return nil
}

func applyEnvironment(cfg *Config) {
	if value := os.Getenv("OVERWATCH_DATABASE_URL"); value != "" {
		cfg.Database.URL = value
	}
	if value := os.Getenv("OVERWATCH_LISTEN_ADDRESS"); value != "" {
		cfg.Server.ListenAddress = value
	}
	if value := os.Getenv("OVERWATCH_PUBLIC_BASE_URL"); value != "" {
		cfg.Server.PublicBaseURL = value
	}
	if value := os.Getenv("OVERWATCH_TLS_CERTIFICATE_FILE"); value != "" {
		cfg.Server.TLSCertificateFile = value
	}
	if value := os.Getenv("OVERWATCH_TLS_PRIVATE_KEY_FILE"); value != "" {
		cfg.Server.TLSPrivateKeyFile = value
	}
	if value := os.Getenv("OVERWATCH_CONTROL_PLANE_URL"); value != "" {
		cfg.Sensor.ControlPlaneURL = value
	}
	if value := os.Getenv("OVERWATCH_SENSOR_ID"); value != "" {
		cfg.Sensor.ID = value
	}
	if token := os.Getenv("OVERWATCH_SENSOR_TOKEN_HASH"); token != "" {
		cfg.Authentication.SensorTokens[cfg.Sensor.ID] = token
	}
	if value := os.Getenv("OVERWATCH_GEOIP_DATABASE_PATH"); value != "" {
		cfg.Enrichment.GeoIP.DatabasePath = value
	}
}

func (cfg Config) Validate() error {
	var problems []error
	if cfg.ConfigVersion != 1 {
		problems = append(problems, errors.New("config_version must be 1"))
	}
	host, _, err := net.SplitHostPort(cfg.Server.ListenAddress)
	if err != nil {
		problems = append(problems, fmt.Errorf("server.listen_address: %w", err))
	} else {
		ip := net.ParseIP(host)
		if host == "" || (ip == nil && !strings.EqualFold(host, "localhost")) {
			problems = append(problems, errors.New("server.listen_address must use an explicit IP address or localhost"))
		}
	}
	if cfg.Server.RequestBodyLimitBytes < 1024 || cfg.Server.RequestBodyLimitBytes > 16<<20 {
		problems = append(problems, errors.New("server.request_body_limit_bytes must be between 1024 and 16777216"))
	}
	if cfg.Server.TLSCertificateFile == "" || cfg.Server.TLSPrivateKeyFile == "" || cfg.Server.TLSCertificateFile == cfg.Server.TLSPrivateKeyFile {
		problems = append(problems, errors.New("server TLS certificate and private key files must be distinct non-empty paths"))
	}
	if parsed, err := url.Parse(cfg.Server.PublicBaseURL); err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		problems = append(problems, errors.New("server.public_base_url must be an absolute HTTPS URL"))
	}
	if parsed, err := url.Parse(cfg.Sensor.ControlPlaneURL); err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		problems = append(problems, errors.New("sensor.control_plane_url must be an absolute HTTPS URL"))
	}
	if parsed, err := url.Parse(cfg.Database.URL); err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") {
		problems = append(problems, errors.New("database.url must be a PostgreSQL URL"))
	}
	if cfg.Sensor.ID == "" || cfg.Sensor.QueueCapacity < 1 || cfg.Sensor.QueueCapacity > 1_000_000 || cfg.Sensor.SpoolMaxBytes < 1<<20 {
		problems = append(problems, errors.New("sensor id, queue_capacity, or spool_max_bytes is invalid"))
	}
	if cfg.Capture.PayloadRetention || cfg.Privacy.RetainPayloads {
		problems = append(problems, errors.New("packet payload retention is not supported in this Overwatch release"))
	}
	for _, scope := range cfg.AuthorizedScopes {
		if _, _, err := net.ParseCIDR(scope); err != nil {
			problems = append(problems, fmt.Errorf("authorized scope %q is invalid", scope))
		}
	}
	for name, profile := range cfg.ScanProfiles {
		if strings.TrimSpace(name) == "" || profile.BatchSize < 1 || profile.BatchSize > 1024 || profile.MaxParallelBatches < 1 || profile.MaxParallelBatches > 8 || profile.Timeout.Value() < time.Second {
			problems = append(problems, fmt.Errorf("scan profile %q is invalid", name))
		}
	}
	if cfg.Retention.ObservationsDays < 1 || cfg.Retention.ObservationsDays > 3650 || cfg.Retention.FlowsDays < 1 || cfg.Retention.FlowsDays > 3650 || cfg.Retention.AuditDays < 1 || cfg.Retention.AuditDays > 3650 {
		problems = append(problems, errors.New("retention windows must be between 1 and 3650 days"))
	}
	for sensorID, tokenHash := range cfg.Authentication.SensorTokens {
		if sensorID == "" || !strings.HasPrefix(tokenHash, "sha256:") || len(tokenHash) != 71 {
			problems = append(problems, fmt.Errorf("authentication.sensor_tokens entry %q must be sha256:<64 hex characters>", sensorID))
		}
	}
	for ruleID := range cfg.Detections.Rules {
		if strings.TrimSpace(ruleID) == "" || len(ruleID) > 128 {
			problems = append(problems, errors.New("detection rule identifiers must be between 1 and 128 characters"))
		}
	}
	seenCountryCodes := make(map[string]bool, len(cfg.ThreatIntelligence.WatchedCountryCodes))
	for _, rawCode := range cfg.ThreatIntelligence.WatchedCountryCodes {
		code := strings.ToUpper(strings.TrimSpace(rawCode))
		if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
			problems = append(problems, fmt.Errorf("threat_intelligence.watched_country_codes contains invalid ISO 3166-1 alpha-2 code %q", rawCode))
			continue
		}
		if seenCountryCodes[code] {
			problems = append(problems, fmt.Errorf("threat_intelligence.watched_country_codes contains duplicate code %q", code))
		}
		seenCountryCodes[code] = true
	}
	if cfg.HostIntelligence.Interval.Value() < 15*time.Second || cfg.HostIntelligence.Interval.Value() > 24*time.Hour {
		problems = append(problems, errors.New("host_intelligence.interval must be between 15s and 24h"))
	}
	if cfg.HostIntelligence.MaxProcesses < 1 || cfg.HostIntelligence.MaxProcesses > 100_000 || cfg.HostIntelligence.MaxFiles < 1 || cfg.HostIntelligence.MaxFiles > 1_000_000 || cfg.HostIntelligence.HashMaxBytes < 0 || cfg.HostIntelligence.HashMaxBytes > 64<<20 {
		problems = append(problems, errors.New("host_intelligence process, file, or hashing limit is invalid"))
	}
	if cfg.AI.Enabled {
		problems = append(problems, errors.New("AI providers are intentionally disabled in this Overwatch release; deterministic summaries remain available"))
	}
	return errors.Join(problems...)
}

func (cfg Config) Redacted() Config {
	copy := cfg
	copy.Database.URL = redactURL(copy.Database.URL)
	copy.Authentication.SensorTokens = map[string]string{}
	if len(copy.HostIntelligence.WatchPaths) > 0 {
		copy.HostIntelligence.WatchPaths = []string{"[configured paths redacted]"}
	}
	return copy
}

func redactURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "[redacted-invalid-url]"
	}
	if parsed.User != nil {
		parsed.User = url.UserPassword(parsed.User.Username(), "[redacted]")
	}
	return parsed.String()
}
