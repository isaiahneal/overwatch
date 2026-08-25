package postgres

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/enrichment"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	pool             *pgxpool.Pool
	now              func() time.Time
	detectionRules   map[string]bool
	geo              *enrichment.GeoResolver
	asn              *enrichment.ASNResolver
	oui              *enrichment.OUIDatabase
	cloud            *enrichment.CloudMatcher
	cloudVersion     string
	localSensorID    string
	localAddresses   map[string]struct{}
	watchedCountries map[string]struct{}
}

type policyTimeContextKey struct{}

func Open(ctx context.Context, cfg config.Database) (*Store, error) {
	poolConfig, err := pgxpool.ParseConfig(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("parse database config: %w", err)
	}
	poolConfig.MaxConns = cfg.MaxConnections
	poolConfig.MinConns = cfg.MinConnections
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect database: %w", err)
	}
	return &Store{pool: pool, now: time.Now}, nil
}

func (s *Store) Pool() *pgxpool.Pool { return s.pool }

func (s *Store) currentTime() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func withPolicyTime(ctx context.Context, at time.Time) context.Context {
	return context.WithValue(ctx, policyTimeContextKey{}, at.UTC())
}

func currentPolicyTime(ctx context.Context) time.Time {
	if at, ok := ctx.Value(policyTimeContextKey{}).(time.Time); ok {
		return at.UTC()
	}
	return time.Now().UTC()
}

func (s *Store) ConfigureDetections(rules map[string]bool) {
	s.detectionRules = make(map[string]bool, len(rules))
	for ruleID, enabled := range rules {
		s.detectionRules[ruleID] = enabled
	}
}

// ConfigureLocalDevice identifies addresses assigned to the host running the
// local sensor. The sensor ID check prevents a remote sensor that happens to
// reuse the same private address from being labeled as this control-plane host.
func (s *Store) ConfigureLocalDevice(sensorID string) {
	s.localSensorID = strings.TrimSpace(sensorID)
	s.localAddresses = interfaceAddressSet()
}

func interfaceAddressSet() map[string]struct{} {
	result := make(map[string]struct{})
	interfaces, err := net.Interfaces()
	if err != nil {
		return result
	}
	for _, networkInterface := range interfaces {
		addresses, addressErr := networkInterface.Addrs()
		if addressErr != nil {
			continue
		}
		for _, address := range addresses {
			host, _, parseErr := net.ParseCIDR(address.String())
			if parseErr == nil && !host.IsUnspecified() {
				result[host.String()] = struct{}{}
			}
		}
	}
	return result
}

func (s *Store) isThisDevice(sensorID, address string) bool {
	if s.localSensorID == "" || sensorID != s.localSensorID {
		return false
	}
	_, exists := s.localAddresses[address]
	return exists
}

func (s *Store) ConfigureGeoIP(path, source string) error {
	resolver, err := enrichment.OpenGeoResolver(path, source)
	if err != nil {
		return err
	}
	s.geo = resolver
	return nil
}

// ConfigureLocalEnrichment loads validated local datasets once at startup.
// Missing files are an explicit unavailable state; malformed or oversized
// files fail closed instead of producing partially trusted attribution.
func (s *Store) ConfigureLocalEnrichment(cfg config.Enrichment) error {
	asnPath, exists, err := boundedDatasetPath(cfg.ASN.Path, cfg.MaxDatasetBytes)
	if err != nil {
		return fmt.Errorf("validate ASN dataset: %w", err)
	}
	if !exists {
		asnPath = ""
	}
	asnResolver, err := enrichment.OpenASNResolver(asnPath, cfg.ASN.Source)
	if err != nil {
		return err
	}

	var ouiDatabase *enrichment.OUIDatabase
	if ouiPath, available, pathErr := boundedDatasetPath(cfg.OUI.Path, cfg.MaxDatasetBytes); pathErr != nil {
		_ = asnResolver.Close()
		return fmt.Errorf("validate OUI dataset: %w", pathErr)
	} else if available {
		file, openErr := os.Open(ouiPath) // #nosec G304 -- path is operator-owned configuration and size-checked above.
		if openErr != nil {
			_ = asnResolver.Close()
			return fmt.Errorf("open OUI dataset: %w", openErr)
		}
		ouiDatabase, err = enrichment.ParseOUI(file, enrichment.DefaultMaxOUIEntries)
		closeErr := file.Close()
		if err != nil {
			_ = asnResolver.Close()
			return fmt.Errorf("parse OUI dataset: %w", err)
		}
		if closeErr != nil {
			_ = asnResolver.Close()
			return fmt.Errorf("close OUI dataset: %w", closeErr)
		}
	}

	var cloudMatcher *enrichment.CloudMatcher
	cloudVersion := ""
	if cloudPath, available, pathErr := boundedDatasetPath(cfg.CloudRanges.Path, cfg.MaxDatasetBytes); pathErr != nil {
		_ = asnResolver.Close()
		return fmt.Errorf("validate cloud-ranges dataset: %w", pathErr)
	} else if available {
		file, openErr := os.Open(cloudPath) // #nosec G304 -- path is operator-owned configuration and size-checked above.
		if openErr != nil {
			_ = asnResolver.Close()
			return fmt.Errorf("open cloud-ranges dataset: %w", openErr)
		}
		entries, version, parseErr := enrichment.ParseOverwatchCloudRanges(file, enrichment.DefaultMaxCloudPrefixes)
		closeErr := file.Close()
		if parseErr != nil {
			_ = asnResolver.Close()
			return fmt.Errorf("parse cloud-ranges dataset: %w", parseErr)
		}
		if closeErr != nil {
			_ = asnResolver.Close()
			return fmt.Errorf("close cloud-ranges dataset: %w", closeErr)
		}
		cloudMatcher, err = enrichment.NewCloudMatcher(entries, enrichment.DefaultMaxCloudPrefixes)
		if err != nil {
			_ = asnResolver.Close()
			return fmt.Errorf("index cloud-ranges dataset: %w", err)
		}
		cloudVersion = version
	}

	oldASN := s.asn
	s.asn = asnResolver
	s.oui = ouiDatabase
	s.cloud = cloudMatcher
	s.cloudVersion = cloudVersion
	if oldASN != nil {
		_ = oldASN.Close()
	}
	return nil
}

func boundedDatasetPath(path string, maximumBytes int64) (string, bool, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", false, nil
	}
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return path, false, nil
	}
	if err != nil {
		return path, false, err
	}
	if !info.Mode().IsRegular() {
		return path, false, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() <= 0 || info.Size() > maximumBytes {
		return path, false, fmt.Errorf("%s is outside the configured 1..%d byte bound", path, maximumBytes)
	}
	return path, true, nil
}

func (s *Store) ConfigureThreatIntelligence(cfg config.ThreatIntelligence) {
	s.watchedCountries = make(map[string]struct{}, len(cfg.WatchedCountryCodes))
	for _, rawCode := range cfg.WatchedCountryCodes {
		code := strings.ToUpper(strings.TrimSpace(rawCode))
		if len(code) == 2 {
			s.watchedCountries[code] = struct{}{}
		}
	}
}

func (s *Store) countryWatched(code string) bool {
	_, watched := s.watchedCountries[strings.ToUpper(strings.TrimSpace(code))]
	return watched
}

func (s *Store) detectionEnabled(ruleID string) bool {
	if s.detectionRules == nil {
		return true
	}
	return s.detectionRules[ruleID]
}

func (s *Store) Close() {
	if s.geo != nil {
		_ = s.geo.Close()
	}
	if s.asn != nil {
		_ = s.asn.Close()
	}
	s.pool.Close()
}
